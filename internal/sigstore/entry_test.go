package sigstore_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.farcloser.world/trust/internal/sigstore"
)

// journal is a log under test: the key it signs with, and what a trusted
// root says of it.
type journal struct {
	key crypto.Signer
	log sigstore.Log
}

// journalOf is a new log with a key of a kind, served at the name the tests
// have for a log, and good since yesterday.
func journalOf(t *testing.T, kind string) journal {
	t.Helper()

	key := held(t, kind).key
	id := sha256.Sum256(written(t, key.Public()))

	return journal{
		key: key,
		log: sigstore.Log{
			ID:      id[:],
			Key:     key.Public(),
			BaseURL: "https://" + logName,
			Valid:   sigstore.Span{Start: time.Now().Add(-24 * time.Hour)},
		},
	}
}

// promise is the log's signature that it took an entry at a place and a
// time.
func (j journal) promise(t *testing.T, body []byte, place, at int64) []byte {
	t.Helper()

	return signedBy(t, j.key, `{"body":"`+base64.StdEncoding.EncodeToString(body)+
		`","integratedTime":`+strconv.FormatInt(at, 10)+
		`,"logID":"`+hex.EncodeToString(j.log.ID)+
		`","logIndex":`+strconv.FormatInt(place, 10)+`}`)
}

// proof is the log's proof that it holds an entry at a place of a tree of
// eleven, under a checkpoint signed as the first Rekor signs one, or under
// the log's name as the second does.
func (j journal) proof(t *testing.T, body []byte, place int, named bool) *sigstore.Proof {
	t.Helper()

	tree := grown(11)
	tree[place] = body

	proof, point := proven(tree, place)
	text := treeText(logName+" - 1234", point.Size, point.Hash)
	told := plainHash(t, j.key.Public())

	if named {
		text = treeText(logName, point.Size, point.Hash)
		told = namedHash(t, logName, j.key.Public())
	}

	proof.Checkpoint = text + "\n" + under(logName, told, signedBy(t, j.key, text))

	return &proof
}

// first is an entry of the first Rekor: promised at a time, and proven.
func (j journal) first(t *testing.T, body []byte, place int64, at time.Time) sigstore.Entry {
	t.Helper()

	return sigstore.Entry{
		LogID:   j.log.ID,
		Index:   place,
		Time:    at.Unix(),
		Promise: j.promise(t, body, place, at.Unix()),
		Proof:   j.proof(t, body, 5, false),
		Body:    body,
	}
}

// second is an entry of the second Rekor: proven at its place, and neither
// promised nor dated.
func (j journal) second(t *testing.T, body []byte, place int) sigstore.Entry {
	t.Helper()

	return sigstore.Entry{LogID: j.log.ID, Index: int64(place), Proof: j.proof(t, body, place, true), Body: body}
}

// but is an entry with something changed.
func but(entry sigstore.Entry, change func(*sigstore.Entry)) sigstore.Entry {
	if entry.Proof != nil {
		proof := *entry.Proof
		entry.Proof = &proof
	}

	change(&entry)

	return entry
}

// with is a bundle with log entries.
func with(bundle sigstore.Bundle, entries ...sigstore.Entry) sigstore.Bundle {
	bundle.Entries = entries

	return bundle
}

func inBase64(raw []byte) string { return base64.StdEncoding.EncodeToString(raw) }

// inPEM is a certificate as an entry of the first Rekor has it.
func inPEM(certificate *x509.Certificate) string {
	return inBase64(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw}))
}

func hashed(of string) string {
	hash := sha256.Sum256([]byte(of))

	return hex.EncodeToString(hash[:])
}

// rekord is the entry the first Rekor holds for a message signature.
func rekord(bundle sigstore.Bundle) []byte {
	algorithm := map[crypto.Hash]string{
		crypto.SHA256: "sha256",
		crypto.SHA384: "sha384",
		crypto.SHA512: "sha512",
	}[bundle.Message.Hash]

	return []byte(`{"apiVersion":"0.0.1","kind":"hashedrekord","spec":{"data":{"hash":{"algorithm":"` + algorithm +
		`","value":"` + hex.EncodeToString(bundle.Message.Digest) + `"}},"signature":{"content":"` +
		inBase64(bundle.Message.Signature) + `","publicKey":{"content":"` + inPEM(bundle.Certificate) + `"}}}}`)
}

// dsse is the entry the first Rekor holds for an envelope, of the kind named
// after DSSE.
func dsse(bundle sigstore.Bundle) []byte {
	return []byte(`{"apiVersion":"0.0.1","kind":"dsse","spec":{"envelopeHash":{"algorithm":"sha256","value":"` +
		hashed("the envelope as it was sent") + `"},"payloadHash":{"algorithm":"sha256","value":"` +
		hashed(string(bundle.Envelope.Payload)) + `"},"signatures":[{"signature":"` +
		inBase64(bundle.Envelope.Signature) + `","verifier":"` + inPEM(bundle.Certificate) + `"}]}}`)
}

// intoto is the entry the first Rekor holds for an envelope, of the kind
// named after in-toto, with what it may say more of the envelope or without.
func intoto(bundle sigstore.Bundle, more bool) []byte {
	payload, keyID := "", ""
	if more {
		payload = `"payload":"` + inBase64([]byte(inBase64(bundle.Envelope.Payload))) + `",`
		keyID = `"keyid":"a key",`
	}

	return []byte(`{"apiVersion":"0.0.2","kind":"intoto","spec":{"content":{"envelope":{` + payload +
		`"payloadType":"` + bundle.Envelope.PayloadType + `","signatures":[{` + keyID + `"publicKey":"` +
		inPEM(bundle.Certificate) + `","sig":"` + inBase64([]byte(inBase64(bundle.Envelope.Signature))) +
		`"}]},"hash":{"algorithm":"sha256","value":"` + hashed("the envelope as it was sent") +
		`"},"payloadHash":{"algorithm":"sha256","value":"` + hashed(string(bundle.Envelope.Payload)) + `"}}}}`)
}

// rekordNext is the entry the second Rekor holds for a signature: how the
// certificate's key signs, and the digest it signed, which for an envelope
// is of what DSSE has signed.
func rekordNext(bundle sigstore.Bundle) []byte {
	var (
		details string
		hash    crypto.Hash
	)

	switch key := bundle.Certificate.PublicKey.(type) {
	case *ecdsa.PublicKey:
		switch key.Curve.Params().BitSize {
		case 256:
			details, hash = "PKIX_ECDSA_P256_SHA_256", crypto.SHA256
		case 384:
			details, hash = "PKIX_ECDSA_P384_SHA_384", crypto.SHA384
		default:
			details, hash = "PKIX_ECDSA_P521_SHA_512", crypto.SHA512
		}
	case *rsa.PublicKey:
		details, hash = fmt.Sprintf("PKIX_RSA_PKCS1V15_%d_SHA256", key.N.BitLen()), crypto.SHA256
	default:
		details, hash = "PKIX_ED25519_PH", crypto.SHA512
	}

	algorithm := map[crypto.Hash]string{
		crypto.SHA256: "SHA2_256",
		crypto.SHA384: "SHA2_384",
		crypto.SHA512: "SHA2_512",
	}[hash]

	var digest, signature []byte

	if bundle.Message != nil {
		digest, signature = bundle.Message.Digest, bundle.Message.Signature
	} else {
		digest = sum(hash, encoded(bundle.Envelope.PayloadType, bundle.Envelope.Payload))
		signature = bundle.Envelope.Signature
	}

	return []byte(`{"apiVersion":"0.0.2","kind":"hashedrekord","spec":{"hashedRekordV002":{"data":{"algorithm":"` +
		algorithm + `","digest":"` + inBase64(digest) + `"},"signature":{"content":"` + inBase64(signature) +
		`","verifier":{"keyDetails":"` + details + `","x509Certificate":{"rawBytes":"` +
		inBase64(bundle.Certificate.Raw) + `"}}}}}}`)
}

// seconds is the present time as a log tells it: to the second.
func seconds() time.Time { return time.Unix(time.Now().Unix(), 0) }

// A log of the trusted root that holds the bundle's signature is counted,
// once however many entries it has: by a promise, by a proof, or by both,
// for a message and for an envelope, as the first Rekor writes an entry and
// as the second does. The time of its first entry that came with a promise
// is told, and no other.
func TestTheLogsOfASignatureAreCounted(t *testing.T) {
	t.Parallel()

	now := seconds()
	signer := held(t, "P-256")
	message := signer.message(t, crypto.SHA256)
	envelope := signer.envelope(t, crypto.SHA256, about(""))
	longer := held(t, "P-384").message(t, crypto.SHA384)
	longest := held(t, "P-521").message(t, crypto.SHA512)
	log, other := journalOf(t, "P-256"), journalOf(t, "EdDSA")
	root := sigstore.Root{Logs: []sigstore.Log{log.log, other.log}}
	entry := log.first(t, rekord(message), 77, now)

	unproven := func(entry *sigstore.Entry) { entry.Proof = nil }
	unpromised := func(entry *sigstore.Entry) { entry.Promise = nil }
	from, until := signer.certificate.NotBefore, signer.certificate.NotAfter

	for name, counted := range map[string]struct {
		bundle sigstore.Bundle
		logs   int
		times  []time.Time
	}{
		"with no entry":                  {message, 0, nil},
		"a message, promised and proven": {with(message, entry), 1, []time.Time{now}},
		"a message, promised":            {with(message, but(entry, unproven)), 1, []time.Time{now}},
		"a message, proven":              {with(message, but(entry, unpromised)), 1, nil},
		"a message, proven and not dated": {with(message, but(entry, func(entry *sigstore.Entry) {
			entry.Promise, entry.Time = nil, 0
		})), 1, nil},
		"a message by its SHA-384": {
			with(longer, log.first(t, rekord(longer), 1, now)), 1, []time.Time{now},
		},
		"a message by its SHA-512": {
			with(longest, log.first(t, rekord(longest), 1, now)), 1, []time.Time{now},
		},
		"an envelope, as DSSE": {
			with(envelope, log.first(t, dsse(envelope), 3, now)), 1, []time.Time{now},
		},
		"an envelope, as in-toto": {
			with(envelope, log.first(t, intoto(envelope, false), 3, now)), 1, []time.Time{now},
		},
		"an envelope, as in-toto saying more": {
			with(envelope, log.first(t, intoto(envelope, true), 3, now)), 1, []time.Time{now},
		},
		"taken as its certificate starts": {
			with(message, log.first(t, rekord(message), 77, from)), 1, []time.Time{from},
		},
		"taken as its certificate ends": {
			with(message, log.first(t, rekord(message), 77, until)), 1, []time.Time{until},
		},
		"at the last place a promise is read for": {
			with(message, log.first(t, rekord(message), 1<<53, now)), 1, []time.Time{now},
		},
		"by two logs": {
			with(
				message,
				other.first(t, rekord(message), 4, now.Add(time.Second)),
				log.first(t, rekord(message), 77, now),
			),
			2,
			[]time.Time{now.Add(time.Second), now},
		},
		"by one log twice": {
			with(
				message,
				log.first(t, rekord(message), 77, now),
				log.first(t, rekord(message), 78, now.Add(time.Second)),
			),
			1,
			[]time.Time{now},
		},
		"by one log twice, promised the second time": {
			with(message, but(entry, unpromised), log.first(t, rekord(message), 78, now.Add(time.Second))),
			1,
			[]time.Time{now.Add(time.Second)},
		},
		"by a log, and by one that is not trusted": {
			with(message, journalOf(t, "P-256").first(t, rekord(longer), 77, now), entry), 1, []time.Time{now},
		},
		"by a log that is not trusted": {
			with(message, journalOf(t, "P-256").first(t, rekord(message), 77, now)), 0, nil,
		},
		"promised by another key": {
			with(message, but(entry, func(entry *sigstore.Entry) {
				entry.Promise = other.promise(t, entry.Body, 77, now.Unix())
			})), 0, nil,
		},
		"promised for another time": {
			with(message, but(entry, func(entry *sigstore.Entry) { entry.Time++ })), 0, nil,
		},
		"promised for another place": {
			with(message, but(entry, func(entry *sigstore.Entry) { entry.Index++ })), 0, nil,
		},
		"promised for another log": {
			with(message, but(entry, func(entry *sigstore.Entry) {
				lied := log
				lied.log.ID = other.log.ID
				entry.Promise = lied.promise(t, entry.Body, 77, now.Unix())
			})), 0, nil,
		},
		"promised for another entry": {
			with(message, but(entry, func(entry *sigstore.Entry) {
				entry.Promise = log.promise(t, rekord(longer), 77, now.Unix())
			})), 0, nil,
		},
		"promised past the last place a promise is read for": {
			with(message, log.first(t, rekord(message), 1<<53+1, now)), 0, nil,
		},
		"promised past the last time a promise is read for": {
			with(message, log.first(t, rekord(message), 77, time.Unix(1<<53+1, 0))), 0, nil,
		},
		"promised and proven otherwise": {
			with(message, but(entry, func(entry *sigstore.Entry) {
				entry.Promise = other.promise(t, entry.Body, 77, now.Unix())
				entry.Proof.Root = []byte("another")
			})), 0, nil,
		},
		"in the second Rekor, with a promise": {
			with(message, but(log.second(t, rekordNext(message), 5), func(entry *sigstore.Entry) {
				entry.Promise = log.promise(t, entry.Body, 5, 0)
			})), 0, nil,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			logs, times, err := sigstore.Entered(root, counted.bundle)
			if err != nil {
				t.Fatal(err)
			}

			if logs != counted.logs || !slices.EqualFunc(times, counted.times, time.Time.Equal) {
				t.Errorf("%d logs at %v, where %d are at %v", logs, times, counted.logs, counted.times)
			}
		})
	}
}

// An entry counts under a log's key of each kind a log signs with: promised
// and proven by the first Rekor, either alone, and proven by the second.
func TestAnEntryIsCountedUnderALogsKeyOfEachKind(t *testing.T) {
	t.Parallel()

	now := seconds()
	message := held(t, "P-256").message(t, crypto.SHA256)

	for _, kind := range []string{"P-256", "P-384", "P-521", "RSA", "EdDSA"} {
		log := journalOf(t, kind)
		root := sigstore.Root{Logs: []sigstore.Log{log.log}}
		first := log.first(t, rekord(message), 77, now)

		for name, counted := range map[string]struct {
			entry sigstore.Entry
			times []time.Time
		}{
			"promised and proven": {first, []time.Time{now}},
			"promised":            {but(first, func(entry *sigstore.Entry) { entry.Proof = nil }), []time.Time{now}},
			"proven":              {but(first, func(entry *sigstore.Entry) { entry.Promise = nil }), nil},
			"in the second Rekor": {log.second(t, rekordNext(message), 9), nil},
		} {
			t.Run(kind+", "+name, func(t *testing.T) {
				t.Parallel()

				logs, times, err := sigstore.Entered(root, with(message, counted.entry))
				if err != nil || logs != 1 || !slices.EqualFunc(times, counted.times, time.Time.Equal) {
					t.Errorf("%d logs at %v with %v, where 1 is at %v", logs, times, err, counted.times)
				}
			})
		}
	}
}

// A log whose key is ML-DSA-44 promises and proves nothing: its promise
// counts and dates as any log's, and a proof refuses the bundle, of either
// Rekor and with a promise that holds beside it, since no checkpoint is the
// log's.
func TestALogsKeyOfMLDSAPromisesAndProvesNothing(t *testing.T) {
	t.Parallel()

	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}

	id := sha256.Sum256(written(t, key.Public()))
	log := journal{
		key: key,
		log: sigstore.Log{
			ID:      id[:],
			Key:     key.Public(),
			BaseURL: "https://" + logName,
			Valid:   sigstore.Span{Start: time.Now().Add(-24 * time.Hour)},
		},
	}

	now := seconds()
	message := held(t, "P-256").message(t, crypto.SHA256)
	root := sigstore.Root{Logs: []sigstore.Log{log.log}}
	first := log.first(t, rekord(message), 77, now)
	promised := but(first, func(entry *sigstore.Entry) { entry.Proof = nil })

	logs, times, err := sigstore.Entered(root, with(message, promised))
	if err != nil || logs != 1 || !slices.EqualFunc(times, []time.Time{now}, time.Time.Equal) {
		t.Errorf("promised: %d logs at %v with %v, where 1 is at %v", logs, times, err, now)
	}

	for name, entry := range map[string]sigstore.Entry{
		"promised for another time": but(promised, func(entry *sigstore.Entry) { entry.Time++ }),
		"promised by another key": but(promised, func(entry *sigstore.Entry) {
			entry.Promise = journalOf(t, "EdDSA").promise(t, entry.Body, 77, now.Unix())
		}),
	} {
		logs, times, err = sigstore.Entered(root, with(message, entry))
		if err != nil || logs != 0 || times != nil {
			t.Errorf("%s: %d logs at %v with %v, where none holds it and nothing refuses it", name, logs, times, err)
		}
	}

	for name, entry := range map[string]sigstore.Entry{
		"promised and proven": first,
		"proven":              but(first, func(entry *sigstore.Entry) { entry.Promise = nil }),
		"in the second Rekor": log.second(t, rekordNext(message), 9),
	} {
		if logs, _, err = sigstore.Entered(root, with(message, entry)); err == nil {
			t.Errorf("%s: %d logs hold it, where the bundle is refused", name, logs)
		}
	}
}

// A trusted root may list one log under two keys: an entry is the log's
// under either, in whichever order they are listed, and what refuses it
// under one does not when it holds under the other.
func TestAnEntryOfALogListedUnderTwoKeysIsCountedUnderEither(t *testing.T) {
	t.Parallel()

	now := seconds()
	message := held(t, "P-256").message(t, crypto.SHA256)
	log, other := journalOf(t, "P-256"), journalOf(t, "P-256")

	rekeyed := log.log
	rekeyed.Key = other.log.Key

	entry := log.first(t, rekord(message), 77, now)
	proven := but(entry, func(entry *sigstore.Entry) { entry.Promise = nil })

	for order, logs := range map[string][]sigstore.Log{
		"the key that signed listed first": {log.log, rekeyed},
		"the key that signed listed last":  {rekeyed, log.log},
	} {
		for kind, entry := range map[string]sigstore.Entry{
			"promised and proven": entry,
			"promised":            but(entry, func(entry *sigstore.Entry) { entry.Proof = nil }),
			"proven":              proven,
			"in the second Rekor": log.second(t, rekordNext(message), 5),
		} {
			count, _, err := sigstore.Entered(sigstore.Root{Logs: logs}, with(message, entry))
			if err != nil || count != 1 {
				t.Errorf("%s, an entry %s: %d logs, %v: want one", order, kind, count, err)
			}
		}
	}

	// Under neither key, what refuses the entry refuses the bundle.
	if count, _, err := sigstore.Entered(
		sigstore.Root{Logs: []sigstore.Log{rekeyed, rekeyed}}, with(message, proven),
	); err == nil {
		t.Errorf("an entry proven under a key the log is not listed with: %d logs, want it refused", count)
	}
}

// A log's promise counts when its key was good at the time promised, from
// the first second it is good to the last.
func TestAPromiseIsHeldToWhenTheLogsKeyIsGood(t *testing.T) {
	t.Parallel()

	now := seconds()
	message := held(t, "P-256").message(t, crypto.SHA256)
	log := journalOf(t, "P-256")
	entry := log.first(t, rekord(message), 77, now)

	for name, good := range map[string]struct {
		span sigstore.Span
		logs int
	}{
		"from that second":      {sigstore.Span{Start: now}, 1},
		"from the second after": {sigstore.Span{Start: now.Add(time.Second)}, 0},
		"until that second":     {sigstore.Span{Start: now.Add(-time.Hour), End: now}, 1},
		"until the second before": {
			sigstore.Span{Start: now.Add(-time.Hour), End: now.Add(-time.Second)}, 0,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			trusted := log.log
			trusted.Valid = good.span

			logs, times, err := sigstore.Entered(sigstore.Root{Logs: []sigstore.Log{trusted}}, with(message, entry))
			if err != nil || logs != good.logs || len(times) != good.logs {
				t.Errorf("%d logs at %v with %v, where there are %d", logs, times, err, good.logs)
			}
		})
	}
}

// The second Rekor's entry for a signature is the one written for the
// certificate's key, of each kind a certificate holds: it counts for a
// message and for an envelope, and tells no time.
func TestAnEntryOfTheSecondRekorIsCountedForAKeyOfEachKind(t *testing.T) {
	t.Parallel()

	log := journalOf(t, "EdDSA")
	root := sigstore.Root{Logs: []sigstore.Log{log.log}}

	signers := map[string]holder{}
	for kind, hash := range map[string]crypto.Hash{
		"P-256": crypto.SHA256,
		"P-384": crypto.SHA384,
		"P-521": crypto.SHA512,
		"RSA":   crypto.SHA256,
		"EdDSA": crypto.SHA512,
	} {
		signers[kind+" over "+hash.String()] = held(t, kind)
	}

	// A larger RSA key is told apart by its size alone: the certificate
	// that holds it is none, which is not what is looked at.
	for _, bits := range []int{3072, 4096} {
		key := sized(t, bits)
		signers[fmt.Sprintf("RSA of %d bits", bits)] = holder{
			key: key,
			certificate: &x509.Certificate{
				Raw:       fmt.Appendf(nil, "a certificate of %d bits", bits),
				PublicKey: key.Public(),
				NotAfter:  time.Now().Add(time.Hour),
			},
		}
	}

	for name, signer := range signers {
		hash := crypto.SHA256

		if _, over, said := strings.Cut(name, " over "); said {
			hash = map[string]crypto.Hash{
				crypto.SHA256.String(): crypto.SHA256,
				crypto.SHA384.String(): crypto.SHA384,
				crypto.SHA512.String(): crypto.SHA512,
			}[over]
		}

		message := sigstore.Bundle{
			Certificate: signer.certificate,
			Message: &sigstore.Message{
				Hash:      hash,
				Digest:    sum(hash, []byte(content)),
				Signature: []byte("a signature over " + name),
			},
		}
		envelope := sigstore.Bundle{
			Certificate: signer.certificate,
			Envelope: &sigstore.Envelope{
				PayloadType: inToto,
				Payload:     []byte(about("")),
				Signature:   []byte("a signature over " + name),
			},
		}

		for kind, bundle := range map[string]sigstore.Bundle{"a message": message, "an envelope": envelope} {
			t.Run(name+", "+kind, func(t *testing.T) {
				t.Parallel()

				logs, times, err := sigstore.Entered(root, with(bundle, log.second(t, rekordNext(bundle), 9)))
				if err != nil || logs != 1 || times != nil {
					t.Errorf("%d logs at %v with %v", logs, times, err)
				}
			})
		}
	}
}

// A bundle is refused for an entry of a log of the trusted root that is not
// what the log holds for the bundle's signature, that the log does not
// prove it holds, or that it took when the certificate was not good.
func TestAnEntryThatIsNotOfTheSignatureIsRefused(t *testing.T) {
	t.Parallel()

	now := seconds()
	signer := held(t, "P-256")
	message := signer.message(t, crypto.SHA256)
	envelope := signer.envelope(t, crypto.SHA256, about(""))
	another := held(t, "P-256")
	log, other := journalOf(t, "P-256"), journalOf(t, "P-256")
	root := sigstore.Root{Logs: []sigstore.Log{log.log}}
	from, until := signer.certificate.NotBefore, signer.certificate.NotAfter

	// The same digest, said to be by a longer hash.
	renamed := message
	renamed.Message = &sigstore.Message{
		Hash:      crypto.SHA512,
		Digest:    message.Message.Digest,
		Signature: message.Message.Signature,
	}

	// The same signature, said to be over other content.
	otherwise := message
	otherwise.Message = &sigstore.Message{
		Hash:      crypto.SHA256,
		Digest:    sum(crypto.SHA256, []byte("other content")),
		Signature: message.Message.Signature,
	}

	unnamed := log
	unnamed.log.BaseURL = ""

	next := log.second(t, rekordNext(message), 5)
	spaced := replaced(t, rekordNext(message), `"kind":`, `"kind": `)

	for name, refused := range map[string]struct {
		root   sigstore.Root
		bundle sigstore.Bundle
		why    string
	}{
		"of another signature": {
			root, with(message, log.first(t, rekord(signer.message(t, crypto.SHA256)), 77, now)), "another signature",
		},
		"of another certificate": {
			root, with(message, log.first(t, rekord(with(sigstore.Bundle{
				Certificate: another.certificate,
				Message:     message.Message,
			})), 77, now)), "another signature",
		},
		"of other content": {
			root, with(message, log.first(t, rekord(otherwise), 77, now)), "another signature",
		},
		"of the same digest by another hash": {
			root, with(message, log.first(t, rekord(renamed), 77, now)), "another signature",
		},
		"of a message, for an envelope": {
			root, with(envelope, log.first(t, rekord(sigstore.Bundle{
				Certificate: signer.certificate,
				Message: &sigstore.Message{
					Hash:      crypto.SHA256,
					Digest:    sum(crypto.SHA256, envelope.Envelope.Payload),
					Signature: envelope.Envelope.Signature,
				},
			}), 77, now)), "another signature",
		},
		"of an envelope, for a message": {
			root, with(message, log.first(t, dsse(sigstore.Bundle{
				Certificate: signer.certificate,
				Envelope:    &sigstore.Envelope{Payload: []byte(content), Signature: message.Message.Signature},
			}), 77, now)), "another signature",
		},
		"of an envelope of another payload, as DSSE": {
			root, with(envelope, log.first(t, dsse(sigstore.Bundle{
				Certificate: signer.certificate,
				Envelope:    &sigstore.Envelope{Payload: []byte("another"), Signature: envelope.Envelope.Signature},
			}), 77, now)), "another signature",
		},
		"of an envelope of another payload, as in-toto": {
			root, with(envelope, log.first(t, intoto(sigstore.Bundle{
				Certificate: signer.certificate,
				Envelope: &sigstore.Envelope{
					PayloadType: inToto,
					Payload:     []byte("another"),
					Signature:   envelope.Envelope.Signature,
				},
			}, false), 77, now)), "another signature",
		},
		"of the same digest by a hash that is none": {
			root, with(message, log.first(t, replaced(t, rekord(message), `"sha256"`, `"sha1"`), 77, now)),
			"another signature",
		},
		"of the same digest by no hash": {
			root, with(message, log.first(t, replaced(t, rekord(message), `"algorithm":"sha256",`, ``), 77, now)),
			"another signature",
		},
		"of an envelope whose payload is told by another hash, as DSSE": {
			root, with(envelope, log.first(t, replaced(
				t, dsse(envelope), `"payloadHash":{"algorithm":"sha256"`, `"payloadHash":{"algorithm":"sha512"`,
			), 77, now)), "another signature",
		},
		"of an envelope whose payload is told by another hash, as in-toto": {
			root, with(envelope, log.first(t, replaced(
				t, intoto(envelope, false), `"payloadHash":{"algorithm":"sha256"`, `"payloadHash":{"algorithm":""`,
			), 77, now)), "another signature",
		},
		"of an envelope signed otherwise": {
			root, with(envelope, log.first(t, dsse(signer.envelope(t, crypto.SHA256, about(""))), 77, now)),
			"another signature",
		},
		"proven in a tree it is not in": {
			root, with(message, but(log.first(t, rekord(message), 77, now), func(entry *sigstore.Entry) {
				entry.Proof = log.proof(t, []byte("another entry"), 5, false)
			})), "does not show the entry",
		},
		"proven with no promise, in a tree it is not in": {
			root, with(message, but(log.first(t, rekord(message), 77, now), func(entry *sigstore.Entry) {
				entry.Promise, entry.Proof = nil, log.proof(t, []byte("another entry"), 5, false)
			})), "does not show the entry",
		},
		"proven under a checkpoint of another log": {
			root, with(message, but(log.first(t, rekord(message), 77, now), func(entry *sigstore.Entry) {
				entry.Proof = other.proof(t, entry.Body, 5, false)
			})), "not signed by the log",
		},
		"taken before its certificate": {
			root, with(message, log.first(t, rekord(message), 77, from.Add(-time.Second))), "was not good",
		},
		"taken after its certificate": {
			root, with(message, log.first(t, rekord(message), 77, until.Add(time.Second))), "was not good",
		},
		"taken at the last time a promise is read for": {
			root, with(message, log.first(t, rekord(message), 77, time.Unix(1<<53, 0))), "was not good",
		},
		"proven, and taken after its certificate": {
			root, with(message, but(log.first(t, rekord(message), 77, now), func(entry *sigstore.Entry) {
				entry.Promise, entry.Time = nil, until.Unix()+1
			})), "was not good",
		},
		"with neither promise nor proof": {
			root, with(message, but(log.first(t, rekord(message), 77, now), func(entry *sigstore.Entry) {
				entry.Promise, entry.Proof = nil, nil
			})), "no promise and no proof",
		},
		"twice": {
			root, with(message, log.first(t, rekord(message), 77, now), log.first(t, rekord(message), 77, now)),
			"twice",
		},
		"twice, of a log that is not trusted": {
			root, with(message, other.first(t, rekord(message), 7, now), other.first(t, rekord(longerThan(t)), 7, now)),
			"twice",
		},
		"in the second Rekor, with no proof": {
			root, with(message, but(next, func(entry *sigstore.Entry) { entry.Proof = nil })), "no proof",
		},
		"in the second Rekor, with no proof and a promise": {
			root, with(message, but(next, func(entry *sigstore.Entry) {
				entry.Proof, entry.Promise = nil, log.promise(t, entry.Body, 5, 0)
			})), "no proof",
		},
		"in the second Rekor, of another signature": {
			root, with(message, log.second(t, rekordNext(signer.message(t, crypto.SHA256)), 5)), "another signature",
		},
		"in the second Rekor, written otherwise": {
			root, with(message, log.second(t, spaced, 5)), "another signature",
		},
		"in the second Rekor, at another place than proven": {
			root, with(message, but(next, func(entry *sigstore.Entry) { entry.Index = 6 })), "another signature",
		},
		"in the second Rekor, proven in a tree it is not in": {
			root, with(message, but(next, func(entry *sigstore.Entry) {
				entry.Proof = log.proof(t, []byte("another entry"), 5, true)
			})), "does not show the entry",
		},
		"in the second Rekor, under a checkpoint as the first signs one": {
			root, with(message, but(next, func(entry *sigstore.Entry) {
				entry.Proof = log.proof(t, entry.Body, 5, false)
			})), "of another name",
		},
		"in the second Rekor, under a checkpoint of another log": {
			root, with(message, but(next, func(entry *sigstore.Entry) {
				entry.Proof = other.proof(t, entry.Body, 5, true)
			})), "not signed by the log",
		},
		"in the second Rekor, of a log served nowhere": {
			sigstore.Root{Logs: []sigstore.Log{unnamed.log}}, with(message, next), "where the log is served",
		},
		"in the second Rekor, taken after its certificate": {
			root, with(message, but(next, func(entry *sigstore.Entry) { entry.Time = until.Unix() + 1 })),
			"was not good",
		},
		"in the second Rekor, for a key it has no entry for": {
			root, with(sigstore.Bundle{
				Certificate: &x509.Certificate{PublicKey: small(t).Public()},
				Message:     message.Message,
			}, next), "has no entry for",
		},
		"in the first Rekor, under a checkpoint as the second signs one": {
			root, with(message, but(log.first(t, rekord(message), 77, now), func(entry *sigstore.Entry) {
				entry.Proof = journalOf(t, "EdDSA").proof(t, entry.Body, 5, true)
			})), "not signed by the log",
		},
		"of a bundle with no certificate": {
			root, with(sigstore.Bundle{Message: message.Message}, next), "no certificate",
		},
		"of a bundle with no signature": {
			root, with(sigstore.Bundle{Certificate: signer.certificate}, next), "not exactly one",
		},
		"of a bundle with a message and an envelope": {
			root, with(sigstore.Bundle{
				Certificate: signer.certificate,
				Message:     message.Message,
				Envelope:    envelope.Envelope,
			}, next), "not exactly one",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			logs, times, err := sigstore.Entered(refused.root, refused.bundle)
			if err == nil || !strings.Contains(err.Error(), refused.why) || logs != 0 || times != nil {
				t.Errorf("%d logs at %v with %v, where it is refused with %q", logs, times, err, refused.why)
			}
		})
	}
}

// longerThan is the entry of a message signed by another key, over another
// hash: one unlike any other of a test.
func longerThan(t *testing.T) sigstore.Bundle {
	t.Helper()

	return held(t, "P-384").message(t, crypto.SHA384)
}

// A bundle is refused for an entry that is of no kind read, or not written
// as its kind is, whatever log it is of: one the trusted root has not is
// read as far.
func TestAnEntryThatIsOfNoKindReadIsRefused(t *testing.T) {
	t.Parallel()

	now := seconds()
	signer := held(t, "P-256")
	message := signer.message(t, crypto.SHA256)
	envelope := signer.envelope(t, crypto.SHA256, about(""))
	log, unknown := journalOf(t, "P-256"), journalOf(t, "P-256")
	root := sigstore.Root{Logs: []sigstore.Log{log.log}}

	asRekord, signed := rekord(message), inBase64(message.Message.Signature)
	asDSSE, asIntoto := dsse(envelope), intoto(envelope, true)
	sealed := inBase64(envelope.Envelope.Signature)
	certificate := inPEM(signer.certificate)
	one := `{"signature":"` + sealed + `","verifier":"` + certificate + `"}`

	for name, refused := range map[string]struct {
		bundle sigstore.Bundle
		body   []byte
		why    string
	}{
		"that is no JSON":           {message, asRekord[1:], "not written as its kind is"},
		"that is no object":         {message, []byte(`"hashedrekord"`), "not written as its kind is"},
		"that is empty":             {message, nil, "not written as its kind is"},
		"with a member more":        {message, replaced(t, asRekord, `{`, `{"more":1,`), "not written as its kind is"},
		"with a member twice":       {message, replaced(t, asRekord, `{`, `{"kind":"hashedrekord",`), "not written as its kind is"},
		"of no kind":                {message, replaced(t, asRekord, `"kind":"hashedrekord",`, ``), "not read"},
		"of no version":             {message, replaced(t, asRekord, `"apiVersion":"0.0.1",`, ``), "not read"},
		"of a kind that is unknown": {message, replaced(t, asRekord, `"hashedrekord"`, `"rekord"`), "not read"},
		"of a version of the first Rekor's that is unknown": {
			message, replaced(t, asRekord, `"0.0.1"`, `"0.0.3"`), "not read",
		},
		"of the kind of DSSE in another version": {
			envelope, replaced(t, asDSSE, `"0.0.1"`, `"0.0.2"`), "not read",
		},
		"of the kind of in-toto in another version": {
			envelope, replaced(t, asIntoto, `"0.0.2"`, `"0.0.1"`), "not read",
		},
		"that says nothing": {
			message, []byte(`{"apiVersion":"0.0.1","kind":"hashedrekord"}`), "not written as its kind is",
		},
		"that says what is no object": {
			message, []byte(`{"apiVersion":"0.0.1","kind":"hashedrekord","spec":7}`), "not written as its kind is",
		},
		"of a message, with a member more": {
			message, replaced(t, asRekord, `{"data":`, `{"more":1,"data":`), "not written as its kind is",
		},
		"of a message with a digest that is none": {
			message, replaced(t, asRekord, `"value":"`, `"value":"xy`), "not written as its kind is",
		},
		"of a message with no signature": {
			message, replaced(t, asRekord, signed, ``), "not written as its kind is",
		},
		"of a message with a signature that is none": {
			message, replaced(t, asRekord, signed, `!`+signed), "not written as its kind is",
		},
		"of a message with a certificate that is none": {
			message, replaced(t, asRekord, certificate, inBase64([]byte("no certificate"))), "not written as its kind is",
		},
		"of a message with no certificate": {
			message, replaced(t, asRekord, certificate, ``), "not written as its kind is",
		},
		"of an envelope, with a member more": {
			envelope, replaced(t, asDSSE, `{"envelopeHash":`, `{"more":1,"envelopeHash":`), "not written as its kind is",
		},
		"of an envelope with no signature": {
			envelope, replaced(t, asDSSE, one, ``), "not written as its kind is",
		},
		"of an envelope with two signatures": {
			envelope, replaced(t, asDSSE, one, one+`,`+one), "not written as its kind is",
		},
		"of an envelope with a signature that is none": {
			envelope, replaced(t, asDSSE, sealed, `!`+sealed), "not written as its kind is",
		},
		"of an envelope with an empty signature": {
			envelope, replaced(t, asDSSE, sealed, ``), "not written as its kind is",
		},
		"of an envelope with a certificate that is none": {
			envelope, replaced(t, asDSSE, certificate, inBase64([]byte("none"))), "not written as its kind is",
		},
		"of an envelope whose payload is told by a digest that is none": {
			envelope,
			replaced(t, asDSSE, `"payloadHash":{"algorithm":"sha256","value":"`, `"payloadHash":{"algorithm":"sha256","value":"xy`),
			"not written as its kind is",
		},
		"as in-toto, with a member more": {
			envelope, replaced(t, asIntoto, `{"content":`, `{"more":1,"content":`), "not written as its kind is",
		},
		"as in-toto, with no signature": {
			envelope, replaced(t, asIntoto, `"signatures":[{`, `"signatures":[],"none":[{`), "not written as its kind is",
		},
		"as in-toto, with two signatures": {
			envelope, replaced(t, asIntoto, `}]},"hash"`, `},{}]},"hash"`), "not written as its kind is",
		},
		"as in-toto, with a member more after the others": {
			envelope, replaced(t, asIntoto, `"}}}}`, `"}},"more":1}}`), "not written as its kind is",
		},
		"of an envelope, with a member more after the others": {
			envelope, replaced(t, asDSSE, `"}]}}`, `"}],"more":1}}`), "not written as its kind is",
		},
		"of an envelope with a signature that ends as none": {
			envelope, replaced(t, asDSSE, sealed, sealed+`!`), "not written as its kind is",
		},
		"of a message, with a member more after the others": {
			message, replaced(t, asRekord, `"}}}}`, `"}},"more":1}}`), "not written as its kind is",
		},
		"as in-toto, with a signature in base64 once": {
			envelope, replaced(t, asIntoto, inBase64([]byte(sealed)), inBase64([]byte("!"+sealed))),
			"not written as its kind is",
		},
		"as in-toto, with a certificate that is none": {
			envelope, replaced(t, asIntoto, certificate, inBase64([]byte("none"))), "not written as its kind is",
		},
	} {
		for whose, by := range map[string]journal{"of a log": log, "of a log that is not trusted": unknown} {
			t.Run(name+", "+whose, func(t *testing.T) {
				t.Parallel()

				logs, times, err := sigstore.Entered(root, with(refused.bundle, by.first(t, refused.body, 77, now)))
				if err == nil || !strings.Contains(err.Error(), refused.why) || logs != 0 || times != nil {
					t.Errorf("%d logs at %v with %v, where it is refused with %q", logs, times, err, refused.why)
				}
			})
		}
	}

	// Each is an entry that counts before it is changed.
	for name, counted := range map[string]sigstore.Bundle{
		"a message":            with(message, log.first(t, asRekord, 77, now)),
		"an envelope":          with(envelope, log.first(t, asDSSE, 77, now)),
		"an envelope, in-toto": with(envelope, log.first(t, asIntoto, 77, now)),
	} {
		if logs, _, err := sigstore.Entered(root, counted); err != nil || logs != 1 {
			t.Errorf("%s: %d logs with %v", name, logs, err)
		}
	}
}
