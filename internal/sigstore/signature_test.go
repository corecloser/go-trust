package sigstore_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.farcloser.world/trust/internal/sigstore"
)

const inToto = "application/vnd.in-toto+json"

const content = "what is signed\n"

// holder is a key and the certificate that holds it.
type holder struct {
	key         crypto.Signer
	certificate *x509.Certificate
}

// held is a new key of a kind, in a certificate it signed itself: who
// issued a certificate is not what is tested here.
func held(t *testing.T, kind string) holder {
	t.Helper()

	var (
		key crypto.Signer
		err error
	)

	switch kind {
	case "P-256":
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "P-384":
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "P-521":
		key, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case "RSA":
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	default:
		_, key, err = ed25519.GenerateKey(rand.Reader)
	}

	if err != nil {
		t.Fatal(err)
	}

	return certified(t, kind, key)
}

// factored is a new RSA key of a size, in a certificate it signed itself.
func factored(t *testing.T, bits int) holder {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}

	return certified(t, "RSA", key)
}

func certified(t *testing.T, kind string, key crypto.Signer) holder {
	t.Helper()

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: kind},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}

	raw, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}

	certificate, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}

	return holder{key: key, certificate: certificate}
}

// small is a key on P-224, which no certificate of ours is made for: it is
// held by one that says nothing else.
func small(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	return key
}

func sum(hash crypto.Hash, of []byte) []byte {
	hasher := hash.New()
	hasher.Write(of)

	return hasher.Sum(nil)
}

// sign is a key's signature over a message: over its digest by a hash, or
// over the message itself with none.
func (h holder) sign(t *testing.T, hash crypto.Hash, message []byte) []byte {
	t.Helper()

	if hash != 0 {
		message = sum(hash, message)
	}

	signature, err := h.key.Sign(rand.Reader, message, hash)
	if err != nil {
		t.Fatal(err)
	}

	return signature
}

// message is a bundle whose key signed a digest of the content.
func (h holder) message(t *testing.T, hash crypto.Hash) sigstore.Bundle {
	t.Helper()

	return sigstore.Bundle{
		Certificate: h.certificate,
		Message: &sigstore.Message{
			Hash:      hash,
			Digest:    sum(hash, []byte(content)),
			Signature: h.sign(t, hash, []byte(content)),
		},
	}
}

func encoded(payloadType string, payload []byte) []byte {
	return fmt.Appendf(nil, "DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(payload), payload)
}

// envelope is a bundle whose key signed a payload as DSSE has it signed,
// over a hash, or over none for a key that signs the message itself.
func (h holder) envelope(t *testing.T, hash crypto.Hash, payload string) sigstore.Bundle {
	t.Helper()

	return sigstore.Bundle{
		Certificate: h.certificate,
		Envelope: &sigstore.Envelope{
			PayloadType: inToto,
			Payload:     []byte(payload),
			Signature:   h.sign(t, hash, encoded(inToto, []byte(payload))),
		},
	}
}

// about is a statement with the content as a subject, by its SHA-256.
func about(rest string) string {
	return `{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"it","digest":{"sha256":"` +
		hex.EncodeToString(sum(crypto.SHA256, []byte(content))) + `"}}]` + rest + `}`
}

// A message signature holds when the certificate's key signed the digest
// asked about, over the hash a key of its kind signs over, which for an
// Ed25519 key is the SHA-512 of Ed25519ph, and states nothing.
func TestAMessageSignedIsHeld(t *testing.T) {
	t.Parallel()

	for kind, hash := range map[string]crypto.Hash{
		"P-256": crypto.SHA256,
		"P-384": crypto.SHA384,
		"P-521": crypto.SHA512,
		"RSA":   crypto.SHA256,
		"EdDSA": crypto.SHA512,
	} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()

			stated, err := sigstore.Signed(held(t, kind).message(t, hash), hash, sum(hash, []byte(content)))
			if err != nil || stated.Type != "" || stated.Predicate != nil {
				t.Errorf("held with %v, stating %+v", err, stated)
			}
		})
	}
}

// An RSA key signs at the sizes the sigstore projects sign with, 2048, 3072
// and 4096 bits, and at no other: a digest and an envelope alike.
func TestAnRSAKeySignsAtThreeSizesAndNoOther(t *testing.T) {
	t.Parallel()

	digest := sum(crypto.SHA256, []byte(content))

	for bits, holds := range map[int]bool{1024: false, 2040: false, 2048: true, 3072: true, 4096: true} {
		t.Run(strconv.Itoa(bits), func(t *testing.T) {
			t.Parallel()

			signer := factored(t, bits)

			if _, err := sigstore.Signed(
				signer.message(t, crypto.SHA256),
				crypto.SHA256,
				digest,
			); (err == nil) != holds {
				t.Errorf("a digest signed: %v", err)
			}

			if _, err := sigstore.Signed(
				signer.envelope(t, crypto.SHA256, about("")), crypto.SHA256, digest,
			); (err == nil) != holds {
				t.Errorf("an envelope signed: %v", err)
			}
		})
	}
}

// The content is named by a whole digest: a statement that lists a shorter
// one, or none, is about no content, though what is asked about is as short.
func TestADigestThatIsNotWholeNamesNoContent(t *testing.T) {
	t.Parallel()

	signer := held(t, "P-256")

	for name, short := range map[string][]byte{
		"an empty digest":      {},
		"a digest of four":     {1, 2, 3, 4},
		"a digest and a byte":  append(sum(crypto.SHA256, []byte(content)), 0),
		"a digest of another":  sum(crypto.SHA384, []byte(content)),
		"no digest whatsoever": nil,
	} {
		statement := `{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"it","digest":{"sha256":"` +
			hex.EncodeToString(short) + `"}}]}`

		if _, err := sigstore.Signed(
			signer.envelope(t, crypto.SHA256, statement), crypto.SHA256, short,
		); err == nil || !strings.Contains(err.Error(), "of that length") {
			t.Errorf("%s: held with %v", name, err)
		}
	}

	for name, hash := range map[string]crypto.Hash{"no hash": 0, "SHA-1": crypto.SHA1, "SHA3-256": crypto.SHA3_256} {
		if _, err := sigstore.Signed(
			signer.envelope(t, crypto.SHA256, about("")), hash, sum(crypto.SHA256, []byte(content)),
		); err == nil || !strings.Contains(err.Error(), "of that length") {
			t.Errorf("content named under %s: held with %v", name, err)
		}
	}
}

// A message signature is refused over other content, the same content named
// by another digest, a signature that is altered or another key's, a hash
// that is not the one a key of its kind signs over, and an Ed25519 key's
// signature of the digest as a message, which is not how one signs a digest.
func TestAMessageNotSignedIsRefused(t *testing.T) {
	t.Parallel()

	signer := held(t, "P-256")
	whole := signer.message(t, crypto.SHA256)
	digest := sum(crypto.SHA256, []byte(content))

	change := func(changed func(*sigstore.Bundle)) sigstore.Bundle {
		bundle := whole
		message := *whole.Message
		bundle.Message = &message
		changed(&bundle)

		return bundle
	}

	for name, refused := range map[string]struct {
		bundle sigstore.Bundle
		hash   crypto.Hash
		digest []byte
		wants  string
	}{
		"other content":     {whole, crypto.SHA256, sum(crypto.SHA256, []byte("other")), "other content"},
		"another digest":    {whole, crypto.SHA512, sum(crypto.SHA512, []byte(content)), "other content"},
		"another hash said": {whole, crypto.SHA512, digest, "of that length"},
		"a signature altered": {change(func(bundle *sigstore.Bundle) {
			bundle.Message.Signature = append([]byte{}, bundle.Message.Signature...)
			bundle.Message.Signature[len(bundle.Message.Signature)-1] ^= 1
		}), crypto.SHA256, digest, "not the certificate's key's"},
		"another key's signature": {change(func(bundle *sigstore.Bundle) {
			bundle.Certificate = held(t, "P-256").certificate
		}), crypto.SHA256, digest, "not the certificate's key's"},
		"a signature over the content itself": {change(func(bundle *sigstore.Bundle) {
			bundle.Message.Signature = signer.sign(t, crypto.SHA256, digest)
		}), crypto.SHA256, digest, "not the certificate's key's"},
		"a key on P-256 over a SHA-384": {
			signer.message(t, crypto.SHA384), crypto.SHA384, sum(crypto.SHA384, []byte(content)), "does not sign this",
		},
		"a key on P-384 over a SHA-256": {
			held(t, "P-384").message(t, crypto.SHA256), crypto.SHA256, digest, "does not sign this",
		},
		"an RSA key over a SHA-512": {
			held(t, "RSA").message(t, crypto.SHA512), crypto.SHA512, sum(crypto.SHA512, []byte(content)), "does not sign this",
		},
		"an Ed25519 key": {change(func(bundle *sigstore.Bundle) {
			other := held(t, "EdDSA")
			bundle.Certificate = other.certificate
			bundle.Message.Signature = other.sign(t, 0, []byte(content))
		}), crypto.SHA256, digest, "does not sign this"},
		"an Ed25519 key's signature of the digest as a message": {func() sigstore.Bundle {
			other := held(t, "EdDSA")
			bundle := other.message(t, crypto.SHA512)
			bundle.Message.Signature = other.sign(t, 0, sum(crypto.SHA512, []byte(content)))

			return bundle
		}(), crypto.SHA512, sum(crypto.SHA512, []byte(content)), "not the certificate's key's"},
		"an Ed25519 key over a SHA-256": {
			held(t, "EdDSA").message(t, crypto.SHA512), crypto.SHA256, digest, "other content",
		},
		"an Ed25519 key over no hash": {change(func(bundle *sigstore.Bundle) {
			other := held(t, "EdDSA")
			bundle.Certificate = other.certificate
			bundle.Message.Hash = 0
			bundle.Message.Signature = other.sign(t, 0, digest)
		}), 0, digest, "of that length"},
		"an RSA signature altered": {func() sigstore.Bundle {
			bundle := held(t, "RSA").message(t, crypto.SHA256)
			bundle.Message.Signature[0] ^= 1

			return bundle
		}(), crypto.SHA256, digest, "not the certificate's key's"},
		"a key on a curve no hash goes with": {change(func(bundle *sigstore.Bundle) {
			bundle.Certificate = &x509.Certificate{PublicKey: small(t).Public()}
		}), crypto.SHA256, digest, "does not sign this"},
		"such a key's own signature of the digest, by no hash": {change(func(bundle *sigstore.Bundle) {
			other := small(t)

			signature, err := ecdsa.SignASN1(rand.Reader, other, digest)
			if err != nil {
				t.Fatal(err)
			}

			bundle.Certificate = &x509.Certificate{PublicKey: other.Public()}
			bundle.Message.Hash = 0
			bundle.Message.Signature = signature
		}), 0, digest, "of that length"},
		"no hash at all": {change(func(bundle *sigstore.Bundle) {
			bundle.Message.Hash = 0
		}), 0, digest, "of that length"},
		"no certificate": {change(func(bundle *sigstore.Bundle) {
			bundle.Certificate = nil
		}), crypto.SHA256, digest, "no certificate"},
		"no signature of either kind": {change(func(bundle *sigstore.Bundle) {
			bundle.Message = nil
		}), crypto.SHA256, digest, "not exactly one"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := sigstore.Signed(refused.bundle, refused.hash, refused.digest)
			if err == nil || !strings.Contains(err.Error(), refused.wants) {
				t.Errorf("held with %v, where it is refused with %q", err, refused.wants)
			}
		})
	}
}

// An envelope holds when the certificate's key signed its payload as DSSE
// has it signed, and the statement it holds lists the content: the type of
// its predicate is returned, and the predicate byte for byte.
func TestAnEnvelopeSignedIsHeld(t *testing.T) {
	t.Parallel()

	const predicate = `{ "built" : 1.0, "by":[1e2,"\u0041"] }`

	for kind, hash := range map[string]crypto.Hash{
		"P-256": crypto.SHA256,
		"P-384": crypto.SHA384,
		"RSA":   crypto.SHA256,
		"EdDSA": 0,
	} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()

			bundle := held(t, kind).envelope(t, hash, about(`,"predicateType":"a type","predicate":`+predicate))

			stated, err := sigstore.Signed(bundle, crypto.SHA256, sum(crypto.SHA256, []byte(content)))
			if err != nil || stated.Type != "a type" || string(stated.Predicate) != predicate {
				t.Errorf("held with %v, stating %q: %s", err, stated.Type, stated.Predicate)
			}
		})
	}

	signer := held(t, "P-256")
	sha512 := hex.EncodeToString(sum(crypto.SHA512, []byte(content)))

	for name, held := range map[string]struct {
		statement string
		hash      crypto.Hash
	}{
		"no predicate":     {about(`,"predicateType":"a type"`), crypto.SHA256},
		"a null predicate": {about(`,"predicateType":"a type","predicate":null`), crypto.SHA256},
		"a subject among others, by one digest among others, in capitals": {`{"subject":[
			{"name":"another","digest":{"sha512":"00"},"annotations":{"a":1},"uri":"u","mediaType":"m","downloadLocation":"d","content":"AA=="},
			{"digest":{"sha256":"00","sha512":"` + strings.ToUpper(sha512) + `"},"annotations":null}
		],"predicateType":"a type"}`, crypto.SHA512},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			stated, err := sigstore.Signed(
				signer.envelope(t, crypto.SHA256, held.statement),
				held.hash,
				sum(held.hash, []byte(content)),
			)
			if err != nil || stated.Type != "a type" || stated.Predicate != nil {
				t.Errorf("held with %v, stating %q: %s", err, stated.Type, stated.Predicate)
			}
		})
	}
}

// An envelope is refused when it holds another type of payload, when its
// signature is not over the payload as DSSE has it signed, when its
// statement is none, lists too much, or is not about the content.
func TestAnEnvelopeNotSignedIsRefused(t *testing.T) {
	t.Parallel()

	signer := held(t, "P-256")
	digest := sum(crypto.SHA256, []byte(content))
	sha256 := hex.EncodeToString(digest)

	change := func(payload string, changed func(*sigstore.Envelope)) sigstore.Bundle {
		bundle := signer.envelope(t, crypto.SHA256, payload)
		changed(bundle.Envelope)

		return bundle
	}

	stating := func(payload string) sigstore.Bundle { return signer.envelope(t, crypto.SHA256, payload) }

	for name, refused := range map[string]struct {
		bundle sigstore.Bundle
		wants  string
	}{
		"another type of payload": {change(about(""), func(envelope *sigstore.Envelope) {
			envelope.PayloadType = "text/plain"
			envelope.Signature = signer.sign(t, crypto.SHA256, encoded("text/plain", envelope.Payload))
		}), "no in-toto statement"},
		"a signature over the payload alone": {change(about(""), func(envelope *sigstore.Envelope) {
			envelope.Signature = signer.sign(t, crypto.SHA256, envelope.Payload)
		}), "not the certificate's key's"},
		"a payload altered": {change(about(""), func(envelope *sigstore.Envelope) {
			envelope.Payload = []byte(about(`,"predicateType":"another"`))
		}), "not the certificate's key's"},
		"a signature by an Ed25519 key altered": {func() sigstore.Bundle {
			bundle := held(t, "EdDSA").envelope(t, 0, about(""))
			bundle.Envelope.Signature[0] ^= 1

			return bundle
		}(), "not the certificate's key's"},

		"a key on a curve no hash goes with": {func() sigstore.Bundle {
			bundle := stating(about(""))
			bundle.Certificate = &x509.Certificate{PublicKey: small(t).Public()}

			return bundle
		}(), "does not sign this"},
		"a statement that is no JSON":    {stating("it"), "statement is none"},
		"a statement that is a list":     {stating("[]"), "statement is none"},
		"an unknown member":              {stating(about(`,"other":1`)), "statement is none"},
		"an unknown member of a subject": {stating(`{"subject":[{"digest":{"sha256":"` + sha256 + `"},"other":1}]}`), "statement is none"},
		"a member twice":                 {stating(about(`,"predicateType":"a","predicateType":"b"`)), "statement is none"},
		"a predicate that is a list":     {stating(about(`,"predicate":[]`)), "statement is none"},
		"a predicate that is a string":   {stating(about(`,"predicate":"{}"`)), "statement is none"},
		"annotations that are a list":    {stating(`{"subject":[{"digest":{"sha256":"` + sha256 + `"},"annotations":[]}]}`), "statement is none"},
		"a digest that is no hexadecimal": {
			stating(`{"subject":[{"digest":{"sha256":"` + sha256 + `"}},{"digest":{"sha1":"none"}}]}`), "statement is none",
		},

		"no subject":               {stating(`{"predicateType":"a type"}`), "not about the content"},
		"a subject with no digest": {stating(`{"subject":[{"name":"it"}]}`), "not about the content"},
		"another digest":           {stating(`{"subject":[{"digest":{"sha256":"00"}}]}`), "not about the content"},
		"the digest under another name": {
			stating(`{"subject":[{"digest":{"sha512":"` + sha256 + `"}}]}`), "not about the content",
		},
		"too many subjects": {
			stating(`{"subject":[` + strings.Repeat(`{"digest":{"sha256":"`+sha256+`"}},`, 1024) + `{}]}`), "more subjects or digests",
		},
		"too many digests": {stating(`{"subject":[{"digest":{"sha256":"` + sha256 + `"` + func() string {
			var more strings.Builder

			for index := range 32 {
				fmt.Fprintf(&more, `,"other%d":"00"`, index)
			}

			return more.String()
		}() + `}}]}`), "more subjects or digests"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := sigstore.Signed(refused.bundle, crypto.SHA256, digest)
			if err == nil || !strings.Contains(err.Error(), refused.wants) {
				t.Errorf("held with %v, where it is refused with %q", err, refused.wants)
			}
		})
	}

	// As many subjects and digests as one may list are held.
	most := `{"subject":[` + strings.Repeat(`{},`, 1023) + `{"digest":{"sha256":"` + sha256 + `"` + func() string {
		var more strings.Builder

		for index := range 31 {
			fmt.Fprintf(&more, `,"other%d":"00"`, index)
		}

		return more.String()
	}() + `}}]}`

	if _, err := sigstore.Signed(stating(most), crypto.SHA256, digest); err != nil {
		t.Errorf("as many subjects and digests as one may list: %v", err)
	}

	// A statement about the content by a hash that is asked about by another.
	if _, err := sigstore.Signed(stating(about("")), crypto.SHA512, sum(crypto.SHA512, []byte(content))); err == nil ||
		!strings.Contains(err.Error(), "not about the content") {
		t.Errorf("content named by another digest than the statement's: %v", err)
	}
}
