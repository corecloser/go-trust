package sigstore

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"
)

var (
	errEntryKind    = errors.New("a log entry is of a kind that is not read")
	errEntryBody    = errors.New("a log entry is not written as its kind is")
	errEntryTwice   = errors.New("the bundle has a log entry twice")
	errEntryNoProof = errors.New("a log entry of the second Rekor comes with no proof")
	errEntryBare    = errors.New("a log entry comes with no promise and no proof")
	errEntryOfOther = errors.New("a log entry is of another signature than the bundle's")
	errEntryNotIn   = errors.New("a proof does not show the entry in the log's tree")
	errEntryTime    = errors.New("a log took the signature at a time its certificate was not good")
	errEntryKey     = errors.New("the certificate's key is of a kind the second Rekor has no entry for")
)

// The kinds of entry read, each with the one version of it read. The first
// three are the first Rekor's; the last is the second's.
const (
	kindRekord     = "hashedrekord/0.0.1"
	kindDSSE       = "dsse/0.0.1"
	kindIntoto     = "intoto/0.0.2"
	kindRekordNext = "hashedrekord/0.0.2"
)

// exact is the largest whole number a log's promise is signed over as
// written: a larger one is signed as the nearest a float holds.
const exact = 1 << 53

// said is what an entry of the first Rekor says it is of: a signature, the
// certificate of the key that made it, and a digest by a hash it names, of
// the content for a message and of the payload for an envelope.
type said struct {
	signature   []byte
	certificate []byte
	envelope    bool
	algorithm   string
	digest      []byte
}

// Entered tells how many logs of a trusted root hold the bundle's
// signature, and when each that promised to took it: the times a log
// signed, which date the signature.
//
// An entry of a log the trusted root has not is passed over, and so is one
// whose promise does not hold. One that is of no kind read, one of another
// signature than the bundle's, one whose proof does not show it in the tree
// of a checkpoint the log signed, and one taken at a time the certificate
// was not good, each refuse the bundle.
func Entered(root Root, bundle Bundle) (int, []time.Time, error) {
	if bundle.Certificate == nil {
		return 0, nil, errNoCertificate
	}

	if (bundle.Message == nil) == (bundle.Envelope == nil) {
		return 0, nil, errContent
	}

	var (
		logs  [][]byte
		dated [][]byte
		times []time.Time
	)

	for place, entry := range bundle.Entries {
		if slices.ContainsFunc(bundle.Entries[:place], func(other Entry) bool {
			return other.Index == entry.Index && bytes.Equal(other.LogID, entry.LogID)
		}) {
			return 0, nil, errEntryTwice
		}

		held, err := entry.held(root, bundle)
		if err != nil {
			return 0, nil, err
		}

		if !held {
			continue
		}

		if !among(logs, entry.LogID) {
			logs = append(logs, entry.LogID)
		}

		// A promise that got here holds: it is the log's signature over
		// the time.
		if entry.Promise != nil && !among(dated, entry.LogID) {
			dated = append(dated, entry.LogID)
			times = append(times, time.Unix(entry.Time, 0))
		}
	}

	return len(logs), times, nil
}

func among(logs [][]byte, log []byte) bool {
	return slices.ContainsFunc(logs, func(other []byte) bool { return bytes.Equal(other, log) })
}

// held tells whether a log of the trusted root holds the bundle's signature
// by this entry, and refuses an entry that is not what it has to be. The
// entry is read whatever log it is of.
func (e *Entry) held(root Root, bundle Bundle) (bool, error) {
	kind, entry, err := readBody(e.Body)
	if err != nil {
		return false, err
	}

	if e.Promise == nil && e.Proof == nil {
		return false, errEntryBare
	}

	held, err := e.heldByLog(root, kind, entry, bundle)
	if err != nil || !held {
		return false, err
	}

	// A log that dates nothing says zero.
	if at := time.Unix(e.Time, 0); e.Time != 0 &&
		(at.Before(bundle.Certificate.NotBefore) || at.After(bundle.Certificate.NotAfter)) {
		return false, errEntryTime
	}

	return true, nil
}

// heldByLog tells whether the log the entry names holds the bundle's
// signature by it. A trusted root may list one log under two keys: each is
// tried, and the entry is the log's under either. What refuses it under the
// first refuses the bundle only when it is the log's under none.
func (e *Entry) heldByLog(root Root, kind string, entry said, bundle Bundle) (bool, error) {
	var refused error

	for _, log := range root.Logs {
		if !bytes.Equal(log.ID, e.LogID) {
			continue
		}

		var (
			held bool
			err  error
		)

		if kind == kindRekordNext {
			held, err = e.heldBySecond(log, bundle)
		} else {
			held, err = e.heldByFirst(log, entry, bundle)
		}

		if held && err == nil {
			return true, nil
		}

		if refused == nil {
			refused = err
		}
	}

	return false, refused
}

// heldByFirst tells whether the first Rekor holds the bundle's signature by
// this entry: what the entry says is the bundle's, and the log promised it,
// proved it, or both.
func (e *Entry) heldByFirst(log Log, entry said, bundle Bundle) (bool, error) {
	// A promise that does not hold is no word of the log's: the entry is
	// passed over as one of a log that is not known is.
	if e.Promise != nil && !e.promised(log) {
		return false, nil
	}

	if !entry.sameAs(bundle) {
		return false, errEntryOfOther
	}

	if e.Proof == nil {
		return true, nil
	}

	tree, err := ReadCheckpoint(log, e.Proof.Checkpoint)
	if err != nil {
		return false, err
	}

	if !e.Proof.Proves(e.Body, tree) {
		return false, errEntryNotIn
	}

	return true, nil
}

// heldBySecond tells whether the second Rekor holds the bundle's signature
// by this entry: it is the entry written for this signature and no other,
// where the proof says it is, in the tree of a checkpoint the log signed.
func (e *Entry) heldBySecond(log Log, bundle Bundle) (bool, error) {
	if e.Proof == nil {
		return false, errEntryNoProof
	}

	// The second Rekor promises nothing: a promise is not its own.
	if e.Promise != nil {
		return false, nil
	}

	entered, err := bundle.entered()
	if err != nil {
		return false, err
	}

	if !bytes.Equal(e.Body, entered) || e.Proof.Index != e.Index {
		return false, errEntryOfOther
	}

	tree, err := ReadNamedCheckpoint(log, e.Proof.Checkpoint)
	if err != nil {
		return false, err
	}

	if !e.Proof.Proves(e.Body, tree) {
		return false, errEntryNotIn
	}

	return true, nil
}

// promised tells whether the log signed that it took the entry at the time
// the entry says, with a key the trusted root trusts at that time. What it
// signed is the entry, the time, the log and the place, as canonical JSON
// writes them.
func (e *Entry) promised(log Log) bool {
	if e.Index > exact || e.Time > exact {
		return false
	}

	signed := `{"body":"` + base64.StdEncoding.EncodeToString(e.Body) +
		`","integratedTime":` + strconv.FormatInt(e.Time, 10) +
		`,"logID":"` + hex.EncodeToString(e.LogID) +
		`","logIndex":` + strconv.FormatInt(e.Index, 10) + `}`

	if !log.Valid.Holds(time.Unix(e.Time, 0)) {
		return false
	}

	// A promise is all an ML-DSA key is verified for: signedMessage, which
	// checkpoints are held with too, knows none.
	if held, lattice := log.Key.(*mldsa.PublicKey); lattice {
		return mldsa.Verify(held, []byte(signed), e.Promise, nil) == nil
	}

	return signedMessage(log.Key, []byte(signed), e.Promise) == nil
}

// readBody reads what kind an entry is of, and what one of the first Rekor
// says it is of. One of the second says nothing that is read: it is held to
// what the log has to hold for the bundle, whole.
func readBody(body []byte) (string, said, error) {
	var wire wireBody

	if err := json.Unmarshal(body, &wire, json.RejectUnknownMembers(true)); err != nil {
		return "", said{}, fmt.Errorf("%w: %w", errEntryBody, err)
	}

	kind := wire.Kind + "/" + wire.APIVersion

	switch kind {
	case kindRekord, kindDSSE, kindIntoto:
		entered, err := readSaid(kind, wire.Spec)

		return kind, entered, err
	case kindRekordNext:
		return kind, said{}, nil
	default:
		return "", said{}, fmt.Errorf("%w: %q", errEntryKind, kind)
	}
}

// readSaid reads an entry of the first Rekor, of each of its kinds.
func readSaid(kind string, spec jsontext.Value) (said, error) {
	var (
		read        said
		hash        wireHash
		certificate []byte
		err         error
	)

	switch kind {
	case kindRekord:
		var wire wireRekord

		err = json.Unmarshal(spec, &wire, json.RejectUnknownMembers(true))
		hash, certificate, read.signature = wire.Data.Hash, wire.Signature.PublicKey.Content, wire.Signature.Content
	case kindDSSE:
		var wire wireDSSE

		if err = json.Unmarshal(spec, &wire, json.RejectUnknownMembers(true)); err == nil && len(wire.Signatures) == 1 {
			hash, certificate, read.envelope = wire.PayloadHash, wire.Signatures[0].Verifier, true
			read.signature, err = base64.StdEncoding.DecodeString(wire.Signatures[0].Signature)
		}
	default:
		var wire wireIntoto

		if err = json.Unmarshal(spec, &wire, json.RejectUnknownMembers(true)); err == nil &&
			len(wire.Content.Envelope.Signatures) == 1 {
			by := wire.Content.Envelope.Signatures[0]
			hash, certificate, read.envelope = wire.Content.PayloadHash, by.PublicKey, true
			// The signature is in base64 twice over: as the envelope has
			// it, then as bytes are written.
			read.signature, err = base64.StdEncoding.DecodeString(string(by.Sig))
		}
	}

	if err != nil {
		return said{}, fmt.Errorf("%w: %w", errEntryBody, err)
	}

	block, _ := pem.Decode(certificate)
	if block == nil || len(read.signature) == 0 {
		return said{}, errEntryBody
	}

	read.certificate, read.algorithm = block.Bytes, hash.Algorithm

	if read.digest, err = hex.DecodeString(hash.Value); err != nil {
		return said{}, errEntryBody
	}

	return read, nil
}

// sameAs tells whether an entry of the first Rekor is of the bundle's
// signature: the same signature, by the same certificate, over the same
// content by the same hash, or over the same payload by its SHA-256.
func (s *said) sameAs(bundle Bundle) bool {
	if !bytes.Equal(s.certificate, bundle.Certificate.Raw) {
		return false
	}

	if signed := bundle.Message; signed != nil {
		return !s.envelope && s.algorithm == digestNames()[signed.Hash] && bytes.Equal(s.digest, signed.Digest) &&
			bytes.Equal(s.signature, signed.Signature)
	}

	payload := sha256.Sum256(bundle.Envelope.Payload)

	return s.envelope && s.algorithm == digestNames()[crypto.SHA256] && bytes.Equal(s.digest, payload[:]) &&
		bytes.Equal(s.signature, bundle.Envelope.Signature)
}

// entered is the entry the second Rekor holds for the bundle's signature,
// as canonical JSON writes it: the signature, the certificate, how its key
// signs, and the digest signed, which is the content's for a message and
// what an envelope's signature is over for an envelope.
func (b *Bundle) entered() ([]byte, error) {
	key := b.Certificate.PublicKey
	hash := hashOf(key)

	var details string

	switch held := key.(type) {
	case *ecdsa.PublicKey:
		details = map[elliptic.Curve]string{
			elliptic.P256(): "PKIX_ECDSA_P256_SHA_256",
			elliptic.P384(): "PKIX_ECDSA_P384_SHA_384",
			elliptic.P521(): "PKIX_ECDSA_P521_SHA_512",
		}[held.Curve]
	case *rsa.PublicKey:
		details = map[int]string{
			2048: "PKIX_RSA_PKCS1V15_2048_SHA256",
			3072: "PKIX_RSA_PKCS1V15_3072_SHA256",
			4096: "PKIX_RSA_PKCS1V15_4096_SHA256",
		}[held.N.BitLen()]
	case ed25519.PublicKey:
		details = "PKIX_ED25519_PH"
	}

	var name string

	for named, of := range hashesByName() {
		if of == hash {
			name = named
		}
	}

	if details == "" {
		return nil, errEntryKey
	}

	var digest, signature []byte

	if signed := b.Message; signed != nil {
		digest, signature = signed.Digest, signed.Signature
	} else {
		over := hash.New()
		over.Write(encoded(b.Envelope))
		digest, signature = over.Sum(nil), b.Envelope.Signature
	}

	text := base64.StdEncoding.EncodeToString

	return []byte(`{"apiVersion":"0.0.2","kind":"hashedrekord","spec":{"hashedRekordV002":{"data":{"algorithm":"` +
		name + `","digest":"` + text(digest) + `"},"signature":{"content":"` + text(signature) +
		`","verifier":{"keyDetails":"` + details + `","x509Certificate":{"rawBytes":"` +
		text(b.Certificate.Raw) + `"}}}}}}`), nil
}
