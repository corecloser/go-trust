package sigstore

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strconv"
)

// The type of the one payload an envelope is read with: an in-toto statement.
const statementType = "application/vnd.in-toto+json"

// A statement lists no more subjects than this, and a subject no more
// digests.
const (
	mostSubjects = 1024
	mostDigests  = 32
)

var (
	errDigest       = errors.New("the content is named by no SHA-256, SHA-384 or SHA-512 of that length")
	errOtherContent = errors.New("it signs other content, or the same named by another digest")
	errSignature    = errors.New("the signature is not the certificate's key's over it")
	errKeyKind      = errors.New("the certificate's key is of a kind that does not sign this")
	errPayloadType  = errors.New("its envelope holds no in-toto statement")
	errStatement    = errors.New("its statement is none")
	errSubjects     = errors.New("its statement lists more subjects or digests than one may")
	errNotSubject   = errors.New("its statement is not about the content")
)

// The hashes content is named by, each by the name a statement and an entry
// of the first Rekor have for it.
func digestNames() map[crypto.Hash]string {
	return map[crypto.Hash]string{
		crypto.SHA256: "sha256",
		crypto.SHA384: "sha384",
		crypto.SHA512: "sha512",
	}
}

// Statement is what an envelope signed about the content: the type of a
// predicate, and the predicate as it was signed, nil when there is none. The
// zero value is what a signature over the content itself states.
type Statement struct {
	Type      string
	Predicate []byte
}

// Signed tells whether a bundle's signature is its certificate's key's over
// the content a digest names, and returns what it states of it. A message
// signature is over the digest itself, so the content is named by the hash
// the key signs over. An envelope is over a statement, which has to list the
// content among its subjects by that digest.
//
// An ECDSA key signs over the hash of its curve, and an RSA key of 2048,
// 3072 or 4096 bits over SHA-256 with the padding of PKCS #1 v1.5: one of
// another size signs nothing. An Ed25519 key signs an envelope as it is, and
// a digest as Ed25519ph does, which is over a SHA-512.
//
// The digest is a SHA-256, a SHA-384 or a SHA-512, whole: anything shorter
// names no content, whatever a statement lists. What kind of statement an
// envelope says it holds, its _type, is not looked at.
func Signed(bundle Bundle, hash crypto.Hash, digest []byte) (Statement, error) {
	if bundle.Certificate == nil {
		return Statement{}, errNoCertificate
	}

	if !slices.Contains([]crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512}, hash) ||
		len(digest) != hash.Size() {
		return Statement{}, errDigest
	}

	key := bundle.Certificate.PublicKey

	switch {
	case bundle.Message != nil:
		if bundle.Message.Hash != hash || !bytes.Equal(bundle.Message.Digest, digest) {
			return Statement{}, errOtherContent
		}

		return Statement{}, signedDigest(key, hash, digest, bundle.Message.Signature)
	case bundle.Envelope != nil:
		if bundle.Envelope.PayloadType != statementType {
			return Statement{}, fmt.Errorf("%w: %q", errPayloadType, bundle.Envelope.PayloadType)
		}

		if err := signedMessage(key, encoded(bundle.Envelope), bundle.Envelope.Signature); err != nil {
			return Statement{}, err
		}

		return readStatement(bundle.Envelope.Payload, hash, digest)
	default:
		return Statement{}, errContent
	}
}

// encoded is what the signature of an envelope is over: DSSE's
// pre-authentication encoding of the payload and its type.
func encoded(envelope *Envelope) []byte {
	var message bytes.Buffer

	message.WriteString("DSSEv1 ")
	message.WriteString(strconv.Itoa(len(envelope.PayloadType)))
	message.WriteByte(' ')
	message.WriteString(envelope.PayloadType)
	message.WriteByte(' ')
	message.WriteString(strconv.Itoa(len(envelope.Payload)))
	message.WriteByte(' ')
	message.Write(envelope.Payload)

	return message.Bytes()
}

// hashOf is the hash a key signs a digest of, and none for a key of a kind
// not verified.
func hashOf(key crypto.PublicKey) crypto.Hash {
	switch held := key.(type) {
	case *ecdsa.PublicKey:
		return map[elliptic.Curve]crypto.Hash{
			elliptic.P256(): crypto.SHA256,
			elliptic.P384(): crypto.SHA384,
			elliptic.P521(): crypto.SHA512,
		}[held.Curve]
	case *rsa.PublicKey:
		if !sized(held) {
			return 0
		}

		return crypto.SHA256
	case ed25519.PublicKey:
		return crypto.SHA512
	default:
		return 0
	}
}

func signedDigest(key crypto.PublicKey, hash crypto.Hash, digest, signature []byte) error {
	if hash == 0 || hash != hashOf(key) {
		return errKeyKind
	}

	var holds bool

	switch held := key.(type) {
	case *ecdsa.PublicKey:
		holds = ecdsa.VerifyASN1(held, digest, signature)
	case *rsa.PublicKey:
		holds = rsa.VerifyPKCS1v15(held, hash, digest, signature) == nil
	case ed25519.PublicKey:
		holds = ed25519.VerifyWithOptions(held, digest, signature, &ed25519.Options{Hash: hash}) == nil
	}

	if !holds {
		return errSignature
	}

	return nil
}

func signedMessage(key crypto.PublicKey, message, signature []byte) error {
	if held, pure := key.(ed25519.PublicKey); pure {
		if !ed25519.Verify(held, message, signature) {
			return errSignature
		}

		return nil
	}

	hash := hashOf(key)
	if hash == 0 {
		return errKeyKind
	}

	hasher := hash.New()
	hasher.Write(message)

	return signedDigest(key, hash, hasher.Sum(nil), signature)
}

// The in-toto statement and its subjects, each with every member it has: one
// left out here is one refused.

type wireSubject struct {
	Name             string            `json:"name"`
	URI              string            `json:"uri"`
	Digest           map[string]string `json:"digest"`
	Content          []byte            `json:"content"`
	DownloadLocation string            `json:"downloadLocation"`
	MediaType        string            `json:"mediaType"`
	Annotations      jsontext.Value    `json:"annotations"`
}

type wireStatement struct {
	//nolint:tagliatelle // The member's name in an in-toto statement.
	Type          string         `json:"_type"`
	Subject       []wireSubject  `json:"subject"`
	PredicateType string         `json:"predicateType"`
	Predicate     jsontext.Value `json:"predicate"`
}

// members is a JSON value that is an object, or that is not there.
func members(value jsontext.Value) bool {
	return len(value) == 0 || value.Kind() == 'n' || value.Kind() == '{'
}

// readStatement reads the statement an envelope signed, and holds it to the
// content: one of its subjects has the digest, under the name of its hash.
func readStatement(payload []byte, hash crypto.Hash, digest []byte) (Statement, error) {
	var wire wireStatement

	if err := json.Unmarshal(payload, &wire, json.RejectUnknownMembers(true)); err != nil {
		return Statement{}, fmt.Errorf("%w: %w", errStatement, err)
	}

	if !members(wire.Predicate) {
		return Statement{}, errStatement
	}

	name := digestNames()[hash]

	about, err := listed(wire.Subject, name, digest)
	if err != nil {
		return Statement{}, err
	}

	if !about || name == "" {
		return Statement{}, errNotSubject
	}

	stated := Statement{Type: wire.PredicateType}

	if len(wire.Predicate) > 0 && wire.Predicate.Kind() == '{' {
		stated.Predicate = wire.Predicate
	}

	return stated, nil
}

// listed tells whether a digest is one of a subject's, under a name, and
// refuses subjects that are not well formed, whichever has the digest.
func listed(subjects []wireSubject, name string, digest []byte) (bool, error) {
	if len(subjects) > mostSubjects {
		return false, errSubjects
	}

	var about bool

	for _, subject := range subjects {
		if !members(subject.Annotations) {
			return false, errStatement
		}

		if len(subject.Digest) > mostDigests {
			return false, errSubjects
		}

		for algorithm, stated := range subject.Digest {
			read, err := hex.DecodeString(stated)
			if err != nil {
				return false, fmt.Errorf("%w: a digest of %q: %w", errStatement, subject.Name, err)
			}

			if algorithm == name && bytes.Equal(read, digest) {
				about = true
			}
		}
	}

	return about, nil
}
