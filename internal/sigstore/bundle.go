package sigstore

import (
	"crypto"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"fmt"
)

// The media types of a bundle: its versions 0.1, 0.2, and 0.3 under the two
// names that one has.
const (
	bundle1    = "application/vnd.dev.sigstore.bundle+json;version=0.1"
	bundle2    = "application/vnd.dev.sigstore.bundle+json;version=0.2"
	bundle3    = "application/vnd.dev.sigstore.bundle.v0.3+json"
	bundle3Old = "application/vnd.dev.sigstore.bundle+json;version=0.3"
)

// A bundle holds no more of each than this.
const most = 32

// A proof has no more hashes than a tree of 2^63 entries is high, and each
// is a SHA-256.
const (
	highest  = 63
	hashSize = 32
)

// ErrKeyed is a bundle signed with a key that it names, and no certificate.
var ErrKeyed = errors.New("it is signed with a key, and no certificate names who holds it")

var (
	errBundleMediaType = errors.New("it is no bundle of version 0.1, 0.2 or 0.3")
	errSigner          = errors.New("it comes with not exactly one of a certificate, a certificate chain and a key")
	errChain           = errors.New("it comes with a certificate chain, which a bundle of version 0.3 does not")
	errNoCertificate   = errors.New("it has no certificate")
	errContent         = errors.New("it holds not exactly one of a message signature and an envelope")
	errMessage         = errors.New("its message signature is over no SHA-256, SHA-384 or SHA-512 of that length")
	errNoSignature     = errors.New("it has no signature")
	errSignatures      = errors.New("its envelope has not exactly one signature")
	errTooMany         = errors.New("it holds more log entries or timestamps than a bundle may")
	errEntry           = errors.New("a log entry has no body, no log, no kind, or a number below zero")
	errNoPromise       = errors.New("a log entry has no promise, which one of a bundle of version 0.1 has")
	errNoProof         = errors.New("a log entry has no proof, which one of a bundle of version 0.2 or 0.3 has")
	errProof           = errors.New("a log entry's proof has no checkpoint, or a number below zero")
	errHashes          = errors.New(
		"a log entry's proof has more hashes than a tree is high, or one that is no SHA-256",
	)
	errNoTimestamp = errors.New("a timestamp is empty")
)

// The hashes a signature is over, each by the name the sigstore protocol
// buffers have for it.
func hashesByName() map[string]crypto.Hash {
	return map[string]crypto.Hash{
		"SHA2_256": crypto.SHA256,
		"SHA2_384": crypto.SHA384,
		"SHA2_512": crypto.SHA512,
	}
}

// Message is a signature over a digest of the content.
type Message struct {
	// Hash is SHA-256, SHA-384 or SHA-512, and Digest is of its length.
	Hash      crypto.Hash
	Digest    []byte
	Signature []byte
}

// Envelope is a signature over a payload and its type, as DSSE has them.
type Envelope struct {
	PayloadType string
	Payload     []byte
	Signature   []byte
}

// Proof is a log's proof that it holds an entry: the path from the entry to
// the root of the tree at some size, and the checkpoint the log signed for
// that tree.
type Proof struct {
	Index      int64
	Size       int64
	Root       []byte
	Hashes     [][]byte
	Checkpoint string
}

// Entry is what a log returned for the signature it was given.
type Entry struct {
	// LogID names the log, as a trusted root does.
	LogID []byte
	Index int64
	// Kind and Version are what the bundle says Body is.
	Kind    string
	Version string
	// Time is when the log says it took the entry, in seconds since 1970,
	// and zero for a log that dates nothing.
	Time int64
	// Promise is the log's signature over the entry and Time, and nil when
	// there is none.
	Promise []byte
	// Proof is nil when there is none.
	Proof *Proof
	// Body is the entry as the log holds it.
	Body []byte
}

// Bundle is a signature with what vouches for it. Exactly one of Message and
// Envelope is not nil, and no number in it is below zero.
type Bundle struct {
	// Certificate is the signer's.
	Certificate *x509.Certificate
	Entries     []Entry
	// Timestamps are the responses of timestamp authorities asked to date
	// the signature (RFC 3161), each as DER.
	Timestamps [][]byte
	Message    *Message
	Envelope   *Envelope
}

// ReadBundle reads a bundle, as its JSON. It refuses one that is not whole:
// with no certificate, no signature, a log entry that lacks what its version
// of a bundle gives every entry, or a number below zero. One signed with a
// key is refused as [ErrKeyed]. A log entry's body is not read. What it is
// given is held in memory whole: the caller bounds its size.
func ReadBundle(bundle []byte) (Bundle, error) {
	var wire wireBundle

	if err := json.Unmarshal(bundle, &wire, json.RejectUnknownMembers(true)); err != nil {
		return Bundle{}, fmt.Errorf("it is not read: %w", err)
	}

	switch wire.MediaType {
	case bundle1, bundle2, bundle3, bundle3Old:
	default:
		return Bundle{}, fmt.Errorf("%w: %q", errBundleMediaType, wire.MediaType)
	}

	var (
		read Bundle
		err  error
	)

	material := wire.VerificationMaterial
	if material == nil {
		return Bundle{}, errSigner
	}

	if read.Certificate, err = readCertificate(wire.MediaType, material); err != nil {
		return Bundle{}, err
	}

	if read.Entries, err = readEntries(wire.MediaType, material.TlogEntries); err != nil {
		return Bundle{}, err
	}

	if read.Timestamps, err = readTimestamps(material.TimestampVerificationData); err != nil {
		return Bundle{}, err
	}

	switch {
	case (wire.MessageSignature == nil) == (wire.DSSEEnvelope == nil):
		return Bundle{}, errContent
	case wire.MessageSignature != nil:
		read.Message, err = readMessage(wire.MessageSignature)
	default:
		read.Envelope, err = readEnvelope(wire.DSSEEnvelope)
	}

	if err != nil {
		return Bundle{}, err
	}

	return read, nil
}

// readCertificate reads the certificate a bundle comes with: alone, or the first
// of a chain, whose others are the trusted root's to give.
func readCertificate(mediaType string, wire *wireMaterial) (*x509.Certificate, error) {
	var (
		given int
		raw   []byte
	)

	if wire.PublicKey != nil {
		given++
	}

	if wire.Certificate != nil {
		given++
		raw = wire.Certificate.RawBytes
	}

	if chain := wire.X509CertificateChain; chain != nil {
		given++

		if len(chain.Certificates) > 0 {
			raw = chain.Certificates[0].RawBytes
		}

		// The others are not used, and one that is none is still no chain.
		for _, other := range chain.Certificates {
			if len(other.RawBytes) == 0 {
				return nil, errNoCertificate
			}
		}
	}

	switch {
	case given != 1:
		return nil, errSigner
	case wire.PublicKey != nil:
		return nil, ErrKeyed
	case wire.X509CertificateChain != nil && (mediaType == bundle3 || mediaType == bundle3Old):
		return nil, errChain
	case len(raw) == 0:
		return nil, errNoCertificate
	}

	certificate, err := x509.ParseCertificate(raw)
	if err != nil {
		return nil, fmt.Errorf("its certificate: %w", err)
	}

	return certificate, nil
}

func readEntries(mediaType string, wire []wireEntry) ([]Entry, error) {
	if len(wire) > most {
		return nil, errTooMany
	}

	read := make([]Entry, 0, len(wire))

	for _, each := range wire {
		entry, err := readEntry(mediaType, each)
		if err != nil {
			return nil, err
		}

		read = append(read, entry)
	}

	return read, nil
}

func readTimestamps(wire *wireTimestamps) ([][]byte, error) {
	if wire == nil {
		return nil, nil
	}

	if len(wire.RFC3161Timestamps) > most {
		return nil, errTooMany
	}

	read := make([][]byte, 0, len(wire.RFC3161Timestamps))

	for _, each := range wire.RFC3161Timestamps {
		if len(each.SignedTimestamp) == 0 {
			return nil, errNoTimestamp
		}

		read = append(read, each.SignedTimestamp)
	}

	return read, nil
}

// readEntry reads a log entry, which is whole when it has what its version
// of a bundle gives every entry: a promise in version 0.1, a proof after.
func readEntry(mediaType string, wire wireEntry) (Entry, error) {
	switch {
	case len(wire.CanonicalizedBody) == 0,
		wire.LogID == nil || len(wire.LogID.KeyID) == 0,
		wire.KindVersion == nil || wire.KindVersion.Kind == "" || wire.KindVersion.Version == "",
		wire.LogIndex < 0 || wire.IntegratedTime < 0:
		return Entry{}, errEntry
	}

	read := Entry{
		LogID:   wire.LogID.KeyID,
		Index:   wire.LogIndex,
		Kind:    wire.KindVersion.Kind,
		Version: wire.KindVersion.Version,
		Time:    wire.IntegratedTime,
		Body:    wire.CanonicalizedBody,
	}

	if promise := wire.InclusionPromise; promise != nil && len(promise.SignedEntryTimestamp) > 0 {
		read.Promise = promise.SignedEntryTimestamp
	}

	if wire.InclusionProof != nil {
		proof, err := readProof(wire.InclusionProof)
		if err != nil {
			return Entry{}, err
		}

		read.Proof = proof
	}

	switch {
	case mediaType == bundle1 && read.Promise == nil:
		return Entry{}, errNoPromise
	case mediaType != bundle1 && read.Proof == nil:
		return Entry{}, errNoProof
	}

	return read, nil
}

func readProof(wire *wireProof) (*Proof, error) {
	if wire.Checkpoint == nil || wire.Checkpoint.Envelope == "" || wire.LogIndex < 0 || wire.TreeSize < 0 {
		return nil, errProof
	}

	if len(wire.Hashes) > highest {
		return nil, errHashes
	}

	for _, hash := range wire.Hashes {
		if len(hash) != hashSize {
			return nil, errHashes
		}
	}

	return &Proof{
		Index:      wire.LogIndex,
		Size:       wire.TreeSize,
		Root:       wire.RootHash,
		Hashes:     wire.Hashes,
		Checkpoint: wire.Checkpoint.Envelope,
	}, nil
}

func readMessage(wire *wireMessage) (*Message, error) {
	if len(wire.Signature) == 0 {
		return nil, errNoSignature
	}

	if wire.MessageDigest == nil {
		return nil, errMessage
	}

	hash, known := hashesByName()[wire.MessageDigest.Algorithm]
	if !known || len(wire.MessageDigest.Digest) != hash.Size() {
		return nil, fmt.Errorf("%w: %q", errMessage, wire.MessageDigest.Algorithm)
	}

	return &Message{Hash: hash, Digest: wire.MessageDigest.Digest, Signature: wire.Signature}, nil
}

func readEnvelope(wire *wireEnvelope) (*Envelope, error) {
	if len(wire.Signatures) != 1 {
		return nil, errSignatures
	}

	if len(wire.Signatures[0].Sig) == 0 {
		return nil, errNoSignature
	}

	return &Envelope{
		PayloadType: wire.PayloadType,
		Payload:     wire.Payload,
		Signature:   wire.Signatures[0].Sig,
	}, nil
}
