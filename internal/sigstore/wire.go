package sigstore

import (
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"strings"
	"time"
)

var errTime = errors.New(
	"a time before year 1 or after year 9999, or with more than nine digits to a second's fraction",
)

// The messages of the sigstore protocol buffers that a trusted root and a
// bundle are made of, each with every member it has: one left out here is
// one refused.

// wireTime is a time as the protocol buffers write one in JSON, and no
// looser: an instant of the years 1 to 9999, with at most nine digits to a
// second's fraction.
type wireTime time.Time

func (w *wireTime) UnmarshalText(text []byte) error {
	var read time.Time

	if err := read.UnmarshalText(text); err != nil {
		return fmt.Errorf("a time: %w", err)
	}

	_, fraction, _ := strings.Cut(string(text), ".")
	digits := len(fraction) - len(strings.TrimLeft(fraction, "0123456789"))

	// The year is the instant's: the one written, in a zone of its own, is
	// within the bounds for an instant that is an hour out of them.
	if year := read.UTC().Year(); year < 1 || year > 9999 || digits > 9 {
		return errTime
	}

	*w = wireTime(read)

	return nil
}

type wireSpan struct {
	Start *wireTime `json:"start"`
	End   *wireTime `json:"end"`
}

type wireCertificate struct {
	RawBytes []byte `json:"rawBytes"`
}

type wireChain struct {
	Certificates []wireCertificate `json:"certificates"`
}

type wireID struct {
	KeyID []byte `json:"keyId"`
}

type wireKey struct {
	RawBytes   []byte    `json:"rawBytes"`
	KeyDetails string    `json:"keyDetails"`
	ValidFor   *wireSpan `json:"validFor"`
}

type wireLog struct {
	BaseURL         string   `json:"baseUrl"`
	HashAlgorithm   string   `json:"hashAlgorithm"`
	PublicKey       *wireKey `json:"publicKey"`
	LogID           *wireID  `json:"logId"`
	CheckpointKeyID *wireID  `json:"checkpointKeyId"`
	Operator        string   `json:"operator"`
}

type wireName struct {
	Organization string `json:"organization"`
	CommonName   string `json:"commonName"`
}

type wireCertifier struct {
	Subject   *wireName  `json:"subject"`
	URI       string     `json:"uri"`
	CertChain *wireChain `json:"certChain"`
	ValidFor  *wireSpan  `json:"validFor"`
	Operator  string     `json:"operator"`
}

type wireRoot struct {
	MediaType       string          `json:"mediaType"`
	Logs            []wireLog       `json:"tlogs"`
	Certifiers      []wireCertifier `json:"certificateAuthorities"`
	CertificateLogs []wireLog       `json:"ctlogs"`
	Timestampers    []wireCertifier `json:"timestampAuthorities"`
}

type wireCheckpoint struct {
	Envelope string `json:"envelope"`
}

type wireProof struct {
	LogIndex   int64           `json:"logIndex,string"`
	RootHash   []byte          `json:"rootHash"`
	TreeSize   int64           `json:"treeSize,string"`
	Hashes     [][]byte        `json:"hashes"`
	Checkpoint *wireCheckpoint `json:"checkpoint"`
}

type wirePromise struct {
	SignedEntryTimestamp []byte `json:"signedEntryTimestamp"`
}

type wireKind struct {
	Kind    string `json:"kind"`
	Version string `json:"version"`
}

type wireEntry struct {
	LogIndex          int64        `json:"logIndex,string"`
	LogID             *wireID      `json:"logId"`
	KindVersion       *wireKind    `json:"kindVersion"`
	IntegratedTime    int64        `json:"integratedTime,string"`
	InclusionPromise  *wirePromise `json:"inclusionPromise"`
	InclusionProof    *wireProof   `json:"inclusionProof"`
	CanonicalizedBody []byte       `json:"canonicalizedBody"`
}

type wireDigest struct {
	Algorithm string `json:"algorithm"`
	Digest    []byte `json:"digest"`
}

type wireMessage struct {
	MessageDigest *wireDigest `json:"messageDigest"`
	Signature     []byte      `json:"signature"`
}

type wireSignature struct {
	Sig   []byte `json:"sig"`
	KeyID string `json:"keyid"`
}

type wireEnvelope struct {
	Payload     []byte          `json:"payload"`
	PayloadType string          `json:"payloadType"`
	Signatures  []wireSignature `json:"signatures"`
}

type wireHint struct {
	Hint string `json:"hint"`
}

type wireTimestamp struct {
	SignedTimestamp []byte `json:"signedTimestamp"`
}

type wireTimestamps struct {
	RFC3161Timestamps []wireTimestamp `json:"rfc3161Timestamps"`
}

type wireMaterial struct {
	PublicKey                 *wireHint        `json:"publicKey"`
	X509CertificateChain      *wireChain       `json:"x509CertificateChain"`
	Certificate               *wireCertificate `json:"certificate"`
	TlogEntries               []wireEntry      `json:"tlogEntries"`
	TimestampVerificationData *wireTimestamps  `json:"timestampVerificationData"`
}

type wireBundle struct {
	MediaType            string        `json:"mediaType"`
	VerificationMaterial *wireMaterial `json:"verificationMaterial"`
	MessageSignature     *wireMessage  `json:"messageSignature"`
	DSSEEnvelope         *wireEnvelope `json:"dsseEnvelope"`
}

// A log entry's body: the kind it is of, and what that kind says.
type wireBody struct {
	APIVersion string         `json:"apiVersion"`
	Kind       string         `json:"kind"`
	Spec       jsontext.Value `json:"spec"`
}

type wireHash struct {
	Algorithm string `json:"algorithm"`
	Value     string `json:"value"`
}

type wireRekordData struct {
	Hash wireHash `json:"hash"`
}

type wireRekordKey struct {
	Content []byte `json:"content"`
}

type wireRekordSignature struct {
	Content   []byte        `json:"content"`
	PublicKey wireRekordKey `json:"publicKey"`
}

type wireRekord struct {
	Data      wireRekordData      `json:"data"`
	Signature wireRekordSignature `json:"signature"`
}

type wireDSSESignature struct {
	Signature string `json:"signature"`
	Verifier  []byte `json:"verifier"`
}

type wireDSSE struct {
	EnvelopeHash wireHash            `json:"envelopeHash"`
	PayloadHash  wireHash            `json:"payloadHash"`
	Signatures   []wireDSSESignature `json:"signatures"`
}

type wireIntotoSignature struct {
	KeyID     string `json:"keyid"`
	PublicKey []byte `json:"publicKey"`
	Sig       []byte `json:"sig"`
}

type wireIntotoEnvelope struct {
	Payload     []byte                `json:"payload"`
	PayloadType string                `json:"payloadType"`
	Signatures  []wireIntotoSignature `json:"signatures"`
}

type wireIntotoContent struct {
	Envelope    wireIntotoEnvelope `json:"envelope"`
	Hash        wireHash           `json:"hash"`
	PayloadHash wireHash           `json:"payloadHash"`
}

type wireIntoto struct {
	Content wireIntotoContent `json:"content"`
}
