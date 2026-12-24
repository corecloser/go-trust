// Package sigstore reads what a sigstore publishes and what a signature
// under one comes as: a trusted root, and a bundle. Each is the JSON form of
// a protocol buffer, read here as the sigstore projects write it and no
// looser: every member by its exact name, once, and none that is not known.
package sigstore

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"time"
)

const rootMediaType = "application/vnd.dev.sigstore.trustedroot+json;version=0.1"

// The details a key comes with: what kind it is, and how it signs.
const (
	detailsP256    = "PKIX_ECDSA_P256_SHA_256"
	detailsP384    = "PKIX_ECDSA_P384_SHA_384"
	detailsP521    = "PKIX_ECDSA_P521_SHA_512"
	detailsEd25519 = "PKIX_ED25519"
	detailsPKCS1   = "PKCS1_RSA_PKCS1V5"
	detailsRSA2048 = "PKIX_RSA_PKCS1V15_2048_SHA256"
	detailsRSA3072 = "PKIX_RSA_PKCS1V15_3072_SHA256"
	detailsRSA4096 = "PKIX_RSA_PKCS1V15_4096_SHA256"
	detailsMLDSA44 = "ML_DSA_44"
)

var (
	errRootMediaType = errors.New("it is no trusted root of version 0.1")
	errNoChain       = errors.New("an authority has no certificate")
	errLogHash       = errors.New("a log is of another hash than SHA-256")
	errNoLogID       = errors.New("a log has no identifier")
	errNoKey         = errors.New("a log has no key")
	errKeyDetails    = errors.New("a log's key is not of the kind its details name, or of a kind not read")
	errKeySize       = errors.New("a log's RSA key is not of 2048, 3072 or 4096 bits")
	errNoStart       = errors.New("a log's key has no time it is good from")
	errEnd           = errors.New(
		"a time something is trusted until is the first instant there is, which reads as none",
	)
)

// Span is the time a key or an authority is trusted for. A zero bound is
// open.
type Span struct {
	Start time.Time
	End   time.Time
}

// Certifier is an authority that certifies: one that issues the certificates
// signers hold, or one that dates signatures.
type Certifier struct {
	// URI is where the authority is served, which is what names it: two
	// that have the same are one authority, under two certificates.
	URI string
	// Chain is its certificates as the trusted root lists them: the one
	// that signs first, its root last.
	Chain []*x509.Certificate
	Valid Span
}

// Log is a log that vouches by signing with a key: one of signatures, or one
// of certificates.
type Log struct {
	// ID is what an entry or a certificate timestamp names the log by.
	ID []byte
	// Key is an *ecdsa.PublicKey on P-256, P-384 or P-521, an
	// ed25519.PublicKey, an *rsa.PublicKey of 2048, 3072 or 4096 bits, or
	// an *mldsa.PublicKey of ML-DSA-44. Under the last a promise is
	// verified and nothing else: no checkpoint is one's, and no certificate
	// timestamp.
	Key crypto.PublicKey
	// BaseURL is where the log is served.
	BaseURL string
	// Valid has a start: a log's key is good from some time.
	Valid Span
}

// Root is a trusted root: who a sigstore trusts, and when.
type Root struct {
	Certifiers      []Certifier
	Timestampers    []Certifier
	CertificateLogs []Log
	Logs            []Log
}

func (w *wireSpan) span() (Span, error) {
	var read Span

	if w == nil {
		return read, nil
	}

	if w.Start != nil {
		read.Start = time.Time(*w.Start)
	}

	if w.End != nil {
		read.End = time.Time(*w.End)

		// The first instant there is reads as no end: what ended then
		// would be trusted for good.
		if read.End.IsZero() {
			return Span{}, errEnd
		}
	}

	return read, nil
}

// ReadRoot reads a trusted root, as its trusted_root.json. It refuses one
// with an authority that has no certificate, and one with a log that has no
// identifier, no key of a kind and a size read, or no time its key is good
// from. What it is given is held in memory whole, and as many authorities
// and logs as it lists: the caller bounds its size.
func ReadRoot(trustedRoot []byte) (Root, error) {
	var wire wireRoot

	if err := json.Unmarshal(trustedRoot, &wire, json.RejectUnknownMembers(true)); err != nil {
		return Root{}, fmt.Errorf("it is not read: %w", err)
	}

	if wire.MediaType != rootMediaType {
		return Root{}, fmt.Errorf("%w: %q", errRootMediaType, wire.MediaType)
	}

	var (
		read Root
		err  error
	)

	if read.Certifiers, err = readCertifiers(wire.Certifiers); err != nil {
		return Root{}, err
	}

	if read.Timestampers, err = readCertifiers(wire.Timestampers); err != nil {
		return Root{}, err
	}

	if read.CertificateLogs, err = readLogs(wire.CertificateLogs); err != nil {
		return Root{}, err
	}

	if read.Logs, err = readLogs(wire.Logs); err != nil {
		return Root{}, err
	}

	return read, nil
}

func readCertifiers(wire []wireCertifier) ([]Certifier, error) {
	read := make([]Certifier, 0, len(wire))

	for _, each := range wire {
		if each.CertChain == nil || len(each.CertChain.Certificates) == 0 {
			return nil, fmt.Errorf("%w: %q", errNoChain, each.URI)
		}

		valid, err := each.ValidFor.span()
		if err != nil {
			return nil, fmt.Errorf("%w: %q", err, each.URI)
		}

		certifier := Certifier{URI: each.URI, Valid: valid}

		for _, listed := range each.CertChain.Certificates {
			certificate, err := x509.ParseCertificate(listed.RawBytes)
			if err != nil {
				return nil, fmt.Errorf("a certificate of %q: %w", each.URI, err)
			}

			certifier.Chain = append(certifier.Chain, certificate)
		}

		read = append(read, certifier)
	}

	return read, nil
}

func readLogs(wire []wireLog) ([]Log, error) {
	read := make([]Log, 0, len(wire))

	for _, each := range wire {
		switch {
		case each.HashAlgorithm != "SHA2_256":
			return nil, fmt.Errorf("%w: %q, %q", errLogHash, each.BaseURL, each.HashAlgorithm)
		case each.LogID == nil || len(each.LogID.KeyID) == 0:
			return nil, fmt.Errorf("%w: %q", errNoLogID, each.BaseURL)
		case each.PublicKey == nil || len(each.PublicKey.RawBytes) == 0:
			return nil, fmt.Errorf("%w: %q", errNoKey, each.BaseURL)
		// The first instant there is reads as no time at all.
		case each.PublicKey.ValidFor == nil || each.PublicKey.ValidFor.Start == nil ||
			time.Time(*each.PublicKey.ValidFor.Start).IsZero():
			return nil, fmt.Errorf("%w: %q", errNoStart, each.BaseURL)
		}

		key, err := readKey(each.PublicKey.KeyDetails, each.PublicKey.RawBytes)
		if err != nil {
			return nil, fmt.Errorf("the key of %q: %w", each.BaseURL, err)
		}

		valid, err := each.PublicKey.ValidFor.span()
		if err != nil {
			return nil, fmt.Errorf("%w: %q", err, each.BaseURL)
		}

		read = append(read, Log{ID: each.LogID.KeyID, Key: key, BaseURL: each.BaseURL, Valid: valid})
	}

	return read, nil
}

// readKey reads a key as its details say it is encoded, and refuses one that
// is not of the kind they name: the details are what a signature by it is
// held to.
func readKey(details string, raw []byte) (crypto.PublicKey, error) {
	if details == detailsPKCS1 {
		key, err := x509.ParsePKCS1PublicKey(raw)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", details, err)
		}

		if !sized(key) {
			return nil, fmt.Errorf("%w: it is of %d", errKeySize, key.N.BitLen())
		}

		return key, nil
	}

	key, err := x509.ParsePKIXPublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", details, err)
	}

	var named bool

	switch held := key.(type) {
	case *ecdsa.PublicKey:
		// A curve with no details of its own is named by none, the
		// details left out included.
		of, read := map[elliptic.Curve]string{
			elliptic.P256(): detailsP256,
			elliptic.P384(): detailsP384,
			elliptic.P521(): detailsP521,
		}[held.Curve]
		named = read && details == of
	case *rsa.PublicKey:
		// The details name a size, and the key is to be of it.
		kind, read := map[int]string{
			2048: detailsRSA2048,
			3072: detailsRSA3072,
			4096: detailsRSA4096,
		}[held.N.BitLen()]
		if !read {
			return nil, fmt.Errorf("%w: it is of %d", errKeySize, held.N.BitLen())
		}

		named = details == kind
	case ed25519.PublicKey:
		named = details == detailsEd25519
	case *mldsa.PublicKey:
		named = details == detailsMLDSA44 && held.Parameters() == mldsa.MLDSA44()
	}

	if !named {
		return nil, fmt.Errorf("%w: %q", errKeyDetails, details)
	}

	return key, nil
}

// sized tells whether an RSA key is of a size the sigstore projects sign
// with: 2048, 3072 or 4096 bits.
func sized(key *rsa.PublicKey) bool {
	return slices.Contains([]int{2048, 3072, 4096}, key.N.BitLen())
}
