package cms

import (
	"bytes"
	"crypto"
	"crypto/sha1" // #nosec G505 -- RFC 2634 names a certificate by its SHA-1: compared, and trusted for nothing.
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"
	"time"
)

// What RFC 3161 and the attributes it uses are named by.
//
//nolint:gochecknoglobals // immutable identifiers.
var (
	oidTSTInfo              = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	oidAttrTimestampToken   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 14}
	oidAttrSigningCert      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 12}
	oidAttrSigningCertTwo   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
	oidExtKeyUsage          = asn1.ObjectIdentifier{2, 5, 29, 37}
	errNoSigningCertificate = errors.New("the timestamp does not name its signer's certificate")
)

// dating is the authority trusted to date a signature.
type dating struct {
	roots []*x509.Certificate
	pin   [sha256.Size]byte
}

// imprint is what a timestamp is of: a digest, and the hash it is under.
type imprint struct {
	HashAlgorithm pkix.AlgorithmIdentifier
	HashedMessage []byte
}

// of is when the authority says a SignerInfo's signature was made: the time of
// a timestamp the SignerInfo carries, unsigned, that is of its signature and
// that the authority's chain signed.
func (d dating) of(info signerInfo, now time.Time) (time.Time, error) {
	carried, err := tokens(info)
	if err != nil {
		return time.Time{}, err
	}

	var failures []error

	for _, token := range carried {
		stated, err := d.token(token, info.Signature)
		if err == nil && stated.Dated.After(now) {
			err = fmt.Errorf("%w: the timestamp is of %s, which is yet to come",
				ErrSignature, stated.Dated.UTC().Format(time.RFC3339))
		}

		if err == nil {
			return stated.Dated, nil
		}

		failures = append(failures, err)
	}

	if len(failures) == 0 {
		return time.Time{}, fmt.Errorf("%w: the signature carries none", ErrTimestamp)
	}

	return time.Time{}, fmt.Errorf("%w: %w", ErrTimestamp, errors.Join(failures...))
}

// tokens is the timestamp tokens a SignerInfo carries, unsigned, refused when
// there are more than a signature may carry.
func tokens(info signerInfo) ([][]byte, error) {
	if len(info.UnsignedAttrs.Bytes) == 0 {
		return nil, nil
	}

	attrs, err := readAttributes(info.UnsignedAttrs)
	if err != nil {
		return nil, err
	}

	var carried [][]byte

	for _, attr := range attrs {
		if !attr.Type.Equal(oidAttrTimestampToken) {
			continue
		}

		for rest := attr.Values.Bytes; len(rest) != 0; {
			var token asn1.RawValue

			if rest, err = asn1.Unmarshal(rest, &token); err != nil {
				return nil, fmt.Errorf("%w: timestamp attribute: %w", ErrShape, err)
			}

			carried = append(carried, token.FullBytes)
		}
	}

	if len(carried) > maxTimestamps {
		return nil, fmt.Errorf(
			"%w: %d timestamps of one signature, more than %d",
			ErrShape,
			len(carried),
			maxTimestamps,
		)
	}

	return carried, nil
}

// VerifyTimestamp checks that response, a DER timestamp response (RFC 3161,
// TimeStampResp), grants a timestamp of data: a token that states the digest
// of data and a time, signed by a certificate for timestamping that chains, at
// the time stated, to the root the authority pins. The signer's certificate
// is one the token carries, or one of the authority's. It returns the signer,
// the root, and the time stated as Dated. No clock is read: the time stated
// is held to no present.
func VerifyTimestamp(response, data []byte, authority Authority) (Verified, error) {
	pin, err := parseFingerprint(authority.Fingerprint)
	if err != nil {
		return Verified{}, err
	}

	token, err := granted(response)
	if err != nil {
		return Verified{}, err
	}

	return dating{roots: authority.Roots, pin: pin}.token(token, data)
}

// A timestamp response, and what it says of the request (RFC 3161, 2.4.2).
type timestampResponse struct {
	Status timestampStatus
	Token  asn1.RawValue `asn1:"optional"`
}

type timestampStatus struct {
	Status  int
	Text    []string       `asn1:"optional,utf8"`
	Failure asn1.BitString `asn1:"optional"`
}

// granted is the token of a timestamp response that grants one, as asked: a
// response that grants one with changes did not date what was asked.
func granted(response []byte) ([]byte, error) {
	var read timestampResponse

	rest, err := asn1.Unmarshal(response, &read)
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("%w: timestamp response: %w", ErrShape, orTrailing(err))
	}

	if read.Status.Status != 0 {
		return nil, fmt.Errorf("%w: the response grants none: status %d", ErrTimestamp, read.Status.Status)
	}

	if len(read.Token.FullBytes) == 0 {
		return nil, fmt.Errorf("%w: the response carries none", ErrTimestamp)
	}

	return read.Token.FullBytes, nil
}

// token verifies one timestamp token, a SignedData that carries what it states,
// over a signature, and returns who signed it, and the time it states as
// Dated.
func (d dating) token(token, signature []byte) (Verified, error) {
	signed, certs, err := parse(token, oidTSTInfo)
	if err != nil {
		return Verified{}, err
	}

	stated := signed.EncapContentInfo.Content

	covered, made, err := readStatement(stated)
	if err != nil {
		return Verified{}, err
	}

	hash, err := digestHash(covered.HashAlgorithm.Algorithm)
	if err != nil {
		return Verified{}, err
	}

	digest := hash.New()
	digest.Write(signature)

	if !bytes.Equal(digest.Sum(nil), covered.HashedMessage) {
		return Verified{}, fmt.Errorf("%w: the timestamp is of another signature", ErrSignature)
	}

	// RFC 3161 §2.4.2: a token bears its authority's signature and no other.
	if len(signed.SignerInfos) != 1 {
		return Verified{}, fmt.Errorf("%w: a timestamp with %d signers", ErrShape, len(signed.SignerInfos))
	}

	verified, err := d.signed(signed.SignerInfos[0], stated, certs, made)
	if err != nil {
		return Verified{}, err
	}

	verified.Dated = made

	return verified, nil
}

// signed verifies one SignerInfo of a timestamp token over what the token
// states: signed attributes that name the signer's certificate, by a
// certificate for timestamping that chains to the authority's root at the time
// stated. The certificate is one the token carries or one of the authority's:
// a token need carry none.
func (d dating) signed(info signerInfo, stated []byte, certs []*x509.Certificate, made time.Time) (Verified, error) {
	if len(info.SignedAttrs.Bytes) == 0 {
		return Verified{}, fmt.Errorf("%w: a timestamp signed without attributes", ErrShape)
	}

	signer, attrs, err := signedBy(info, &summed{content: Bytes(stated)}, slices.Concat(certs, d.roots), oidTSTInfo)
	if err != nil {
		return Verified{}, err
	}

	if err = named(attrs, signer); err != nil {
		return Verified{}, err
	}

	if !timestamping(signer) {
		return Verified{}, fmt.Errorf(
			"%w: the timestamp's signer's certificate is one that issues, or not for timestamping alone, critically",
			ErrChain,
		)
	}

	root, err := chainTo(signer, anchored{certs: certs, roots: d.roots, pin: d.pin}, made, x509.ExtKeyUsageTimeStamping)
	if err != nil {
		return Verified{}, err
	}

	return Verified{Signer: signer, Root: root}, nil
}

// timestamping tells whether a certificate is an authority's: for timestamping
// and nothing else, critically so, and not one that issues certificates
// (RFC 3161, 2.3). "Any" is not that, nor is timestamping among other usages.
func timestamping(cert *x509.Certificate) bool {
	critical := slices.ContainsFunc(cert.Extensions, func(extension pkix.Extension) bool {
		return extension.Critical && extension.Id.Equal(oidExtKeyUsage)
	})

	return !cert.IsCA && critical && len(cert.UnknownExtKeyUsage) == 0 &&
		slices.Equal(cert.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping})
}

// readStatement reads what a timestamp token states, a TSTInfo: what it is of,
// and when. What follows the time (accuracy, ordering, nonce, the authority's
// name, extensions) is optional, and decides nothing here.
func readStatement(stated []byte) (imprint, time.Time, error) {
	var (
		whole   asn1.RawValue
		version int
		policy  asn1.ObjectIdentifier
		covered imprint
		serial  asn1.RawValue
		made    time.Time
	)

	malformed := func(err error) (imprint, time.Time, error) {
		return imprint{}, time.Time{}, fmt.Errorf("%w: what the timestamp states: %w", ErrShape, orTrailing(err))
	}

	rest, err := asn1.Unmarshal(stated, &whole)
	if err != nil || len(rest) != 0 || whole.Tag != asn1.TagSequence {
		return malformed(err)
	}

	rest = whole.Bytes

	for _, field := range []any{&version, &policy, &covered, &serial} {
		if rest, err = asn1.Unmarshal(rest, field); err != nil {
			return malformed(err)
		}
	}

	if _, err = asn1.UnmarshalWithParams(rest, &made, "generalized"); err != nil {
		return malformed(err)
	}

	return covered, made, nil
}

// named holds a timestamp's signed attributes to RFC 3161, 2.4.2: one names the
// signer's certificate by its digest, so that another certificate of the same
// key does not pass for it. RFC 5816's form says which hash; RFC 2634's is
// SHA-1's, and is what authorities still write.
func named(attrs []attribute, signer *x509.Certificate) error {
	for _, attr := range attrs {
		two := attr.Type.Equal(oidAttrSigningCertTwo)
		if !two && !attr.Type.Equal(oidAttrSigningCert) {
			continue
		}

		hash, sum, err := firstCertID(attr.Values.Bytes, two)
		if err != nil {
			return err
		}

		var certificate []byte

		switch {
		case !two:
			// #nosec G401 -- the form's own hash; the signature over it is SHA-2's.
			digest := sha1.Sum(signer.Raw)
			certificate = digest[:]
		default:
			digest := hash.New()
			digest.Write(signer.Raw)
			certificate = digest.Sum(nil)
		}

		if !bytes.Equal(certificate, sum) {
			return fmt.Errorf("%w: the timestamp names another certificate than its signer's", ErrSignature)
		}

		return nil
	}

	return fmt.Errorf("%w: %w", ErrShape, errNoSigningCertificate)
}

// firstCertID reads, from the values of a signing-certificate attribute, how the
// first certificate it lists is named: its digest, and for RFC 5816's form the
// hash it is under, SHA-256 when the form says none. The first listed is the
// signer's; the others are of its chain, and name nothing here.
func firstCertID(values []byte, two bool) (crypto.Hash, []byte, error) {
	var signing, listed, first asn1.RawValue

	malformed := func(err error) (crypto.Hash, []byte, error) {
		return 0, nil, fmt.Errorf("%w: signing-certificate attribute: %w", ErrShape, orTrailing(err))
	}

	for _, step := range []struct {
		from *asn1.RawValue
		into *asn1.RawValue
	}{{nil, &signing}, {&signing, &listed}, {&listed, &first}} {
		source := values
		if step.from != nil {
			source = step.from.Bytes
		}

		if _, err := asn1.Unmarshal(source, step.into); err != nil || step.into.Tag != asn1.TagSequence {
			return malformed(err)
		}
	}

	var (
		algorithm pkix.AlgorithmIdentifier
		sum       []byte
		hash      = crypto.SHA256
	)

	rest := first.Bytes

	if two && len(rest) != 0 && rest[0] == asn1.TagSequence|0x20 {
		var err error

		if rest, err = asn1.Unmarshal(rest, &algorithm); err != nil {
			return malformed(err)
		}

		found, err := digestHash(algorithm.Algorithm)
		if err != nil {
			return 0, nil, err
		}

		hash = found
	}

	if _, err := asn1.Unmarshal(rest, &sum); err != nil {
		return malformed(err)
	}

	return hash, sum, nil
}
