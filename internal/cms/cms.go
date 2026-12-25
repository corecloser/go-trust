// Package cms verifies a detached CMS signature (RFC 5652 SignedData, the
// PKCS#7 shape vendors publish beside a download) over content, against an
// X.509 chain that ends at a root the caller pins by its SHA-256 fingerprint.
// The standard library has the X.509 half; this package carries the ASN.1
// shape of SignedData and the signed-attributes rules, and nothing else.
//
// What a successful verification means: one signer of the signature holds a
// certificate that chains, through the certificates the signature carries,
// to the pinned root, found by its fingerprint among the roots the caller
// supplies and the certificates the signature carries, never in the system's
// store (which differs by platform, and whose code-signing roots Go's macOS
// verifier refuses); that certificate is for code signing and valid at the
// given time; the signed attributes, when present, name the content's digest
// and the signature covers them, or the signature covers the content itself.
//
// A certificate lasts a year or three, and what it signed is used for longer.
// [VerifyDated] holds the certificate to the time the signature was made
// instead, as a timestamp authority the caller pins the same way dated it (RFC
// 3161): the signature then holds for as long as the authority is believed.
package cms

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"slices"
	"strings"
	"time"
)

// Content writes the bytes a signature is over into a digest. It may be called
// more than once, and must write the same bytes each time.
type Content func(into io.Writer) error

// Bytes is content held in memory.
func Bytes(data []byte) Content {
	return func(into io.Writer) error {
		_, err := into.Write(data)

		return err //nolint:wrapcheck // a digest's Write does not fail.
	}
}

// summed is what is signed, as its digest under each hash a signer names:
// it is read once for a hash, however many signers there are, since their
// number is the sender's to choose and what is signed may be any size.
type summed struct {
	content Content
	digests map[crypto.Hash][]byte
	// unread is the error of content, kept: what failed once is not read again.
	unread error
}

// under is the digest of what is signed under a hash.
func (s *summed) under(hash crypto.Hash) ([]byte, error) {
	if s.unread != nil {
		return nil, s.unread
	}

	if digest, done := s.digests[hash]; done {
		return digest, nil
	}

	digest := hash.New()
	if err := s.content(digest); err != nil {
		s.unread = fmt.Errorf("reading what is signed: %w", err)

		return nil, s.unread
	}

	if s.digests == nil {
		s.digests = map[crypto.Hash][]byte{}
	}

	s.digests[hash] = digest.Sum(nil)

	return s.digests[hash], nil
}

// What a signature may hold. Each signer, and each timestamp of its
// signature, costs its reader operations with keys the signature carries,
// up to the hundred signature checks x509 spends on one chain: their number
// and those keys are the sender's to choose, and what they cost is not.
const (
	maxSigners    = 4
	maxTimestamps = 2
	// maxRSABits is the longest RSA modulus a certificate served may have,
	// which is what crypto/tls takes from a peer.
	maxRSABits = 8192
)

var errCostly = errors.New("a certificate's key costs too much to use")

// bounded refuses certificates one of which has a key that costs too much
// to use.
func bounded(certs []*x509.Certificate) error {
	for _, cert := range certs {
		if key, isRSA := cert.PublicKey.(*rsa.PublicKey); isRSA && key.N.BitLen() > maxRSABits {
			return fmt.Errorf("%w: %w: RSA, %d bits, over %d", ErrShape, errCostly, key.N.BitLen(), maxRSABits)
		}
	}

	return nil
}

// Verified is what a signature vouched for.
type Verified struct {
	// Signer is the certificate whose key made the signature.
	Signer *x509.Certificate
	// Root is the pinned root the signer's chain ends at.
	Root *x509.Certificate
	// Dated is when a pinned authority says the signature was made, the time
	// the signer's certificate was held to; zero when it was held to the time
	// given.
	Dated time.Time
}

// Authority is who is trusted to say when a signature was made: a timestamp
// authority, under a root pinned as a signer's is.
type Authority struct {
	// Roots are certificates the caller supplies; the pinned one may be among
	// them, or among those the timestamp carries.
	Roots []*x509.Certificate
	// Fingerprint is the SHA-256 of the root pinned, in hexadecimal.
	Fingerprint string
}

var (
	// ErrShape is a signature that is not a CMS SignedData.
	ErrShape = errors.New("not a CMS SignedData signature")
	// ErrSignature is a signature that does not verify over the content.
	ErrSignature = errors.New("the signature does not verify over the content")
	// ErrChain is a signer whose certificate does not chain to the pinned one.
	ErrChain = errors.New("the signer's certificate does not chain to the pinned certificate")
	// ErrFingerprint is a pinned fingerprint that is not a SHA-256.
	ErrFingerprint = errors.New("the pinned fingerprint must be 64 hex digits")
	// ErrTimestamp is a signature that no pinned authority dated: it carries
	// no timestamp, or none that holds.
	ErrTimestamp = errors.New("no timestamp of the signature holds")
)

// The object identifiers the shape uses.
//
//nolint:gochecknoglobals // immutable identifiers.
var (
	oidSignedData        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidData              = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidAttrContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidAttrMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidSHA256            = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384            = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512            = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	oidRSAEncryption     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidRSAPSS            = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidMGF1              = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}
	oidSHA256WithRSA     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidSHA384WithRSA     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}
	oidSHA512WithRSA     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}
	oidECDSAWithSHA256   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidECDSAWithSHA384   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	oidECDSAWithSHA512   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}
	oidECPublicKey       = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidKeyUsage          = asn1.ObjectIdentifier{2, 5, 29, 15}
)

// The ASN.1 shapes of RFC 5652, as encoding/asn1 reads them.
type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}

type signedData struct {
	Version          int
	DigestAlgorithms []pkix.AlgorithmIdentifier `asn1:"set"`
	EncapContentInfo encapsulatedContentInfo
	Certificates     asn1.RawValue `asn1:"optional,tag:0"`
	CRLs             asn1.RawValue `asn1:"optional,tag:1"`
	SignerInfos      []signerInfo  `asn1:"set"`
}

type encapsulatedContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     []byte `asn1:"explicit,optional,tag:0"`
}

type signerInfo struct {
	Version            int
	SID                asn1.RawValue
	DigestAlgorithm    pkix.AlgorithmIdentifier
	SignedAttrs        asn1.RawValue `asn1:"optional,tag:0"`
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte
	UnsignedAttrs      asn1.RawValue `asn1:"optional,tag:1"`
}

type issuerAndSerial struct {
	Issuer       asn1.RawValue
	SerialNumber *big.Int
}

type attribute struct {
	Type   asn1.ObjectIdentifier
	Values asn1.RawValue `asn1:"set"`
}

// Verify checks that signature, a DER ContentInfo carrying a SignedData
// detached from content, signs content, and that a verified signer's
// certificate chains at the time now to the root whose SHA-256 fingerprint
// is rootFingerprint (hex, case and colons aside), the root being one of
// roots or one of the certificates the signature carries.
func Verify(
	content Content,
	signature []byte,
	roots []*x509.Certificate,
	rootFingerprint string,
	now time.Time,
) (Verified, error) {
	return VerifyHeldBy(content, signature, roots, rootFingerprint, nil, nil, now)
}

// Holder says whether a signer's certificate is the one its caller takes,
// and why when it is not.
type Holder func(signer *x509.Certificate) error

// VerifyHeldBy checks what [Verify] does, or [VerifyDated] when an authority
// is given, and that holder takes the signer's certificate, when one is
// given. A signature several signed is verified when one of them is taken,
// wherever it comes among the others.
func VerifyHeldBy(
	content Content,
	signature []byte,
	roots []*x509.Certificate,
	rootFingerprint string,
	holder Holder,
	authority *Authority,
	now time.Time,
) (Verified, error) {
	var dated *dating

	if authority != nil {
		pin, err := parseFingerprint(authority.Fingerprint)
		if err != nil {
			return Verified{}, err
		}

		dated = &dating{roots: authority.Roots, pin: pin}
	}

	return verifyAt(content, signature, roots, rootFingerprint, holder, dated, now)
}

// VerifyDated checks what [Verify] does, but for the time: the signer's
// certificate must chain at the time the signature was made, which a timestamp
// the signature carries states, and which the authority pinned vouches for. A
// signature that carries no timestamp that holds is refused, and so is a
// timestamp later than now.
func VerifyDated(
	content Content,
	signature []byte,
	roots []*x509.Certificate,
	rootFingerprint string,
	authority Authority,
	now time.Time,
) (Verified, error) {
	return VerifyHeldBy(content, signature, roots, rootFingerprint, nil, &authority, now)
}

// verifyAt is [VerifyHeldBy], with who dates read.
func verifyAt(
	content Content,
	signature []byte,
	roots []*x509.Certificate,
	rootFingerprint string,
	holder Holder,
	dated *dating,
	now time.Time,
) (Verified, error) {
	pin, err := parseFingerprint(rootFingerprint)
	if err != nil {
		return Verified{}, err
	}

	signed, certs, err := parse(signature, oidData)
	if err != nil {
		return Verified{}, err
	}

	whole := &summed{content: content}

	if carried := signed.EncapContentInfo.Content; len(carried) != 0 {
		given, err := whole.under(crypto.SHA256)
		if err != nil {
			return Verified{}, err
		}

		if sum := sha256.Sum256(carried); !bytes.Equal(sum[:], given) {
			return Verified{}, fmt.Errorf(
				"%w: the signature carries content that is not the content given", ErrSignature,
			)
		}
	}

	var failures []error

	for _, info := range signed.SignerInfos {
		verified, err := verifySigner(info, whole, anchored{certs: certs, roots: roots, pin: pin}, dated, now)
		if err == nil && holder != nil {
			err = holder(verified.Signer)
		}

		if err == nil {
			return verified, nil
		}

		failures = append(failures, err)
	}

	if len(failures) == 0 {
		return Verified{}, fmt.Errorf("%w: no signer", ErrShape)
	}

	return Verified{}, errors.Join(failures...)
}

// parseFingerprint reads a SHA-256 fingerprint as a pin writes it.
func parseFingerprint(text string) ([sha256.Size]byte, error) {
	var pin [sha256.Size]byte

	clean := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(text), ":", ""))

	raw, err := hex.DecodeString(clean)
	if err != nil || len(raw) != sha256.Size {
		return pin, fmt.Errorf("%w: %q", ErrFingerprint, text)
	}

	copy(pin[:], raw)

	return pin, nil
}

// parse reads the ContentInfo of a SignedData over content of a type, and the
// certificates it carries.
func parse(signature []byte, contentType asn1.ObjectIdentifier) (signedData, []*x509.Certificate, error) {
	var info contentInfo

	rest, err := asn1.Unmarshal(signature, &info)
	if err != nil || len(rest) != 0 {
		return signedData{}, nil, fmt.Errorf("%w: %w", ErrShape, orTrailing(err))
	}

	if !info.ContentType.Equal(oidSignedData) {
		return signedData{}, nil, fmt.Errorf("%w: content type %s", ErrShape, info.ContentType)
	}

	var signed signedData

	rest, err = asn1.Unmarshal(info.Content.Bytes, &signed)
	if err != nil || len(rest) != 0 {
		return signedData{}, nil, fmt.Errorf("%w: SignedData: %w", ErrShape, orTrailing(err))
	}

	if !signed.EncapContentInfo.ContentType.Equal(contentType) {
		return signedData{}, nil, fmt.Errorf(
			"%w: encapsulated content type %s",
			ErrShape,
			signed.EncapContentInfo.ContentType,
		)
	}

	if len(signed.SignerInfos) > maxSigners {
		return signedData{}, nil, fmt.Errorf(
			"%w: %d signers, more than %d",
			ErrShape,
			len(signed.SignerInfos),
			maxSigners,
		)
	}

	var certs []*x509.Certificate

	if len(signed.Certificates.Bytes) != 0 {
		certs, err = x509.ParseCertificates(signed.Certificates.Bytes)
		if err != nil {
			return signedData{}, nil, fmt.Errorf("%w: certificates: %w", ErrShape, err)
		}
	}

	if err := bounded(certs); err != nil {
		return signedData{}, nil, err
	}

	return signed, certs, nil
}

var errTrailing = errors.New("trailing bytes")

func orTrailing(err error) error {
	if err != nil {
		return err
	}

	return errTrailing
}

// anchored is what a signer's chain is built from: the certificates a
// signature carries, those the caller supplies, and the fingerprint of the one
// trusted.
type anchored struct {
	certs, roots []*x509.Certificate
	pin          [sha256.Size]byte
}

// verifySigner verifies one SignerInfo: its certificate is found among the
// carried ones, the signature verifies over the signed attributes (which
// then name the content's digest) or over the content, and the certificate
// chains to the pinned root, at the time given or at the time an authority
// dated the signature.
func verifySigner(
	info signerInfo,
	content *summed,
	trust anchored,
	dated *dating,
	now time.Time,
) (Verified, error) {
	signer, _, err := signedBy(info, content, trust.certs, oidData)
	if err != nil {
		return Verified{}, err
	}

	// Absent extended key usage means "any" to x509; a code-signing
	// certificate says so, and a signature by one that does not is not the
	// vendor's release signature.
	if !slices.Contains(signer.ExtKeyUsage, x509.ExtKeyUsageCodeSigning) &&
		!slices.Contains(signer.ExtKeyUsage, x509.ExtKeyUsageAny) {
		return Verified{}, fmt.Errorf("%w: the signer's certificate is not for code signing", ErrChain)
	}

	verified := Verified{Signer: signer}
	held := now

	if dated != nil {
		if verified.Dated, err = dated.of(info, now); err != nil {
			return Verified{}, err
		}

		held = verified.Dated
	}

	if verified.Root, err = chainTo(signer, trust, held, x509.ExtKeyUsageCodeSigning); err != nil {
		return Verified{}, err
	}

	return verified, nil
}

// signedBy verifies a SignerInfo's signature over content of a type, and
// returns the carried certificate whose key made it, with the attributes
// signed, when there are any. It says nothing of whose the certificate is.
func signedBy(
	info signerInfo,
	content *summed,
	certs []*x509.Certificate,
	contentType asn1.ObjectIdentifier,
) (*x509.Certificate, []attribute, error) {
	signer, err := findSigner(info, certs)
	if err != nil {
		return nil, nil, err
	}

	if !signs(signer) {
		return nil, nil, fmt.Errorf("%w: the signer's certificate says its key is not for signatures", ErrChain)
	}

	how, err := signatureAlgorithm(info)
	if err != nil {
		return nil, nil, err
	}

	digest, err := content.under(how.hash)
	if err != nil {
		return nil, nil, err
	}

	if len(info.SignedAttrs.Bytes) == 0 {
		return signer, nil, checkDigest(signer, how, digest, info.Signature)
	}

	attrs, err := checkSignedAttributes(info.SignedAttrs, digest, contentType)
	if err != nil {
		return nil, nil, err
	}

	// The attributes are signed as a SET (tag 0x31), carried as [0]
	// IMPLICIT: the same bytes under the other tag.
	signed := append([]byte{asn1.TagSet | 0x20}, info.SignedAttrs.FullBytes[1:]...)

	// x509 verifies RSASSA-PSS with a salt as long as the digest and no
	// other: one of the length the signer states is verified here.
	if info.SignatureAlgorithm.Algorithm.Equal(oidRSAPSS) {
		sum := how.hash.New()
		sum.Write(signed)

		return signer, attrs, checkDigest(signer, how, sum.Sum(nil), info.Signature)
	}

	if err := signer.CheckSignature(how.algorithm, signed, info.Signature); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrSignature, err)
	}

	return signer, attrs, nil
}

// scheme is how a signer signed: the algorithm as x509 names it, its hash,
// which is the digest algorithm's, and under RSASSA-PSS the length of the
// salt.
type scheme struct {
	algorithm x509.SignatureAlgorithm
	hash      crypto.Hash
	salt      int
}

// checkDigest verifies a signature from the digest of what it signs: of the
// content itself, which is never held whole for x509 to verify over, and of
// anything signed under RSASSA-PSS, whose salt is as long as the scheme says.
func checkDigest(signer *x509.Certificate, how scheme, digest, signature []byte) error {
	held := false
	algorithm, hash := how.algorithm, how.hash

	switch public := signer.PublicKey.(type) {
	case *rsa.PublicKey:
		if slices.Contains(
			[]x509.SignatureAlgorithm{x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA},
			algorithm,
		) {
			held = rsa.VerifyPKCS1v15(public, hash, digest, signature) == nil
		}

		if slices.Contains(
			[]x509.SignatureAlgorithm{x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS}, algorithm,
		) {
			// No longer a salt than the key takes: rsa adds to the length it
			// is given before it compares, and past what an int holds the
			// sum is negative and it panics.
			held = how.salt <= public.Size()-hash.Size()-2 &&
				rsa.VerifyPSS(public, hash, digest, signature, &rsa.PSSOptions{SaltLength: how.salt}) == nil
		}
	case *ecdsa.PublicKey:
		if slices.Contains(
			[]x509.SignatureAlgorithm{x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512}, algorithm,
		) {
			held = ecdsa.VerifyASN1(public, digest, signature)
		}
	default:
	}

	if !held {
		return fmt.Errorf("%w: not the signer's key's, under %s", ErrSignature, algorithm)
	}

	return nil
}

// findSigner is the carried certificate the SignerInfo names, by issuer and
// serial (version 1) or by subject key identifier (version 3).
func findSigner(info signerInfo, certs []*x509.Certificate) (*x509.Certificate, error) {
	if info.SID.Class == asn1.ClassContextSpecific && info.SID.Tag == 0 {
		for _, cert := range certs {
			if bytes.Equal(cert.SubjectKeyId, info.SID.Bytes) {
				return cert, nil
			}
		}

		return nil, fmt.Errorf("%w: no carried certificate has the signer's subject key identifier", ErrChain)
	}

	var sid issuerAndSerial
	if _, err := asn1.Unmarshal(info.SID.FullBytes, &sid); err != nil {
		return nil, fmt.Errorf("%w: signer identifier: %w", ErrShape, err)
	}

	for _, cert := range certs {
		if cert.SerialNumber.Cmp(sid.SerialNumber) == 0 && bytes.Equal(cert.RawIssuer, sid.Issuer.FullBytes) {
			return cert, nil
		}
	}

	return nil, fmt.Errorf("%w: no carried certificate has the signer's issuer and serial", ErrChain)
}

// signs tells whether a certificate's key may sign: one that says what its
// key is for says signatures (RFC 5280, 4.2.1.3), which x509 does not ask of
// a chain's leaf, and one that does not say may. The extension is asked for,
// not the usage read from it: one with no bit set reads as none at all.
func signs(cert *x509.Certificate) bool {
	says := slices.ContainsFunc(cert.Extensions, func(extension pkix.Extension) bool {
		return extension.Id.Equal(oidKeyUsage)
	})

	return !says || cert.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageContentCommitment) != 0
}

// signatureAlgorithm maps the SignerInfo's algorithm identifiers to what
// x509 verifies with, to the hash the message digest attribute uses, and
// under RSASSA-PSS to the length of the salt.
func signatureAlgorithm(info signerInfo) (scheme, error) {
	hash, err := digestHash(info.DigestAlgorithm.Algorithm)
	if err != nil {
		return scheme{}, err
	}

	algorithm, signed, err := signedUnder(info.SignatureAlgorithm.Algorithm, hash)
	if err != nil {
		return scheme{}, err
	}

	// What is signed is digested as the content is, under the digest
	// algorithm (RFC 5652, 5.4): a signature algorithm that names another
	// hash leaves two readers with two digests.
	if signed != hash {
		return scheme{}, fmt.Errorf(
			"%w: the signature algorithm's hash, %s, is not the digest algorithm's, %s", ErrShape, signed, hash,
		)
	}

	if !info.SignatureAlgorithm.Algorithm.Equal(oidRSAPSS) {
		return scheme{algorithm: algorithm, hash: hash}, nil
	}

	salt, err := pssSalt(info.SignatureAlgorithm.Parameters, hash)

	return scheme{algorithm: algorithm, hash: hash, salt: salt}, err
}

// pssParameters is RSASSA-PSS-params (RFC 4055, 3.1). A field left out has
// its default: SHA-1 for the two hashes, 20 for the salt, 1 for the trailer.
type pssParameters struct {
	Hash         pkix.AlgorithmIdentifier `asn1:"optional,explicit,tag:0"`
	MGF          pkix.AlgorithmIdentifier `asn1:"optional,explicit,tag:1"`
	SaltLength   int                      `asn1:"optional,explicit,tag:2,default:20"`
	TrailerField int                      `asn1:"optional,explicit,tag:3,default:1"`
}

// pssSalt is the length of the salt a signature under RSASSA-PSS states,
// from parameters that say the rest as the digest algorithm does: its hash,
// the mask made with the same (MGF1), the one trailer there is.
func pssSalt(raw asn1.RawValue, hash crypto.Hash) (int, error) {
	var params pssParameters

	if rest, err := asn1.Unmarshal(raw.FullBytes, &params); err != nil || len(rest) != 0 {
		return 0, fmt.Errorf("%w: RSASSA-PSS parameters that do not read", ErrShape)
	}

	var mask pkix.AlgorithmIdentifier

	// A mask or a hash left out is SHA-1's, which no digest algorithm here
	// is: each is refused as another's.
	if !params.MGF.Algorithm.Equal(oidMGF1) {
		return 0, fmt.Errorf("%w: RSASSA-PSS with a mask left out, or not MGF1's", ErrShape)
	}

	if rest, err := asn1.Unmarshal(params.MGF.Parameters.FullBytes, &mask); err != nil || len(rest) != 0 {
		return 0, fmt.Errorf("%w: RSASSA-PSS with a mask of no hash", ErrShape)
	}

	for _, named := range []asn1.ObjectIdentifier{params.Hash.Algorithm, mask.Algorithm} {
		if stated, err := digestHash(named); err != nil || stated != hash {
			return 0, fmt.Errorf("%w: RSASSA-PSS under another hash than the digest algorithm's, %s", ErrShape, hash)
		}
	}

	// A salt of no length is none rsa verifies: 0 is its word for a salt of
	// any length, and a signature stated so would verify whatever its salt.
	if params.TrailerField != 1 || params.SaltLength < 1 {
		return 0, fmt.Errorf("%w: RSASSA-PSS with a trailer that is none, or no salt", ErrShape)
	}

	return params.SaltLength, nil
}

// signedUnder is what x509 verifies a signature algorithm with, and the hash
// it signs: the one it names, or the digest's when it names the key alone.
func signedUnder(sig asn1.ObjectIdentifier, hash crypto.Hash) (x509.SignatureAlgorithm, crypto.Hash, error) {
	switch {
	case sig.Equal(oidSHA256WithRSA):
		return x509.SHA256WithRSA, crypto.SHA256, nil
	case sig.Equal(oidSHA384WithRSA):
		return x509.SHA384WithRSA, crypto.SHA384, nil
	case sig.Equal(oidSHA512WithRSA):
		return x509.SHA512WithRSA, crypto.SHA512, nil
	case sig.Equal(oidECDSAWithSHA256):
		return x509.ECDSAWithSHA256, crypto.SHA256, nil
	case sig.Equal(oidECDSAWithSHA384):
		return x509.ECDSAWithSHA384, crypto.SHA384, nil
	case sig.Equal(oidECDSAWithSHA512):
		return x509.ECDSAWithSHA512, crypto.SHA512, nil
	case sig.Equal(oidRSAEncryption), sig.Equal(oidECPublicKey):
		// The signature algorithm names the key alone; the digest algorithm
		// says the hash (what openssl cms writes).
		return pairedAlgorithm(hash, sig.Equal(oidRSAEncryption), false)
	case sig.Equal(oidRSAPSS):
		return pairedAlgorithm(hash, true, true)
	default:
		return x509.UnknownSignatureAlgorithm, 0, fmt.Errorf("%w: signature algorithm %s", ErrShape, sig)
	}
}

// digestHash maps a digest algorithm identifier to its hash.
func digestHash(oid asn1.ObjectIdentifier) (crypto.Hash, error) {
	switch {
	case oid.Equal(oidSHA256):
		return crypto.SHA256, nil
	case oid.Equal(oidSHA384):
		return crypto.SHA384, nil
	case oid.Equal(oidSHA512):
		return crypto.SHA512, nil
	default:
		return 0, fmt.Errorf("%w: digest algorithm %s", ErrShape, oid)
	}
}

// pairedAlgorithm is the x509 algorithm for a key kind and a hash.
func pairedAlgorithm(hash crypto.Hash, isRSA, pss bool) (x509.SignatureAlgorithm, crypto.Hash, error) {
	table := map[crypto.Hash][3]x509.SignatureAlgorithm{
		crypto.SHA256: {x509.ECDSAWithSHA256, x509.SHA256WithRSA, x509.SHA256WithRSAPSS},
		crypto.SHA384: {x509.ECDSAWithSHA384, x509.SHA384WithRSA, x509.SHA384WithRSAPSS},
		crypto.SHA512: {x509.ECDSAWithSHA512, x509.SHA512WithRSA, x509.SHA512WithRSAPSS},
	}

	row, known := table[hash]
	if !known {
		return x509.UnknownSignatureAlgorithm, 0, fmt.Errorf("%w: no signature algorithm for the digest", ErrShape)
	}

	switch {
	case pss:
		return row[2], hash, nil
	case isRSA:
		return row[1], hash, nil
	default:
		return row[0], hash, nil
	}
}

// readAttributes reads attributes carried as [n] IMPLICIT SET OF Attribute: the
// same bytes as a SET, under another tag.
func readAttributes(raw asn1.RawValue) ([]attribute, error) {
	var attrs []attribute

	set := append([]byte{asn1.TagSet | 0x20}, raw.FullBytes[1:]...)

	rest, err := asn1.UnmarshalWithParams(set, &attrs, "set")
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("%w: attributes: %w", ErrShape, orTrailing(err))
	}

	return attrs, nil
}

// checkSignedAttributes holds the signed attributes to RFC 5652 11.1 and
// 11.2: a content-type naming the content's and a message-digest equal to the
// content's digest under the signer's digest algorithm. It returns them all.
func checkSignedAttributes(raw asn1.RawValue, digest []byte, wanted asn1.ObjectIdentifier) ([]attribute, error) {
	attrs, err := readAttributes(raw)
	if err != nil {
		return nil, err
	}

	var contentType asn1.ObjectIdentifier

	var messageDigest []byte

	for _, attr := range attrs {
		switch {
		case attr.Type.Equal(oidAttrContentType):
			if _, attrErr := asn1.Unmarshal(attr.Values.Bytes, &contentType); attrErr != nil {
				return nil, fmt.Errorf("%w: content-type attribute: %w", ErrShape, attrErr)
			}
		case attr.Type.Equal(oidAttrMessageDigest):
			if _, attrErr := asn1.Unmarshal(attr.Values.Bytes, &messageDigest); attrErr != nil {
				return nil, fmt.Errorf("%w: message-digest attribute: %w", ErrShape, attrErr)
			}
		}
	}

	if !contentType.Equal(wanted) {
		return nil, fmt.Errorf("%w: the signed attributes do not name %s as the content type", ErrSignature, wanted)
	}

	if !bytes.Equal(messageDigest, digest) {
		return nil, fmt.Errorf("%w: the signed message digest is not the content's", ErrSignature)
	}

	return attrs, nil
}

// chainTo verifies a certificate's chain, for a usage at a time, to the pinned
// root: the certificates with that fingerprint among the roots given and the
// carried ones are the only trust anchors, the other carried ones the
// intermediates.
func chainTo(
	signer *x509.Certificate,
	trust anchored,
	held time.Time,
	usage x509.ExtKeyUsage,
) (*x509.Certificate, error) {
	intermediates := x509.NewCertPool()
	anchors := x509.NewCertPool()
	pinned := 0

	for _, cert := range slices.Concat(trust.roots, trust.certs) {
		switch {
		case sha256.Sum256(cert.Raw) == trust.pin:
			anchors.AddCert(cert)

			pinned++
		case !cert.Equal(signer):
			intermediates.AddCert(cert)
		}
	}

	if pinned == 0 {
		return nil, fmt.Errorf("%w: no certificate with the pinned fingerprint among the roots given"+
			" and the certificates the signature carries", ErrChain)
	}

	chains, err := signer.Verify(x509.VerifyOptions{
		Intermediates: intermediates,
		Roots:         anchors,
		CurrentTime:   held,
		KeyUsages:     []x509.ExtKeyUsage{usage},
	})
	if err != nil {
		return nil, fmt.Errorf("%w: at %s: %w", ErrChain, held.UTC().Format(time.RFC3339), err)
	}

	return chains[0][len(chains[0])-1], nil
}

// ParseCertificates reads certificates as a CA publishes them: PEM blocks, a
// DER certificate or concatenation, or a certs-only PKCS#7 (.p7c).
func ParseCertificates(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate

	rest := data

	for {
		block, after := pem.Decode(rest)
		if block == nil {
			break
		}

		rest = after

		if block.Type != "CERTIFICATE" {
			continue
		}

		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: PEM certificate: %w", ErrShape, err)
		}

		certs = append(certs, cert)
	}

	if len(certs) > 0 {
		return certs, bounded(certs)
	}

	if parsed, err := x509.ParseCertificates(data); err == nil && len(parsed) > 0 {
		return parsed, bounded(parsed)
	}

	_, certs, err := parse(data, oidData)

	switch {
	case errors.Is(err, errCostly):
		return nil, err
	case err != nil:
		return nil, fmt.Errorf("%w: neither PEM, DER certificates nor a certs-only PKCS#7", ErrShape)
	case len(certs) == 0:
		return nil, fmt.Errorf("%w: the PKCS#7 carries no certificate", ErrShape)
	default:
		return certs, nil
	}
}

// Fingerprint is a certificate's SHA-256 fingerprint as a pin writes it.
func Fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)

	return hex.EncodeToString(sum[:])
}
