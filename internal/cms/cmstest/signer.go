// Package cmstest makes the material the cms tests need: a chain of fresh
// certificates (a root, an intermediate, a code-signing leaf) and detached
// CMS signatures made with the leaf, in the shapes vendors publish (signed
// attributes, or a signature over the content alone); and a timestamp
// authority, which dates such a signature as RFC 3161 has it.
package cmstest

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- RFC 2634's form names a certificate by its SHA-1.
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"io"
	"math/big"
	"time"
)

// The sizes and names the chain is made with.
const (
	rsaKeyBits         = 2048
	testOrganization   = "Test"
	longFormLengthMask = 0x7f
	// serials is how many serial numbers a colleague's is drawn from.
	serials = 1 << 62
)

// Chain is a root, an intermediate and a leaf, with the leaf's key.
type Chain struct {
	Root         *x509.Certificate
	Intermediate *x509.Certificate
	Leaf         *x509.Certificate
	key          crypto.Signer
	rsa          bool
	// issuer is the intermediate's key, which issues a colleague's leaf.
	issuer crypto.Signer
}

// Options shape the chain.
type Options struct {
	// RSA keys the leaf with RSA (the vendors' usual) rather than ECDSA P-256.
	RSA bool
	// NoCodeSigning leaves the code-signing purpose off the leaf.
	NoCodeSigning bool
	// Subject is the leaf's subject; "CN=Test Signer,O=Test" when empty.
	Subject pkix.Name
	// NotAfter is the leaf's expiry; a year from now when zero.
	NotAfter time.Time
	// Timestamping makes the leaf an authority's: for timestamping and
	// nothing else, critically (RFC 3161, 2.3).
	Timestamping bool
	// NotCritical leaves an authority's usage not critical.
	NotCritical bool
	// Issues makes the leaf a certificate that may issue others.
	Issues bool
	// Besides are the usages an authority's leaf has besides timestamping.
	Besides []asn1.ObjectIdentifier
	// KeyUsage is what the leaf says its key is for, when not signatures.
	KeyUsage x509.KeyUsage
	// NoKeyUsage leaves the leaf without a word on what its key is for.
	NoKeyUsage bool
	// EmptyKeyUsage has the leaf say that its key is for nothing: the
	// extension with no bit set, which the standard forbids.
	EmptyKeyUsage bool
}

// NewChain makes a fresh chain.
func NewChain(opts Options) (*Chain, error) {
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("root key: %w", err)
	}

	intermediateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("intermediate key: %w", err)
	}

	var leafKey crypto.Signer

	if opts.RSA {
		leafKey, err = rsa.GenerateKey(rand.Reader, rsaKeyBits)
	} else {
		leafKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}

	if err != nil {
		return nil, fmt.Errorf("leaf key: %w", err)
	}

	now := time.Now()

	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root", Organization: []string{testOrganization}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}

	root, err := selfSigned(rootTemplate, rootKey)
	if err != nil {
		return nil, err
	}

	usage := x509.ExtKeyUsageCodeSigning
	if opts.Timestamping {
		usage = x509.ExtKeyUsageTimeStamping
	}

	intermediateTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Test Intermediate", Organization: []string{testOrganization}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(5 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{usage},
	}

	intermediate, err := issue(intermediateTemplate, root, intermediateKey.Public(), rootKey)
	if err != nil {
		return nil, err
	}

	leafTemplate, err := leafOf(opts, now)
	if err != nil {
		return nil, err
	}

	leaf, err := issue(leafTemplate, intermediate, leafKey.Public(), intermediateKey)
	if err != nil {
		return nil, err
	}

	return &Chain{
		Root:         root,
		Intermediate: intermediate,
		Leaf:         leaf,
		key:          leafKey,
		rsa:          opts.RSA,
		issuer:       intermediateKey,
	}, nil
}

// Colleague is another customer of the chain's authority: the same root and
// intermediate, and a code-signing leaf of its own under a subject, with a
// key of its own.
func (c *Chain) Colleague(subject pkix.Name) (*Chain, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("leaf key: %w", err)
	}

	serial, err := rand.Int(rand.Reader, big.NewInt(serials))
	if err != nil {
		return nil, fmt.Errorf("serial number: %w", err)
	}

	leaf, err := issue(&x509.Certificate{
		SerialNumber: serial.Add(serial, big.NewInt(4)),
		Subject:      subject,
		NotBefore:    c.Leaf.NotBefore,
		NotAfter:     c.Leaf.NotAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		SubjectKeyId: serial.Bytes(),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}, c.Intermediate, key.Public(), c.issuer)
	if err != nil {
		return nil, err
	}

	return &Chain{Root: c.Root, Intermediate: c.Intermediate, Leaf: leaf, key: key, issuer: c.issuer}, nil
}

// Peer is another leaf of the chain's authority, shaped by options as a chain's
// own is, with a key and a serial number of its own.
func (c *Chain) Peer(opts Options) (*Chain, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("leaf key: %w", err)
	}

	serial, err := rand.Int(rand.Reader, big.NewInt(serials))
	if err != nil {
		return nil, fmt.Errorf("serial number: %w", err)
	}

	template, err := leafOf(opts, time.Now())
	if err != nil {
		return nil, err
	}

	template.SerialNumber, template.SubjectKeyId = serial.Add(serial, big.NewInt(4)), serial.Bytes()

	leaf, err := issue(template, c.Intermediate, key.Public(), c.issuer)
	if err != nil {
		return nil, err
	}

	return &Chain{Root: c.Root, Intermediate: c.Intermediate, Leaf: leaf, key: key, issuer: c.issuer}, nil
}

func selfSigned(template *x509.Certificate, key *ecdsa.PrivateKey) (*x509.Certificate, error) {
	return issue(template, template, key.Public(), key)
}

// leafOf is the certificate a chain's leaf is issued from, as the options
// shape it.
func leafOf(opts Options, now time.Time) (*x509.Certificate, error) {
	subject := opts.Subject
	if subject.CommonName == "" {
		subject = pkix.Name{CommonName: "Test Signer", Organization: []string{testOrganization}}
	}

	notAfter := opts.NotAfter
	if notAfter.IsZero() {
		notAfter = now.Add(365 * 24 * time.Hour)
	}

	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      subject,
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		SubjectKeyId: []byte{3, 3, 3, 3},
	}

	if opts.KeyUsage != 0 || opts.NoKeyUsage || opts.EmptyKeyUsage {
		leafTemplate.KeyUsage = opts.KeyUsage
	}

	if opts.Issues {
		leafTemplate.IsCA, leafTemplate.BasicConstraintsValid = true, true
	}

	if !opts.NoCodeSigning {
		leafTemplate.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
	}

	if opts.Timestamping {
		usage, err := authorityUsage(opts)
		if err != nil {
			return nil, err
		}

		leafTemplate.ExtKeyUsage, leafTemplate.ExtraExtensions = nil, usage
	}

	if opts.EmptyKeyUsage {
		// A BIT STRING of no bits: the standard library writes no such one.
		leafTemplate.ExtraExtensions = append(leafTemplate.ExtraExtensions,
			pkix.Extension{Id: oidKeyUsage, Critical: true, Value: []byte{asn1.TagBitString, 1, 0}})
	}

	return leafTemplate, nil
}

// authorityUsage is an authority's extended key usage, written by hand: the
// standard library writes the extension, and never as critical.
func authorityUsage(opts Options) ([]pkix.Extension, error) {
	value, err := asn1.Marshal(append([]asn1.ObjectIdentifier{oidTimeStamping}, opts.Besides...))
	if err != nil {
		return nil, fmt.Errorf("the authority's usage: %w", err)
	}

	return []pkix.Extension{{Id: oidExtKeyUsage, Critical: !opts.NotCritical, Value: value}}, nil
}

func issue(
	template, parent *x509.Certificate,
	public crypto.PublicKey,
	signer crypto.Signer,
) (*x509.Certificate, error) {
	der, err := x509.CreateCertificate(rand.Reader, template, parent, public, signer)
	if err != nil {
		return nil, fmt.Errorf("issuing %s: %w", template.Subject.CommonName, err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parsing %s: %w", template.Subject.CommonName, err)
	}

	return cert, nil
}

// SignOptions shape a signature.
type SignOptions struct {
	// NoAttributes signs the content itself rather than signed attributes.
	NoAttributes bool
	// OmitRoot leaves the root out of the carried certificates.
	OmitRoot bool
	// OmitIntermediate leaves the intermediate out, breaking the chain.
	OmitIntermediate bool
	// WrongDigest writes a message-digest attribute for other content.
	WrongDigest bool
	// BySubjectKeyID identifies the signer by subject key identifier
	// (SignerInfo version 3) rather than by issuer and serial.
	BySubjectKeyID bool
	// PSS signs under RSASSA-PSS, with an RSA leaf.
	PSS *PSS
	// Stamp, when set, is given the signature made and returns a timestamp
	// token of it, which the signature then carries: [Chain.Stamp], of an
	// authority's chain.
	Stamp func(signature []byte) ([]byte, error)
	// Bare carries no certificate at all.
	Bare bool
	// Twice writes the signer twice: two signers that are the same.
	Twice bool
}

// PSS shapes a signature under RSASSA-PSS, SHA-256 throughout unless said.
type PSS struct {
	// Salt is the length of the salt, which is never none: rsa reads 0 as
	// the longest the key takes.
	Salt int
	// States is the length the parameters state, when not the salt's.
	States *int
	// SHA1Mask makes the parameters say the mask is made with SHA-1, and
	// SHA1 that the hash is; NoParameters leaves them out; Trailer is the
	// trailer they state, when not the one there is.
	SHA1Mask, SHA1, NoParameters bool
	Trailer                      int
}

// StampOptions shape a timestamp.
type StampOptions struct {
	// At is the time stated.
	At time.Time
	// OfAnother states the time of another signature than the one given.
	OfAnother bool
	// SHA1 names the authority's certificate by its SHA-1, as RFC 2634 has it,
	// rather than by its SHA-256.
	SHA1 bool
	// AnotherCertificate names another certificate than the authority's;
	// NoCertificate names none.
	AnotherCertificate, NoCertificate bool
	// Bare carries no certificate: the token is as an authority returns it
	// when not asked for its certificate.
	Bare bool
	// OmitRoot leaves the root out of the carried certificates.
	OmitRoot bool
	// Twice has the authority sign twice: a token of two signers.
	Twice bool
	// SHA384 states the digest of the signature under SHA-384, and SHA512
	// under SHA-512, when not under SHA-256; SHA1Digest states it under SHA-1.
	SHA384, SHA512, SHA1Digest bool
}

// The identifiers the signer writes.
//
//nolint:gochecknoglobals // immutable identifiers.
var (
	oidSignedData        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidData              = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidAttrContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidAttrMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidSHA256            = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA1              = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidSHA384            = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512            = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	oidRSAEncryption     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidRSAPSS            = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidMGF1              = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}
	oidECDSAWithSHA256   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidTSTInfo           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	oidAttrTimestamp     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 14}
	oidAttrSigningCert   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 12}
	oidAttrSigningCertV2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
	oidTestPolicy        = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}
	oidKeyUsage          = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidExtKeyUsage       = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidTimeStamping      = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 8}
)

// What a timestamp states, and how it names its signer's certificate.
type imprint struct {
	HashAlgorithm pkix.AlgorithmIdentifier
	HashedMessage []byte
}

type statement struct {
	Version        int
	Policy         asn1.ObjectIdentifier
	MessageImprint imprint
	SerialNumber   *big.Int
	GenTime        time.Time `asn1:"generalized"`
}

type certID struct {
	CertHash []byte
}

type signingCertificate struct {
	Certs []certID
}

type attribute struct {
	Type   asn1.ObjectIdentifier
	Values []asn1.RawValue `asn1:"set"`
}

type issuerAndSerial struct {
	Issuer       asn1.RawValue
	SerialNumber *big.Int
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

type encapsulatedContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     []byte `asn1:"explicit,optional,omitempty,tag:0"`
}

type signedData struct {
	Version          int
	DigestAlgorithms []pkix.AlgorithmIdentifier `asn1:"set"`
	EncapContentInfo encapsulatedContentInfo
	Certificates     asn1.RawValue `asn1:"optional,tag:0"`
	SignerInfos      []signerInfo  `asn1:"set"`
}

type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}

// What an authority answers a request for a timestamp with.
type response struct {
	Status responseStatus
	Token  asn1.RawValue `asn1:"optional"`
}

type responseStatus struct {
	Status int
}

// Sign makes a detached SignedData over content, SHA-256 throughout, with
// the leaf: ECDSA as ecdsa-with-SHA256, RSA as rsaEncryption beside a
// sha256 digest algorithm, the pair openssl cms writes.
func (c *Chain) Sign(content []byte, opts SignOptions) ([]byte, error) {
	return c.signedData(oidData, content, nil, nil, opts)
}

// Stamp makes a timestamp token of a signature, with the leaf: a SignedData
// that carries what it states, the signature's digest and a time, and names
// the leaf among its signed attributes.
func (c *Chain) Stamp(signature []byte, opts StampOptions) ([]byte, error) {
	if opts.OfAnother {
		signature = append(bytes.Clone(signature), '!')
	}

	under, hash := oidSHA256, crypto.SHA256

	switch {
	case opts.SHA384:
		under, hash = oidSHA384, crypto.SHA384
	case opts.SHA512:
		under, hash = oidSHA512, crypto.SHA512
	case opts.SHA1Digest:
		under, hash = oidSHA1, crypto.SHA1
	}

	covered := hash.New()
	covered.Write(signature)

	stated, err := asn1.Marshal(statement{
		Version: 1, Policy: oidTestPolicy, SerialNumber: big.NewInt(1), GenTime: opts.At.UTC().Truncate(time.Second),
		MessageImprint: imprint{
			HashAlgorithm: pkix.AlgorithmIdentifier{Algorithm: under, Parameters: asn1.NullRawValue},
			HashedMessage: covered.Sum(nil),
		},
	})
	if err != nil {
		return nil, fmt.Errorf("TSTInfo: %w", err)
	}

	named := c.Leaf.Raw
	if opts.AnotherCertificate {
		named = c.Intermediate.Raw
	}

	var extra []attribute

	switch sum := sha256.Sum256(named); {
	case opts.NoCertificate:
	case opts.SHA1:
		// #nosec G401 -- RFC 2634's form names a certificate by its SHA-1.
		old := sha1.Sum(named)
		extra = []attribute{{
			Type:   oidAttrSigningCert,
			Values: []asn1.RawValue{mustMarshal(signingCertificate{Certs: []certID{{CertHash: old[:]}}})},
		}}
	default:
		extra = []attribute{{
			Type:   oidAttrSigningCertV2,
			Values: []asn1.RawValue{mustMarshal(signingCertificate{Certs: []certID{{CertHash: sum[:]}}})},
		}}
	}

	return c.signedData(
		oidTSTInfo,
		stated,
		stated,
		extra,
		SignOptions{Bare: opts.Bare, OmitRoot: opts.OmitRoot, Twice: opts.Twice},
	)
}

// Respond is the response an authority gives a request for a timestamp (RFC
// 3161, TimeStampResp): a status, 0 when it grants one, and the token, when
// there is one.
func Respond(status int, token []byte) ([]byte, error) {
	answer := response{Status: responseStatus{Status: status}}
	if token != nil {
		answer.Token = asn1.RawValue{FullBytes: token}
	}

	out, err := asn1.Marshal(answer)
	if err != nil {
		return nil, fmt.Errorf("TimeStampResp: %w", err)
	}

	return out, nil
}

// signedData makes a SignedData over content of a type, which it carries when
// carried is set, with attributes signed beside the two CMS requires.
func (c *Chain) signedData(
	contentType asn1.ObjectIdentifier,
	content, carried []byte,
	extra []attribute,
	opts SignOptions,
) ([]byte, error) {
	digest := sha256.Sum256(content)
	if opts.WrongDigest {
		digest = sha256.Sum256(append(content, '!'))
	}

	toSign := content

	var attrs asn1.RawValue

	if !opts.NoAttributes {
		set, err := asn1.MarshalWithParams(append([]attribute{
			{Type: oidAttrContentType, Values: []asn1.RawValue{mustMarshal(contentType)}},
			{Type: oidAttrMessageDigest, Values: []asn1.RawValue{mustMarshal(digest[:])}},
		}, extra...), "set")
		if err != nil {
			return nil, fmt.Errorf("attributes: %w", err)
		}

		toSign = set
		attrs = implicit(0, set)
	}

	sigAlg, signature, err := c.signature(toSign, opts.PSS)
	if err != nil {
		return nil, err
	}

	info := signerInfo{
		Version: 1,
		SID: mustMarshal(
			issuerAndSerial{Issuer: asn1.RawValue{FullBytes: c.Leaf.RawIssuer}, SerialNumber: c.Leaf.SerialNumber},
		),
		DigestAlgorithm:    pkix.AlgorithmIdentifier{Algorithm: oidSHA256, Parameters: asn1.NullRawValue},
		SignedAttrs:        attrs,
		SignatureAlgorithm: sigAlg,
		Signature:          signature,
	}

	if opts.BySubjectKeyID {
		info.Version = 3
		info.SID = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: c.Leaf.SubjectKeyId}
	}

	if opts.Stamp != nil {
		if info.UnsignedAttrs, err = stamped(opts.Stamp, signature); err != nil {
			return nil, err
		}
	}

	var certs []byte

	certs = append(certs, c.Leaf.Raw...)

	if !opts.OmitIntermediate {
		certs = append(certs, c.Intermediate.Raw...)
	}

	if !opts.OmitRoot {
		certs = append(certs, c.Root.Raw...)
	}

	signed := signedData{
		Version:          info.Version,
		DigestAlgorithms: []pkix.AlgorithmIdentifier{{Algorithm: oidSHA256, Parameters: asn1.NullRawValue}},
		EncapContentInfo: encapsulatedContentInfo{ContentType: contentType, Content: carried},
		Certificates:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: certs},
		SignerInfos:      []signerInfo{info},
	}

	if opts.Bare {
		signed.Certificates = asn1.RawValue{}
	}

	if opts.Twice {
		signed.SignerInfos = append(signed.SignerInfos, info)
	}

	body, err := asn1.Marshal(signed)
	if err != nil {
		return nil, fmt.Errorf("SignedData: %w", err)
	}

	out, err := asn1.Marshal(
		contentInfo{
			ContentType: oidSignedData,
			Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: body},
		},
	)
	if err != nil {
		return nil, fmt.Errorf("ContentInfo: %w", err)
	}

	return out, nil
}

// signature signs with the leaf's key, and names the algorithm it signed
// under.
func (c *Chain) signature(toSign []byte, pss *PSS) (pkix.AlgorithmIdentifier, []byte, error) {
	var (
		how    crypto.SignerOpts = crypto.SHA256
		random io.Reader
	)

	sigAlg := pkix.AlgorithmIdentifier{Algorithm: oidECDSAWithSHA256}
	if c.rsa {
		sigAlg = pkix.AlgorithmIdentifier{Algorithm: oidRSAEncryption, Parameters: asn1.NullRawValue}
	}

	if pss != nil {
		how, random = &rsa.PSSOptions{SaltLength: pss.Salt, Hash: crypto.SHA256}, rand.Reader
		sigAlg = pkix.AlgorithmIdentifier{Algorithm: oidRSAPSS, Parameters: pss.parameters()}
	}

	hashed := sha256.Sum256(toSign)

	signature, err := c.key.Sign(random, hashed[:], how)
	if err != nil {
		return sigAlg, nil, fmt.Errorf("signing: %w", err)
	}

	return sigAlg, signature, nil
}

// parameters is RSASSA-PSS-params as the options have them said.
func (p *PSS) parameters() asn1.RawValue {
	if p.NoParameters {
		return asn1.RawValue{}
	}

	named := func(weak bool) pkix.AlgorithmIdentifier {
		if weak {
			return pkix.AlgorithmIdentifier{Algorithm: oidSHA1, Parameters: asn1.NullRawValue}
		}

		return pkix.AlgorithmIdentifier{Algorithm: oidSHA256, Parameters: asn1.NullRawValue}
	}

	states := p.Salt
	if p.States != nil {
		states = *p.States
	}

	trailer := 1
	if p.Trailer != 0 {
		trailer = p.Trailer
	}

	return mustMarshal(struct {
		Hash    pkix.AlgorithmIdentifier `asn1:"explicit,tag:0"`
		MGF     pkix.AlgorithmIdentifier `asn1:"explicit,tag:1"`
		Salt    int                      `asn1:"explicit,tag:2"`
		Trailer int                      `asn1:"explicit,tag:3"`
	}{
		Hash:    named(p.SHA1),
		MGF:     pkix.AlgorithmIdentifier{Algorithm: oidMGF1, Parameters: mustMarshal(named(p.SHA1Mask))},
		Salt:    states,
		Trailer: trailer,
	})
}

// stamped is the unsigned attributes of a signature that carries a timestamp
// token of itself.
func stamped(stamp func([]byte) ([]byte, error), signature []byte) (asn1.RawValue, error) {
	token, err := stamp(signature)
	if err != nil {
		return asn1.RawValue{}, err
	}

	set, err := asn1.MarshalWithParams([]attribute{
		{Type: oidAttrTimestamp, Values: []asn1.RawValue{{FullBytes: token}}},
	}, "set")
	if err != nil {
		return asn1.RawValue{}, fmt.Errorf("unsigned attributes: %w", err)
	}

	return implicit(1, set), nil
}

// implicit is a SET's elements under a context tag: [n] IMPLICIT SET OF.
func implicit(tag int, set []byte) asn1.RawValue {
	elements := set[2:]

	if set[1]&0x80 != 0 {
		// A long-form length: the header is longer than two bytes.
		elements = set[2+int(set[1]&longFormLengthMask):]
	}

	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: tag, IsCompound: true, Bytes: elements}
}

func mustMarshal(v any) asn1.RawValue {
	der, err := asn1.Marshal(v)
	if err != nil {
		panic(err)
	}

	return asn1.RawValue{FullBytes: der}
}

// CertsOnly is a certs-only SignedData (the .p7c a CA publishes) carrying
// the given certificates.
func CertsOnly(certs ...*x509.Certificate) ([]byte, error) {
	var raw []byte
	for _, cert := range certs {
		raw = append(raw, cert.Raw...)
	}

	body, err := asn1.Marshal(signedData{
		Version:          1,
		DigestAlgorithms: []pkix.AlgorithmIdentifier{},
		EncapContentInfo: encapsulatedContentInfo{ContentType: oidData},
		Certificates:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: raw},
		SignerInfos:      []signerInfo{},
	})
	if err != nil {
		return nil, fmt.Errorf("SignedData: %w", err)
	}

	out, err := asn1.Marshal(
		contentInfo{
			ContentType: oidSignedData,
			Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: body},
		},
	)
	if err != nil {
		return nil, fmt.Errorf("ContentInfo: %w", err)
	}

	return out, nil
}
