package cms_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"slices"
	"testing"
	"time"

	"go.farcloser.world/trust"
	"go.farcloser.world/trust/cms"
	"go.farcloser.world/trust/cms/cmstest"
	wire "go.farcloser.world/trust/internal/cms"
	signer "go.farcloser.world/trust/internal/cms/cmstest"
)

// What a publisher serves is not the publisher's until verified, and may be
// anything: these tests rewrite what a test publisher signed.

// The parts of a signature (RFC 5652) a test rewrites, the others kept as
// they were served.
type (
	contentInfo struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue `asn1:"explicit,tag:0"`
	}

	signedData struct {
		Version          int
		DigestAlgorithms asn1.RawValue
		EncapContentInfo asn1.RawValue
		Certificates     asn1.RawValue `asn1:"optional,tag:0"`
		SignerInfos      []signerInfo  `asn1:"set"`
	}

	signerInfo struct {
		Version            int
		SID                asn1.RawValue
		DigestAlgorithm    asn1.RawValue
		SignedAttrs        asn1.RawValue `asn1:"optional,tag:0"`
		SignatureAlgorithm asn1.RawValue
		Signature          []byte
		UnsignedAttrs      asn1.RawValue `asn1:"optional,tag:1"`
	}

	attribute struct {
		Type   asn1.ObjectIdentifier
		Values asn1.RawValue `asn1:"set"`
	}
)

// Most of each that a signature may hold.
const (
	mostSigners    = 4
	mostTimestamps = 2
	mostRSABits    = 8192
)

// within is the content of a constructed value under a context tag.
func within(tag int, content []byte) asn1.RawValue {
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: tag, IsCompound: true, Bytes: content}
}

// encoded is a value's DER.
func encoded(tb testing.TB, value any) []byte {
	tb.Helper()

	der, err := asn1.Marshal(value)
	if err != nil {
		tb.Fatal(err)
	}

	return der
}

// reshaped is a SignedData, a signature or a timestamp token, as change
// leaves it.
func reshaped(tb testing.TB, served []byte, change func(signed *signedData)) []byte {
	tb.Helper()

	var (
		info   contentInfo
		signed signedData
	)

	if _, err := asn1.Unmarshal(served, &info); err != nil {
		tb.Fatal(err)
	}

	if _, err := asn1.Unmarshal(info.Content.Bytes, &signed); err != nil {
		tb.Fatal(err)
	}

	change(&signed)

	info.Content = within(0, encoded(tb, signed))

	return encoded(tb, info)
}

// unsigned is a signer whose signature is one bit off: it is read, hashed
// for and checked like any other, and holds for nothing.
func unsigned(info signerInfo) signerInfo {
	info.Signature = bytes.Clone(info.Signature)
	info.Signature[len(info.Signature)-1] ^= 1

	return info
}

// signers is a signature with so many signers that hold for nothing beside
// the publisher's own. Where its own comes among them is the encoding's to
// say: the members of a set are written in the order of their octets.
func signers(tb testing.TB, signature []byte, others int) []byte {
	tb.Helper()

	return reshaped(tb, signature, func(signed *signedData) {
		own := signed.SignerInfos[0]
		signed.SignerInfos = append(slices.Repeat([]signerInfo{unsigned(own)}, others), own)
	})
}

// carrying is a signature that carries more certificates than it did.
func carrying(tb testing.TB, signature []byte, more ...[]byte) []byte {
	tb.Helper()

	return reshaped(tb, signature, func(signed *signedData) {
		signed.Certificates = within(0, slices.Concat(signed.Certificates.Bytes, slices.Concat(more...)))
	})
}

// costly is a certificate whose key is an RSA modulus of so many bits, that
// nobody holds the other half of, issued by nobody.
func costly(tb testing.TB, bits int) []byte {
	tb.Helper()

	modulus := bytes.Repeat([]byte{0xC1}, (bits+7)/8)
	modulus[0] = 0xFF >> (len(modulus)*8 - bits)

	issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}

	der, err := x509.CreateCertificate(rand.Reader,
		&x509.Certificate{
			SerialNumber: big.NewInt(7),
			Subject:      pkix.Name{CommonName: "Costly"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
		},
		&x509.Certificate{Subject: pkix.Name{CommonName: "Nobody"}},
		&rsa.PublicKey{N: new(big.Int).SetBytes(modulus), E: 65537},
		issuer,
	)
	if err != nil {
		tb.Fatal(err)
	}

	return der
}

// TestContentIsReadOnceHoweverManySigners: a signature has as many signers
// as it may hold, and content may be gigabytes. It is hashed once.
func TestContentIsReadOnceHoweverManySigners(t *testing.T) {
	t.Parallel()

	signs := cmstest.New(t, "Releases", "Publisher Ltd")
	content := []byte("what the publisher released")
	publisher := pinned(t, signs.Pin())
	signature := signs.Sign(content)
	now := time.Now()

	for name, served := range map[string][]byte{
		"the publisher's alone":                signature,
		"the publisher's and one other":        signers(t, signature, 1),
		"the publisher's among as many as may": signers(t, signature, mostSigners-1),
	} {
		asked := 0
		if err := publisher.Signed(pieces(content, &asked), served, now); err != nil || asked != 1 {
			t.Errorf("%s: %v, content read %d times; want once", name, err, asked)
		}
	}

	// None of them the publisher's: refused on one read all the same.
	none := reshaped(t, signature, func(signed *signedData) {
		own := signed.SignerInfos[0]
		signed.SignerInfos = slices.Repeat([]signerInfo{unsigned(own)}, mostSigners)
	})

	asked := 0
	refused(t, "signers that hold for nothing", publisher.Signed(pieces(content, &asked), none, now))

	if asked != 1 {
		t.Errorf("content read %d times for %d signers that hold for nothing; want once", asked, mostSigners)
	}

	// Content that cannot be read is asked for once, and no more.
	asked = 0
	failing := func(io.Writer) error {
		asked++

		return errStore
	}

	if err := publisher.Signed(failing, none, now); !errors.Is(err, errStore) || asked != 1 {
		t.Errorf("%v, content that fails read %d times; want its error, and once", err, asked)
	}
}

// TestASignatureHoldsOnlySoManySigners: each signer served costs its reader
// operations with keys the signature carries, so a signature of more than it
// may hold is refused, the publisher's own among them or not, before anything
// is read.
func TestASignatureHoldsOnlySoManySigners(t *testing.T) {
	t.Parallel()

	signs := cmstest.New(t, "Releases", "Publisher Ltd")
	content := []byte("what the publisher released")
	publisher := pinned(t, signs.Pin())
	signature := signs.Sign(content)
	now := time.Now()

	if err := publisher.Signed(trust.Bytes(content), signers(t, signature, mostSigners-1), now); err != nil {
		t.Errorf("the publisher's among %d signers: %v", mostSigners, err)
	}

	asked := 0
	refused(t, "the publisher's among one signer more",
		publisher.Signed(pieces(content, &asked), signers(t, signature, mostSigners), now), "signers")

	if asked != 0 {
		t.Errorf("content read %d times for a signature refused whole", asked)
	}
}

// TestACertificateWithACostlyKeyIsRefused: a key costs whoever uses it what
// its maker chose, and a certificate served is a key its sender chose. One
// with an RSA modulus longer than a certificate has is refused where it is
// read, in a signature and in a file of roots, whoever it claims to be.
func TestACertificateWithACostlyKeyIsRefused(t *testing.T) {
	t.Parallel()

	signs := cmstest.New(t, "Releases", "Publisher Ltd")
	content := []byte("what the publisher released")
	publisher := pinned(t, signs.Pin())
	signature := signs.Sign(content)
	now := time.Now()

	longest, longer := costly(t, mostRSABits), costly(t, mostRSABits+1)

	if err := publisher.Signed(trust.Bytes(content), carrying(t, signature, longest), now); err != nil {
		t.Errorf("a signature that carries a certificate with an RSA key of %d bits: %v", mostRSABits, err)
	}

	asked := 0
	refused(t, "a signature that carries a certificate with a longer key",
		publisher.Signed(pieces(content, &asked), carrying(t, signature, longer), now), "RSA", "8193")

	if asked != 0 {
		t.Errorf("content read %d times for a signature refused whole", asked)
	}

	asPEM := func(der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}) }

	// As a certificates-only PKCS#7: a signature of nothing, by nobody.
	asPKCS7 := func(der []byte) []byte {
		return reshaped(t, signature, func(signed *signedData) {
			signed.Certificates = within(0, der)
			signed.SignerInfos = nil
		})
	}

	for name, file := range map[string][]byte{
		"as PEM":            asPEM(longest),
		"as DER":            longest,
		"as PKCS#7":         asPKCS7(longest),
		"as PEM, with ours": slices.Concat(signs.Roots(), asPEM(longest)),
	} {
		if _, err := publisher.Roots(file); err != nil {
			t.Errorf("a file of roots with an RSA key of %d bits, %s: %v", mostRSABits, name, err)
		}
	}

	for name, file := range map[string][]byte{
		"as PEM":            asPEM(longer),
		"as DER":            longer,
		"as PKCS#7":         asPKCS7(longer),
		"as PEM, with ours": slices.Concat(signs.Roots(), asPEM(longer)),
	} {
		_, err := publisher.Roots(file)
		refused(t, "a file of roots with a longer RSA key, "+name, err, "RSA", "8193")
	}
}

// timestamps is a dated signature with the timestamps of its signature as
// change leaves them.
func timestamps(tb testing.TB, dated []byte, change func(tokens [][]byte) [][]byte) []byte {
	tb.Helper()

	return reshaped(tb, dated, func(signed *signedData) {
		var (
			attr   attribute
			tokens [][]byte
		)

		if _, err := asn1.Unmarshal(signed.SignerInfos[0].UnsignedAttrs.Bytes, &attr); err != nil {
			tb.Fatal(err)
		}

		for rest := attr.Values.Bytes; len(rest) != 0; {
			var token asn1.RawValue

			var err error

			if rest, err = asn1.Unmarshal(rest, &token); err != nil {
				tb.Fatal(err)
			}

			tokens = append(tokens, token.FullBytes)
		}

		attr.Values = asn1.RawValue{
			Class:      asn1.ClassUniversal,
			Tag:        asn1.TagSet,
			IsCompound: true,
			Bytes:      slices.Concat(change(tokens)...),
		}
		signed.SignerInfos[0].UnsignedAttrs = within(1, encoded(tb, attr))
	})
}

// TestASignatureIsDatedBySoManyTimestampsOfOneSignerEach: a timestamp costs
// its reader as a signature does. A signature carries two at most, and a
// timestamp bears its authority's signature and no other.
func TestASignatureIsDatedBySoManyTimestampsOfOneSignerEach(t *testing.T) {
	t.Parallel()

	signs := cmstest.New(t, "Releases", "Publisher Ltd")
	authority := cmstest.NewAuthority(t)
	content := trust.Bytes([]byte("what the publisher released"))
	now := time.Now()
	dated := signs.SignDated([]byte("what the publisher released"), authority, now.Add(-time.Minute))

	pin := signs.Pin()
	pin.TimestampRoot = authority.Root()
	publisher := pinned(t, pin)

	// A timestamp whose one signer holds for nothing, and one with as many
	// signers, the authority's own first.
	undated := func(token []byte) []byte {
		return reshaped(t, token, func(signed *signedData) {
			signed.SignerInfos[0] = unsigned(signed.SignerInfos[0])
		})
	}
	crowded := func(token []byte, signers int) []byte {
		return reshaped(t, token, func(signed *signedData) {
			own := signed.SignerInfos[0]
			signed.SignerInfos = append([]signerInfo{own}, slices.Repeat([]signerInfo{unsigned(own)}, signers-1)...)
		})
	}

	holds := map[string]func(tokens [][]byte) [][]byte{
		"as it was made": func(tokens [][]byte) [][]byte { return tokens },
		"the authority's, the last of as many as may be": func(tokens [][]byte) [][]byte {
			return append(slices.Repeat([][]byte{undated(tokens[0])}, mostTimestamps-1), tokens[0])
		},
	}

	for name, change := range holds {
		if err := publisher.Signed(content, timestamps(t, dated, change), now); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	for name, change := range map[string]func(tokens [][]byte) [][]byte{
		"one timestamp more, the authority's last": func(tokens [][]byte) [][]byte {
			return append(slices.Repeat([][]byte{undated(tokens[0])}, mostTimestamps), tokens[0])
		},
		"one timestamp more, the authority's first": func(tokens [][]byte) [][]byte {
			return append([][]byte{tokens[0]}, slices.Repeat([][]byte{undated(tokens[0])}, mostTimestamps)...)
		},
		"a timestamp with two signers": func(tokens [][]byte) [][]byte {
			return [][]byte{crowded(tokens[0], 2)}
		},
		"a timestamp with no signer": func(tokens [][]byte) [][]byte {
			return [][]byte{reshaped(t, tokens[0], func(signed *signedData) { signed.SignerInfos = nil })}
		},
	} {
		refused(t, name, publisher.Signed(content, timestamps(t, dated, change), now), "timestamp")
	}
}

// holder is a certificate holder under an authority, and colleague another
// under the same one: each signs content, and none gives its key.
func holder(tb testing.TB, subject pkix.Name) *signer.Chain {
	tb.Helper()

	chain, err := signer.NewChain(signer.Options{Subject: subject})
	if err != nil {
		tb.Fatal(err)
	}

	return chain
}

func colleague(tb testing.TB, of *signer.Chain, subject pkix.Name) *signer.Chain {
	tb.Helper()

	chain, err := of.Colleague(subject)
	if err != nil {
		tb.Fatal(err)
	}

	return chain
}

// signedBy is the signature of a holder over content.
func signedBy(tb testing.TB, chain *signer.Chain, content []byte) []byte {
	tb.Helper()

	signature, err := chain.Sign(content, signer.SignOptions{})
	if err != nil {
		tb.Fatal(err)
	}

	return signature
}

// together is one signature with the signers of several, and the
// certificates each carried.
func together(tb testing.TB, first []byte, more ...[]byte) []byte {
	tb.Helper()

	var others signedData

	for _, signature := range more {
		reshaped(tb, signature, func(signed *signedData) {
			others.SignerInfos = append(others.SignerInfos, signed.SignerInfos...)
			others.Certificates.Bytes = slices.Concat(others.Certificates.Bytes, signed.Certificates.Bytes)
		})
	}

	return reshaped(tb, first, func(signed *signedData) {
		signed.SignerInfos = append(signed.SignerInfos, others.SignerInfos...)
		signed.Certificates = within(0, slices.Concat(signed.Certificates.Bytes, others.Certificates.Bytes))
	})
}

// TestThePublishersSignatureIsTakenWhereverItComesAmongSeveral: a file two
// customers of one authority signed is each one's, to who pins each, and
// nobody else's.
func TestThePublishersSignatureIsTakenWhereverItComesAmongSeveral(t *testing.T) {
	t.Parallel()

	content := []byte("what the publisher released")
	now := time.Now()

	releases := holder(t, pkix.Name{CommonName: "Releases", Organization: []string{"Publisher Ltd"}})
	nightlies := colleague(t, releases, pkix.Name{CommonName: "Nightlies", Organization: []string{"Publisher Ltd"}})
	partner := colleague(t, releases, pkix.Name{CommonName: "Releases", Organization: []string{"Partner Ltd"}})

	pin := func(commonName, organization string) cms.Pin {
		return cms.Pin{Root: wire.Fingerprint(releases.Root), CommonName: commonName, Organization: organization}
	}

	all := together(t, signedBy(t, releases, content), signedBy(t, nightlies, content), signedBy(t, partner, content))
	other := together(t, signedBy(t, releases, []byte("another release")), signedBy(t, nightlies, content))

	// Whichever of them the encoding writes first, each is found.
	for _, whose := range []cms.Pin{
		pin("Releases", "Publisher Ltd"),
		pin("Nightlies", "Publisher Ltd"),
		pin("Releases", "Partner Ltd"),
	} {
		asked := 0
		if err := pinned(t, whose).Signed(pieces(content, &asked), all, now); err != nil || asked != 1 {
			t.Errorf(
				"%s (%s), one of three signers: %v, content read %d times",
				whose.CommonName,
				whose.Organization,
				err,
				asked,
			)
		}
	}

	// A name none of them bears, and the name of one whose signature is of
	// other content: the refusal says whose the signatures that hold are.
	refused(t, "a name none of three signers bears",
		pinned(t, pin("Nightlies", "Partner Ltd")).Signed(trust.Bytes(content), all, now),
		"CN=Releases,O=Publisher Ltd", "CN=Nightlies,O=Publisher Ltd", "CN=Releases,O=Partner Ltd")
	refused(t, "the one of two signers whose signature is of other content",
		pinned(t, pin("Releases", "Publisher Ltd")).Signed(trust.Bytes(content), other, now),
		"CN=Nightlies,O=Publisher Ltd")

	if err := pinned(t, pin("Nightlies", "Publisher Ltd")).Signed(trust.Bytes(content), other, now); err != nil {
		t.Errorf("the one of two signers whose signature is of the content: %v", err)
	}
}

// TestACertificateOfTwoCommonNamesIsNobodys: a certificate bears one common
// name. One that bears two is not the holder of either, whichever comes
// last, which is the one a reader of the last would take.
func TestACertificateOfTwoCommonNamesIsNobodys(t *testing.T) {
	t.Parallel()

	content := []byte("what the publisher released")
	now := time.Now()
	commonName := asn1.ObjectIdentifier{2, 5, 4, 3}
	organization := asn1.ObjectIdentifier{2, 5, 4, 10}

	for name, names := range map[string][]string{
		"the one pinned last":  {"Someone", "Releases"},
		"the one pinned first": {"Releases", "Someone"},
		"the one pinned twice": {"Releases", "Releases"},
	} {
		chain := holder(t, pkix.Name{CommonName: "Releases", ExtraNames: []pkix.AttributeTypeAndValue{
			{Type: organization, Value: "Publisher Ltd"},
			{Type: commonName, Value: names[0]},
			{Type: commonName, Value: names[1]},
		}})
		publisher := pinned(t, cms.Pin{
			Root:         wire.Fingerprint(chain.Root),
			CommonName:   "Releases",
			Organization: "Publisher Ltd",
		})

		refused(
			t,
			name,
			publisher.Signed(trust.Bytes(content), signedBy(t, chain, content), now),
			names[0],
			names[1],
		)
	}
}

// TestASignatureOfTwoHashesIsRefused: a signer names the hash of its digest,
// and its signature algorithm may name one too. The first is signed by
// nothing, so whoever serves the signature can write another there: two
// readers, each going by one of the two, would not read the same signature.
func TestASignatureOfTwoHashesIsRefused(t *testing.T) {
	t.Parallel()

	signs := cmstest.New(t, "Releases", "Publisher Ltd")
	content := []byte("what the publisher released")
	publisher := pinned(t, signs.Pin())
	now := time.Now()

	sha384 := encoded(t, pkix.AlgorithmIdentifier{
		Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}, Parameters: asn1.NullRawValue,
	})

	served := reshaped(t, signs.Sign(content), func(signed *signedData) {
		signed.SignerInfos[0].DigestAlgorithm = asn1.RawValue{FullBytes: sha384}
	})

	refused(t, "a digest under SHA-384 signed under SHA-256",
		publisher.Signed(trust.Bytes(content), served, now), "SHA-384")
}
