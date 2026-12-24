package sigstore_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net/url"
	"testing"
	"time"

	"go.farcloser.world/integrity/digest"

	"go.farcloser.world/trust"
	"go.farcloser.world/trust/internal/cms/cmstest"
	"go.farcloser.world/trust/sigstore"
)

const edWorkflow = "https://github.com/an-owner/a-repository/.github/workflows/release.yml@refs/tags/v1"

type raw struct {
	RawBytes []byte `json:"rawBytes"`
}

// certifier is an authority as a trusted root lists one.
func certifier(uri string, chain ...*x509.Certificate) map[string]any {
	certificates := make([]raw, len(chain))
	for place, certificate := range chain {
		certificates[place] = raw{certificate.Raw}
	}

	return map[string]any{
		"subject":   map[string]string{"organization": "a sigstore of the tests", "commonName": uri},
		"uri":       uri,
		"certChain": map[string]any{"certificates": certificates},
		"validFor":  map[string]string{"start": "2020-01-01T00:00:00Z"},
	}
}

// edSigstore is a sigstore made on the spot, with no log: a certificate
// authority, which issued a certificate to an Ed25519 key for the ten minutes
// around half an hour ago, and a timestamp authority.
type edSigstore struct {
	trustedRoot []byte
	key         ed25519.PrivateKey
	certificate *x509.Certificate
	stamper     *cmstest.Chain
}

func edSigstoreOf(t *testing.T) edSigstore {
	t.Helper()

	authorityKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	authority := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "a certificate authority"},
		NotBefore:             time.Now().AddDate(-1, 0, 0),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}

	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	subject, err := url.Parse(edWorkflow)
	if err != nil {
		t.Fatal(err)
	}

	half := time.Now().Add(-30 * time.Minute)

	issued := func(template *x509.Certificate, holder crypto.PublicKey) *x509.Certificate {
		der, failed := x509.CreateCertificate(rand.Reader, template, authority, holder, authorityKey)
		if failed != nil {
			t.Fatal(failed)
		}

		certificate, failed := x509.ParseCertificate(der)
		if failed != nil {
			t.Fatal(failed)
		}

		return certificate
	}

	stamper, err := cmstest.NewChain(cmstest.Options{Timestamping: true})
	if err != nil {
		t.Fatal(err)
	}

	trustedRoot, err := json.Marshal(map[string]any{
		"mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
		"certificateAuthorities": []any{
			certifier("ca.example", issued(authority, authorityKey.Public())),
		},
		"timestampAuthorities": []any{
			certifier("tsa.example", stamper.Leaf, stamper.Intermediate, stamper.Root),
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	return edSigstore{
		trustedRoot: trustedRoot,
		key:         key,
		certificate: issued(&x509.Certificate{
			SerialNumber: big.NewInt(2),
			NotBefore:    half.Add(-5 * time.Minute),
			NotAfter:     half.Add(5 * time.Minute),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
			URIs:         []*url.URL{subject},
		}, public),
		stamper: stamper,
	}
}

// bundle is a signature of the sigstore's key as a bundle has one: over a
// SHA-512 of the content, as the bundle says, and dated half an hour ago.
func (s edSigstore) bundle(t *testing.T, content digest.Digest, signature []byte) []byte {
	t.Helper()

	token, err := s.stamper.Stamp(signature, cmstest.StampOptions{At: time.Now().Add(-30 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}

	response, err := cmstest.Respond(0, token)
	if err != nil {
		t.Fatal(err)
	}

	bundle, err := json.Marshal(map[string]any{
		"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": map[string]any{
			"certificate": raw{s.certificate.Raw},
			"timestampVerificationData": map[string]any{
				"rfc3161Timestamps": []any{map[string][]byte{"signedTimestamp": response}},
			},
		},
		"messageSignature": map[string]any{
			"messageDigest": map[string]any{"algorithm": "SHA2_512", "digest": content.Bytes()},
			"signature":     signature,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	return bundle
}

// What Signed says of an Ed25519 key, on a whole bundle.
func TestAnEd25519KeySignsADigestAsEd25519phDoes(t *testing.T) {
	t.Parallel()

	const content = "what the publisher released\n"

	made := edSigstoreOf(t)
	named := digest.SHA512.Of([]byte(content))

	authority, err := sigstore.ParseAuthority(made.trustedRoot, sigstore.Proof{Timestamps: 1})
	if err != nil {
		t.Fatal(err)
	}

	prehashed, err := made.key.Sign(rand.Reader, named.Bytes(), &ed25519.Options{Hash: crypto.SHA512})
	if err != nil {
		t.Fatal(err)
	}

	signedBy := func(signer sigstore.Signer) error {
		if signer.Subject != edWorkflow {
			return errNobody
		}

		return nil
	}

	if _, err = authority.Signed(named, made.bundle(t, named, prehashed), signedBy); err != nil {
		t.Errorf("signed as Ed25519ph, over the SHA-512 of the content: %v", err)
	}

	for name, test := range map[string]struct {
		content   digest.Digest
		signature []byte
	}{
		"as Ed25519ph, the content named by its SHA-256": {digest.SHA256.Of([]byte(content)), prehashed},
		"plainly, over the digest":                       {named, ed25519.Sign(made.key, named.Bytes())},
		"plainly, over the content":                      {named, ed25519.Sign(made.key, []byte(content))},
	} {
		if _, err = authority.Signed(
			test.content, made.bundle(t, named, test.signature), signedBy,
		); !errors.Is(err, trust.ErrRefused) {
			t.Errorf("signed %s: got %v, want a refusal", name, err)
		}
	}
}
