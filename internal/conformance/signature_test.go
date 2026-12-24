package conformance_test

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	gobundle "github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/verify"

	"go.farcloser.world/trust/internal/sigstore"
)

// A signature is held as sigstore-go holds it: over each of the suite's
// bundles that both read, and the content of its case named by each digest
// a signature may be over, the two agree on whether the certificate's key
// signed it.
func TestASignatureIsHeldAsSigstoreGoHoldsIt(t *testing.T) {
	t.Parallel()

	var held, refused int

	for _, path := range on(t, filepath.Join("testdata", "bundle-verify", "*", "bundle.sigstore.json")) {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}

		var theirs gobundle.Bundle

		read, err := sigstore.ReadBundle(raw)
		if err != nil || theirs.UnmarshalJSON(raw) != nil {
			continue
		}

		signature, err := theirs.SignatureContent()
		if err != nil {
			t.Fatal(err)
		}

		signer, err := theirs.VerificationContent()
		if err != nil {
			t.Fatal(err)
		}

		content := optional(t, filepath.Join(filepath.Dir(path), "artifact"), filepath.Join("testdata", "a.txt"))

		for hash, name := range map[crypto.Hash]string{
			crypto.SHA256: "sha256",
			crypto.SHA384: "sha384",
			crypto.SHA512: "sha512",
		} {
			hasher := hash.New()
			hasher.Write(content)
			digest := hasher.Sum(nil)

			_, err = sigstore.Signed(read, hash, digest)
			theirErr := verify.VerifySignatureWithArtifactDigests(
				signature, signer, nil, []verify.ArtifactDigest{{Algorithm: name, Digest: digest}},
			)

			if (err == nil) != (theirErr == nil) {
				t.Errorf("%s by its %s: held with %v, and by sigstore-go with %v", path, name, err, theirErr)
			}

			if err == nil {
				held++
			} else {
				refused++
			}
		}
	}

	// Agreement over nothing held, or nothing refused, would show nothing.
	if held < 20 || refused < 20 {
		t.Errorf("%d signatures held and %d refused: too few to compare", held, refused)
	}

	t.Logf("%d signatures held, %d refused", held, refused)
}

// A digest signed by an Ed25519 key is held as sigstore-go holds it, which
// no bundle of the suite shows: as Ed25519ph over a SHA-512, and not as a
// message that the digest would be.
func TestADigestSignedByAnEd25519KeyIsHeldAsSigstoreGoHoldsIt(t *testing.T) {
	t.Parallel()

	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "a signer"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}

	raw, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}

	certificate, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}

	digest := sha512.Sum512([]byte("what is signed"))

	for name, signed := range map[string]struct {
		how   crypto.SignerOpts
		holds bool
	}{
		"as Ed25519ph": {crypto.SHA512, true},
		"as a message": {crypto.Hash(0), false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			signature, err := private.Sign(rand.Reader, digest[:], signed.how)
			if err != nil {
				t.Fatal(err)
			}

			_, err = sigstore.Signed(sigstore.Bundle{
				Certificate: certificate,
				Message:     &sigstore.Message{Hash: crypto.SHA512, Digest: digest[:], Signature: signature},
			}, crypto.SHA512, digest[:])
			theirErr := verify.VerifySignatureWithArtifactDigests(
				gobundle.NewMessageSignature(digest[:], "SHA2_512", signature),
				gobundle.NewCertificate(certificate),
				nil,
				[]verify.ArtifactDigest{{Algorithm: "sha512", Digest: digest[:]}},
			)

			if (err == nil) != signed.holds || (theirErr == nil) != signed.holds {
				t.Errorf("held with %v, and by sigstore-go with %v", err, theirErr)
			}
		})
	}
}

// A signature by an RSA key is held as sigstore-go holds it, at sizes no
// bundle of the suite has: at 2048, 3072 and 4096 bits, and at no other.
func TestASignatureByAnRSAKeyIsHeldAsSigstoreGoHoldsIt(t *testing.T) {
	t.Parallel()

	digest := sha256.Sum256([]byte("what is signed"))

	for bits, holds := range map[int]bool{1024: false, 2040: false, 2048: true, 3072: true, 4096: true} {
		t.Run(strconv.Itoa(bits), func(t *testing.T) {
			t.Parallel()

			private, err := rsa.GenerateKey(rand.Reader, bits)
			if err != nil {
				t.Fatal(err)
			}

			template := &x509.Certificate{
				SerialNumber: big.NewInt(1),
				Subject:      pkix.Name{CommonName: "a signer"},
				NotBefore:    time.Now().Add(-time.Hour),
				NotAfter:     time.Now().Add(time.Hour),
			}

			raw, err := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
			if err != nil {
				t.Fatal(err)
			}

			certificate, err := x509.ParseCertificate(raw)
			if err != nil {
				t.Fatal(err)
			}

			signature, err := rsa.SignPKCS1v15(rand.Reader, private, crypto.SHA256, digest[:])
			if err != nil {
				t.Fatal(err)
			}

			_, err = sigstore.Signed(sigstore.Bundle{
				Certificate: certificate,
				Message:     &sigstore.Message{Hash: crypto.SHA256, Digest: digest[:], Signature: signature},
			}, crypto.SHA256, digest[:])
			theirErr := verify.VerifySignatureWithArtifactDigests(
				gobundle.NewMessageSignature(digest[:], "SHA2_256", signature),
				gobundle.NewCertificate(certificate),
				nil,
				[]verify.ArtifactDigest{{Algorithm: "sha256", Digest: digest[:]}},
			)

			if (err == nil) != holds || (theirErr == nil) != holds {
				t.Errorf("held with %v, and by sigstore-go with %v", err, theirErr)
			}
		})
	}
}
