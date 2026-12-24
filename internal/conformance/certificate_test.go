package conformance_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	gobundle "github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"

	"go.farcloser.world/trust/internal/sigstore"
)

// around is the times at which whether a certificate is good may change:
// each bound of what it and each certificate authority are good for, and a
// second to either side.
func around(read sigstore.Bundle, trusted sigstore.Root) []time.Time {
	bounds := []time.Time{read.Certificate.NotBefore, read.Certificate.NotAfter}

	for _, certifier := range trusted.Certifiers {
		bounds = append(bounds, certifier.Valid.Start, certifier.Valid.End)
	}

	var times []time.Time

	for _, bound := range bounds {
		if !bound.IsZero() {
			times = append(times, bound.Add(-time.Second), bound, bound.Add(time.Second))
		}
	}

	return times
}

func sameSigner(read sigstore.Signer, theirs certificate.Summary) bool {
	return read == sigstore.Signer{
		Issuer:                              theirs.Issuer,
		Subject:                             theirs.SubjectAlternativeName,
		BuildSignerURI:                      theirs.BuildSignerURI,
		BuildSignerDigest:                   theirs.BuildSignerDigest,
		RunnerEnvironment:                   theirs.RunnerEnvironment,
		SourceRepositoryURI:                 theirs.SourceRepositoryURI,
		SourceRepositoryDigest:              theirs.SourceRepositoryDigest,
		SourceRepositoryRef:                 theirs.SourceRepositoryRef,
		SourceRepositoryIdentifier:          theirs.SourceRepositoryIdentifier,
		SourceRepositoryOwnerURI:            theirs.SourceRepositoryOwnerURI,
		SourceRepositoryOwnerIdentifier:     theirs.SourceRepositoryOwnerIdentifier,
		BuildConfigURI:                      theirs.BuildConfigURI,
		BuildConfigDigest:                   theirs.BuildConfigDigest,
		BuildTrigger:                        theirs.BuildTrigger,
		RunInvocationURI:                    theirs.RunInvocationURI,
		SourceRepositoryVisibilityAtSigning: theirs.SourceRepositoryVisibilityAtSigning,
	}
}

// A certificate is held as sigstore-go holds it: over the certificate of
// each of the suite's bundles and the trusted root of its case, the two
// agree on whether a certificate authority issued it, good at each time
// that may change the answer, and on what it says of who signed.
func TestACertificateIsHeldAsSigstoreGoHoldsIt(t *testing.T) {
	t.Parallel()

	var held, refused int

	for _, path := range on(t, filepath.Join("testdata", "bundle-verify", "*", "bundle.sigstore.json")) {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}

		rawRoot := optional(t, filepath.Join(filepath.Dir(path), "trusted_root.json"), publicRoot)

		var theirs gobundle.Bundle

		read, err := sigstore.ReadBundle(raw)
		trusted, rootErr := sigstore.ReadRoot(rawRoot)
		theirRoot, theirRootErr := root.NewTrustedRootFromJSON(rawRoot)

		if err != nil || rootErr != nil || theirRootErr != nil || theirs.UnmarshalJSON(raw) != nil {
			continue
		}

		summary, theirErr := certificate.SummarizeCertificate(read.Certificate)

		signer, err := sigstore.ReadSigner(read.Certificate)
		if (err == nil) != (theirErr == nil) || (err == nil && !sameSigner(signer, summary)) {
			t.Errorf(
				"%s: the signer is read as %+v with %v, and by sigstore-go as %+v with %v",
				path,
				signer,
				err,
				summary,
				theirErr,
			)
		}

		for _, at := range around(read, trusted) {
			err = sigstore.Certified(trusted, read.Certificate, at)
			_, theirErr = verify.VerifyLeafCertificate(at, read.Certificate, theirRoot)

			if (err == nil) != (theirErr == nil) {
				t.Errorf("%s at %v: held with %v, and by sigstore-go with %v", path, at, err, theirErr)
			}

			if err == nil {
				held++
			} else {
				refused++
			}
		}
	}

	// Agreement over nothing held, or nothing refused, would show nothing.
	if held < 50 || refused < 50 {
		t.Errorf("%d certificates held and %d refused: too few to compare", held, refused)
	}

	t.Logf("%d certificates held, %d refused", held, refused)
}
