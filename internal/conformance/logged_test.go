package conformance_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"

	"go.farcloser.world/trust/internal/sigstore"
)

// The library and sigstore-go are asked how many certificate logs signed for
// the certificate of each of the suite's bundles, under the trusted root of
// its case: the two agree on whether there are none at least, one, two and
// three.
func TestTheLogsOfACertificateAreCountedAsSigstoreGoCountsThem(t *testing.T) {
	t.Parallel()

	var compared, logged, apart int

	for _, path := range on(t, filepath.Join("testdata", "bundle-verify", "*", "bundle.sigstore.json")) {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}

		rawRoot := optional(t, filepath.Join(filepath.Dir(path), "trusted_root.json"), publicRoot)

		read, err := sigstore.ReadBundle(raw)
		trusted, rootErr := sigstore.ReadRoot(rawRoot)
		theirRoot, theirRootErr := root.NewTrustedRootFromJSON(rawRoot)

		if err != nil || rootErr != nil || theirRootErr != nil {
			continue
		}

		logs, err := sigstore.Logged(trusted, read.Certificate)

		// sigstore-go counts for the certificates a certificate was issued
		// under, which it has only of one it holds: a second into what the
		// certificate is good for is when most are.
		chains, theirErr := verify.VerifyLeafCertificate(
			read.Certificate.NotBefore.Add(time.Second),
			read.Certificate,
			theirRoot,
		)
		if theirErr != nil {
			apart++

			continue
		}

		compared++

		if err == nil && logs > 0 {
			logged++
		}

		for atLeast := range 4 {
			theirErr = verify.VerifySignedCertificateTimestamp(chains, atLeast, theirRoot)
			if (err == nil && logs >= atLeast) != (theirErr == nil) {
				t.Errorf(
					"%s: %d logs are counted with %v, and sigstore-go finds %d of them with %v",
					path,
					logs,
					err,
					atLeast,
					theirErr,
				)
			}
		}
	}

	// Agreement over certificates all logged, or none, would show nothing.
	if logged < 20 || compared-logged < 1 {
		t.Errorf("%d certificates compared and %d of them logged: too few to compare", compared, logged)
	}

	t.Logf("%d certificates compared, %d of them logged; %d that sigstore-go does not hold", compared, logged, apart)
}
