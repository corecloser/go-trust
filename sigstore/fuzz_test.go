package sigstore_test

import (
	"errors"
	"testing"

	"go.farcloser.world/integrity/digest"

	"go.farcloser.world/trust/sigstore"
)

var errNobody = errors.New("nobody is the publisher")

// FuzzSigned: whatever is served as a bundle, it is refused or the publisher
// was told who signed, and a publisher that is nobody's is never overruled.
func FuzzSigned(f *testing.F) {
	f.Add(read(f, checksumsBundle))
	f.Add(read(f, releaseBundle))
	f.Add([]byte("{}"))

	authority, err := sigstore.ParseAuthority(
		read(f, publicRoot),
		sigstore.Proof{CertificateLogs: 1, Logs: 1, Times: 1},
	)
	if err != nil {
		f.Fatal(err)
	}

	content := digest.SHA256.Of(read(f, checksums))

	f.Fuzz(func(t *testing.T, bundle []byte) {
		var told sigstore.Signer

		_, err := authority.Signed(content, bundle, whoever(&told))

		switch {
		case err != nil && !refused(err):
			t.Errorf("%v: an error that is no refusal", err)
		case err != nil && told != (sigstore.Signer{}):
			t.Errorf("refused, and the publisher was asked about %+v", told)
		case err == nil && told.Subject == "":
			t.Error("it holds, and names nobody")
		}

		_, err = authority.Signed(content, bundle, func(sigstore.Signer) error { return errNobody })
		if !refused(err) {
			t.Errorf("%v: a publisher that is nobody's, and no refusal", err)
		}
	})
}
