package conformance_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.farcloser.world/integrity/digest"

	"go.farcloser.world/trust"
	"go.farcloser.world/trust/sigstore"
)

// Who signs the suite's bundles, when a case names nobody else.
const (
	suiteIssuer  = "https://token.actions.githubusercontent.com"
	suiteSubject = "https://github.com/sigstore-conformance/extremely-dangerous-public-oidc-beacon/" +
		".github/workflows/extremely-dangerous-oidc-beacon.yml@refs/heads/main"
)

// The trusted root of the public sigstore, which a case that brings none of its
// own is held to: the one package sigstore is tested with.
const publicRoot = "../../sigstore/testdata/trusted_root.json"

// bundle is one case of the suite: a bundle, what it is said to sign, who is
// said to have signed it, and the sigstore it is held to.
type bundle struct {
	signature   []byte
	content     []byte
	trustedRoot []byte
	issuer      string
	subject     string
	// keyed is a case verified with a key of its own, and no certificate.
	keyed bool
}

// optional reads a file of a case, or one in its place when the case has none.
func optional(t *testing.T, path, otherwise string) []byte {
	t.Helper()

	content, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) && otherwise != "" {
		content, err = os.ReadFile(otherwise)
	}

	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}

	return content
}

func load(t *testing.T, name string) bundle {
	t.Helper()

	dir := filepath.Join("testdata", "bundle-verify", name)

	read := bundle{
		signature: optional(t, filepath.Join(dir, "bundle.sigstore.json"), ""),
		content:   optional(t, filepath.Join(dir, "artifact"), filepath.Join("testdata", "a.txt")),
		trustedRoot: optional(
			t,
			filepath.Join(dir, "trusted_root.json"),
			publicRoot,
		),
		issuer:  strings.TrimSpace(string(optional(t, filepath.Join(dir, "issuer"), ""))),
		subject: strings.TrimSpace(string(optional(t, filepath.Join(dir, "identity"), ""))),
		keyed:   optional(t, filepath.Join(dir, "key.pub"), "") != nil,
	}

	if read.issuer == "" {
		read.issuer = suiteIssuer
	}

	if read.subject == "" {
		read.subject = suiteSubject
	}

	return read
}

// proof asks for one of each witness the trusted root has: a sigstore with no
// log of its own is pinned with a proof that asks for none.
func proof(t *testing.T, trustedRoot []byte) sigstore.Proof {
	t.Helper()

	var has struct {
		Logs            []json.RawMessage `json:"tlogs"`
		CertificateLogs []json.RawMessage `json:"ctlogs"`
	}

	// A trusted root that does not read is ParseAuthority's to refuse.
	_ = json.Unmarshal(trustedRoot, &has)

	return sigstore.Proof{
		CertificateLogs: min(1, len(has.CertificateLogs)),
		Logs:            min(1, len(has.Logs)),
		Times:           1,
	}
}

var errSomeoneElse = errors.New("signed by someone else")

// believed says whether a case's bundle is the publisher's over its content,
// named by any digest a signature may be over; and when it is not, that every
// answer was a refusal.
func believed(t *testing.T, tried bundle) bool {
	t.Helper()

	authority, err := sigstore.ParseAuthority(tried.trustedRoot, proof(t, tried.trustedRoot))
	if err != nil {
		t.Logf("refused: %v", err)

		return false
	}

	for _, algorithm := range []digest.Algorithm{digest.SHA256, digest.SHA384, digest.SHA512} {
		_, err = authority.Signed(algorithm.Of(tried.content), tried.signature, func(signer sigstore.Signer) error {
			if signer.Issuer != tried.issuer || signer.Subject != tried.subject {
				return errSomeoneElse
			}

			return nil
		})
		if err == nil {
			return true
		}

		if !errors.Is(err, trust.ErrRefused) {
			t.Errorf("not believed, and not refused either: %v", err)
		}
	}

	t.Logf("refused: %v", err)

	return false
}

// The bundles of the sigstore project's conformance suite are believed when
// the suite says a verifier is to believe them, and refused when it says not
// (Signed: "It returns an error that is trust.ErrRefused when any of that
// does not hold"). The ones the suite verifies with a key alone are refused
// all: "for a bundle signed with a key, which names nobody".
func TestTheSuitesBundles(t *testing.T) {
	t.Parallel()

	cases, err := os.ReadDir(filepath.Join("testdata", "bundle-verify"))
	if err != nil {
		t.Fatal(err)
	}

	if len(cases) == 0 {
		t.Fatal("the suite has no case")
	}

	for _, each := range cases {
		t.Run(each.Name(), func(t *testing.T) {
			t.Parallel()

			tried := load(t, each.Name())
			expected := !strings.HasSuffix(each.Name(), "_fail") && !tried.keyed

			if got := believed(t, tried); got != expected {
				t.Errorf("believed %t, where the suite has %t", got, expected)
			}
		})
	}
}
