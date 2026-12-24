package conformance_test

import (
	"bytes"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	gobundle "github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"go.farcloser.world/integrity/digest"

	"go.farcloser.world/trust/internal/sigstore"
)

var errNoCertificate = errors.New("sigstore-go names no certificate")

// theirVerifier is sigstore-go's verifier under a trusted root and the
// witnesses asked for, made as package sigstore makes it.
func theirVerifier(material *root.TrustedRoot, needs sigstore.Witnesses) (*verify.Verifier, error) {
	if len(material.FulcioCertificateAuthorities()) == 0 {
		return nil, errNoCertificate
	}

	var options []verify.VerifierOption

	for _, option := range []struct {
		threshold int
		with      func(int) verify.VerifierOption
	}{
		{needs.CertificateLogs, verify.WithSignedCertificateTimestamps},
		{needs.Logs, verify.WithTransparencyLog},
		{needs.Timestamps, verify.WithSignedTimestamps},
		{needs.Times, verify.WithObserverTimestamps},
	} {
		if option.threshold > 0 {
			options = append(options, option.with(option.threshold))
		}
	}

	return verify.NewVerifier(material, options...)
}

// theirs is what sigstore-go says of a bundle, for the content a digest
// names: who signed and the type of the predicate signed, as package
// sigstore gets them from it.
func theirs(verifier *verify.Verifier, raw []byte, content digest.Digest) (sigstore.Signer, string, error) {
	var read gobundle.Bundle

	if err := read.UnmarshalJSON(raw); err != nil {
		return sigstore.Signer{}, "", err
	}

	result, err := verifier.Verify(&read, verify.NewPolicy(
		verify.WithArtifactDigest(string(content.Algorithm()), content.Bytes()),
		verify.WithoutIdentitiesUnsafe(),
	))
	if err != nil {
		return sigstore.Signer{}, "", err
	}

	if result.Signature == nil || result.Signature.Certificate == nil {
		return sigstore.Signer{}, "", errNoCertificate
	}

	holder := result.Signature.Certificate

	var predicate string

	if result.Statement != nil {
		predicate = result.Statement.GetPredicateType()
	}

	return sigstore.Signer{
		Issuer:                              holder.Issuer,
		Subject:                             holder.SubjectAlternativeName,
		BuildSignerURI:                      holder.BuildSignerURI,
		BuildSignerDigest:                   holder.BuildSignerDigest,
		RunnerEnvironment:                   holder.RunnerEnvironment,
		SourceRepositoryURI:                 holder.SourceRepositoryURI,
		SourceRepositoryDigest:              holder.SourceRepositoryDigest,
		SourceRepositoryRef:                 holder.SourceRepositoryRef,
		SourceRepositoryIdentifier:          holder.SourceRepositoryIdentifier,
		SourceRepositoryOwnerURI:            holder.SourceRepositoryOwnerURI,
		SourceRepositoryOwnerIdentifier:     holder.SourceRepositoryOwnerIdentifier,
		BuildConfigURI:                      holder.BuildConfigURI,
		BuildConfigDigest:                   holder.BuildConfigDigest,
		BuildTrigger:                        holder.BuildTrigger,
		RunInvocationURI:                    holder.RunInvocationURI,
		SourceRepositoryVisibilityAtSigning: holder.SourceRepositoryVisibilityAtSigning,
	}, predicate, nil
}

// ours is what the library says of the same.
func ours(
	trusted sigstore.Root,
	needs sigstore.Witnesses,
	raw []byte,
	content digest.Digest,
) (sigstore.Signer, string, error) {
	bundle, err := sigstore.ReadBundle(raw)
	if err != nil {
		return sigstore.Signer{}, "", err
	}

	hash := map[digest.Algorithm]crypto.Hash{
		digest.SHA256: crypto.SHA256,
		digest.SHA384: crypto.SHA384,
		digest.SHA512: crypto.SHA512,
	}[content.Algorithm()]

	signer, stated, err := sigstore.Believed(trusted, needs, bundle, hash, content.Bytes())

	return signer, stated.Type, err
}

// named is the content a bundle on hand is of, by each digest a signature
// may be over.
func named(t *testing.T, path string) []digest.Digest {
	t.Helper()

	if strings.HasSuffix(path, ".release.json") {
		parsed, err := digest.Parse("sha256:7caea447564405b3eb50cce2a89d314df07d1b7a67090dc4cc7c82eba7014052")
		if err != nil {
			t.Fatal(err)
		}

		return []digest.Digest{parsed}
	}

	content := optional(t, filepath.Join(filepath.Dir(path), "artifact"), filepath.Join("testdata", "a.txt"))
	if strings.HasSuffix(path, "checksums.txt.sigstore.json") {
		content = optional(t, strings.TrimSuffix(path, ".sigstore.json"), "")
	}

	return []digest.Digest{digest.SHA256.Of(content), digest.SHA384.Of(content), digest.SHA512.Of(content)}
}

// taking is a bundle with one member of its verification material taken
// from another bundle: what vouches for another signature.
func taking(t *testing.T, raw, other []byte, member string) []byte {
	t.Helper()

	var into, from tree

	if json.Unmarshal(raw, &into) != nil || json.Unmarshal(other, &from) != nil {
		return nil
	}

	material, ok := in(into, "verificationMaterial").(tree)
	if !ok {
		return nil
	}

	material[member] = in(from, "verificationMaterial", member)

	written, err := json.Marshal(into)
	if err != nil {
		t.Fatal(err)
	}

	return written
}

// under tells whether a case's bundle is believed under a proof, its content
// named by any digest a signature may be over.
func under(t *testing.T, tried bundle, needs sigstore.Witnesses) bool {
	t.Helper()

	trusted, err := sigstore.ReadRoot(tried.trustedRoot)
	if err != nil {
		t.Fatal(err)
	}

	for _, algorithm := range []digest.Algorithm{digest.SHA256, digest.SHA384, digest.SHA512} {
		if _, _, err := ours(trusted, needs, tried.signature, algorithm.Of(tried.content)); err == nil {
			return true
		}
	}

	return false
}

// What a log holds is held to the bundle it comes in. A bundle dated by a
// timestamp authority is believed with the log entry of another signature in
// place of its own, an entry its log does hold, as long as no log is asked
// for; asked for a log, it is refused.
func TestALogEntryOfAnotherSignatureRefusesTheBundle(t *testing.T) {
	t.Parallel()

	carrier, donor := load(t, "happy-path-v0.3-ephemeral-ecdsa-p384"), load(t, "happy-path-v0.3")
	dated, logged := sigstore.Witnesses{Timestamps: 1}, sigstore.Witnesses{Logs: 1, Timestamps: 1}

	if !under(t, carrier, logged) || !under(t, donor, sigstore.Witnesses{Logs: 1, Times: 1}) {
		t.Fatal("the two bundles are not believed as they are, each with a log")
	}

	carrier.signature = taking(t, carrier.signature, donor.signature, "tlogEntries")

	if !under(t, carrier, dated) {
		t.Error("with the log entry of another signature, and no log asked for: refused")
	}

	if under(t, carrier, logged) {
		t.Error("with the log entry of another signature, and a log asked for: believed")
	}
}

// variant is a bundle to try, with the content it is of.
type variant struct {
	what    string
	raw     []byte
	content digest.Digest
}

// rootOf is the trusted root a bundle on hand is under.
func rootOf(t *testing.T, path string) []byte {
	t.Helper()

	if strings.HasSuffix(path, ".release.json") {
		return optional(t, filepath.Join(filepath.Dir(path), "github_trusted_root.json"), "")
	}

	return optional(t, filepath.Join(filepath.Dir(path), "trusted_root.json"), publicRoot)
}

// variants is a bundle on hand as it is, by each digest of its content, and
// with the log entries, then the timestamps, of the next bundle that is under
// the same trusted root: its logs and authorities are then this one's.
func variants(t *testing.T, paths []string, place int) []variant {
	t.Helper()

	path := paths[place]

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	var all []variant

	for _, content := range named(t, path) {
		all = append(all, variant{"as it is", raw, content})
	}

	for next := 1; next < len(paths); next++ {
		other := paths[(place+next)%len(paths)]
		if !bytes.Equal(rootOf(t, other), rootOf(t, path)) {
			continue
		}

		otherRaw, err := os.ReadFile(other)
		if err != nil {
			t.Fatal(err)
		}

		for _, member := range []string{"tlogEntries", "timestampVerificationData"} {
			if changed := taking(t, raw, otherRaw, member); changed != nil {
				all = append(all, variant{"with the " + member + " of " + other, changed, named(t, path)[0]})
			}
		}

		break
	}

	return all
}

// compared tells how many times the library and sigstore-go both
// believed, and both refused, the variants of a bundle under a trusted root
// and each of some proofs, and fails the test where one believes what the
// other refuses, or they believe it of another signer or predicate.
func compared(t *testing.T, rawRoot []byte, all []variant, proofs []sigstore.Witnesses) (believed, refused int64) {
	t.Helper()

	material, materialErr := root.NewTrustedRootFromJSON(rawRoot)

	// Package sigstore takes no trusted root without a certificate
	// authority, whoever verifies for it.
	trusted, trustedErr := sigstore.ReadRoot(rawRoot)
	if trustedErr == nil && len(trusted.Certifiers) == 0 {
		trustedErr = errNoCertificate
	}

	for _, needs := range proofs {
		var verifier *verify.Verifier

		verifierErr := materialErr
		if verifierErr == nil {
			verifier, verifierErr = theirVerifier(material, needs)
		}

		for _, each := range all {
			var (
				signer, theirSigner       sigstore.Signer
				predicate, theirPredicate string
			)

			err, theirErr := trustedErr, verifierErr
			if err == nil {
				signer, predicate, err = ours(trusted, needs, each.raw, each.content)
			}

			if theirErr == nil {
				theirSigner, theirPredicate, theirErr = theirs(verifier, each.raw, each.content)
			}

			where := fmt.Sprintf("%s by %s, under %+v", each.what, each.content.Algorithm(), needs)

			switch {
			case (err == nil) != (theirErr == nil):
				t.Errorf("%s: %v, and for sigstore-go %v", where, err, theirErr)
			case err != nil:
				refused++
			case signer != theirSigner || predicate != theirPredicate:
				t.Errorf("%s: signed by %+v with %q, and for sigstore-go by %+v with %q",
					where, signer, predicate, theirSigner, theirPredicate)
			default:
				believed++
			}
		}
	}

	return believed, refused
}

// The library says of every bundle on hand what sigstore-go says of it,
// under the trusted root of its case and under every proof that asks for no
// witness, one or two of each kind: the same ones believed, with the same
// signer and the same type of predicate, and the others refused. So it does
// of each with the log entries, and with the timestamps, of another bundle
// under the same trusted root.
func TestABundleIsBelievedAsSigstoreGoBelievesIt(t *testing.T) {
	t.Parallel()

	paths := on(
		t,
		filepath.Join("testdata", "bundle-verify", "*", "bundle.sigstore.json"),
		filepath.Join("..", "..", "sigstore", "testdata", "*.sigstore.json"),
		filepath.Join("..", "..", "sigstore", "testdata", "*.release.json"),
	)

	// None, one or two of each witness; none or one under the race
	// detector, which has no race to find in more of the same.
	most := 2
	if racing {
		most = 1
	}

	var proofs []sigstore.Witnesses

	for witnesses := range 81 {
		needs := sigstore.Witnesses{
			CertificateLogs: witnesses % 3,
			Logs:            witnesses / 3 % 3,
			Timestamps:      witnesses / 9 % 3,
			Times:           witnesses / 27,
		}
		if (needs.Timestamps > 0 || needs.Times > 0) &&
			max(needs.CertificateLogs, needs.Logs, needs.Timestamps, needs.Times) <= most {
			proofs = append(proofs, needs)
		}
	}

	var believed, refused, swapped atomic.Int64

	// What ran is told once every bundle's comparison has ended, each in
	// parallel: a cleanup of the test runs after its subtests.
	t.Cleanup(func() {
		t.Logf("%d believed by both, %d refused by both, over %d bundles and %d with what vouches for another",
			believed.Load(), refused.Load(), len(paths), swapped.Load())

		if believed.Load() == 0 || refused.Load() == 0 || swapped.Load() == 0 {
			t.Error("the comparison compares nothing")
		}
	})

	for place, path := range paths {
		t.Run(filepath.Base(filepath.Dir(path))+"/"+filepath.Base(path), func(t *testing.T) {
			t.Parallel()

			all := variants(t, paths, place)
			both, neither := compared(t, rootOf(t, path), all, proofs)

			believed.Add(both)
			refused.Add(neither)
			swapped.Add(int64(len(all) - len(named(t, path))))
		})
	}
}
