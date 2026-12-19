package sigstore_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"go.farcloser.world/integrity/digest"

	"go.farcloser.world/trust"
	"go.farcloser.world/trust/sigstore"
)

// What testdata holds: two signatures as they were published, each with the
// trusted root of its sigstore as it was then.
//
// A file of checksums of packcloser/curl v8.23.0.5, signed by the workflow
// that released it, under the public sigstore: in one log, and dated by one
// timestamp authority.
//
// What GitHub states of the release 0.12.0 of uutils/coreutils, which lists
// its files, under GitHub's own sigstore: dated by a timestamp authority, and
// in no log.
const (
	checksums        = "checksums.txt"
	checksumsBundle  = "checksums.txt.sigstore.json"
	publicRoot       = "trusted_root.json"
	releaseBundle    = "coreutils-0.12.0.release.json"
	gitHubRoot       = "github_trusted_root.json"
	releasedFile     = "sha256:7caea447564405b3eb50cce2a89d314df07d1b7a67090dc4cc7c82eba7014052"
	releasePredicate = "https://in-toto.io/attestation/release/v0.2"
)

func read(tb testing.TB, name string) []byte {
	tb.Helper()

	content, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		tb.Fatal(err)
	}

	return content
}

// released names a file of the release GitHub states.
func released(t *testing.T) digest.Digest {
	t.Helper()

	parsed, err := digest.Parse(releasedFile)
	if err != nil {
		t.Fatal(err)
	}

	return parsed
}

func public(t *testing.T) sigstore.Authority {
	t.Helper()

	authority, err := sigstore.ParseAuthority(
		read(t, publicRoot),
		sigstore.Proof{CertificateLogs: 1, Logs: 1, Times: 1},
	)
	if err != nil {
		t.Fatal(err)
	}

	return authority
}

func gitHub(t *testing.T) sigstore.Authority {
	t.Helper()

	authority, err := sigstore.ParseAuthority(read(t, gitHubRoot), sigstore.Proof{Timestamps: 1})
	if err != nil {
		t.Fatal(err)
	}

	return authority
}

func refused(err error) bool { return errors.Is(err, trust.ErrRefused) }

// whoever is a publisher that is anyone, and keeps what it was told of who
// signed.
func whoever(told *sigstore.Signer) func(sigstore.Signer) error {
	return func(signer sigstore.Signer) error {
		*told = signer

		return nil
	}
}

// unasked is a publisher that must not be asked: nobody signed.
func unasked(t *testing.T, name string) func(sigstore.Signer) error {
	t.Helper()

	return func(signer sigstore.Signer) error {
		t.Errorf("%s: the publisher is asked about %+v", name, signer)

		return nil
	}
}

// TestThePublisherIsToldWhatTheCertificateSays: every claim of it, and no
// statement is returned when the content itself was signed.
func TestThePublisherIsToldWhatTheCertificateSays(t *testing.T) {
	t.Parallel()

	var told sigstore.Signer

	stated, err := public(t).Signed(digest.SHA256.Of(read(t, checksums)), read(t, checksumsBundle), whoever(&told))
	if err != nil {
		t.Fatal(err)
	}

	const (
		workflow = "https://github.com/farcloser/limen/.github/workflows/limen-release-matrix.yaml" +
			"@a3f64b57f713fc9f1b695b4e729a5b6beba86f60"
		commit = "87894b2ddd2e5cace2e2a047fd456f810b5b7b38"
	)

	want := sigstore.Signer{
		Issuer:                              "https://token.actions.githubusercontent.com",
		Subject:                             workflow,
		BuildSignerURI:                      workflow,
		BuildSignerDigest:                   "a3f64b57f713fc9f1b695b4e729a5b6beba86f60",
		RunnerEnvironment:                   "github-hosted",
		SourceRepositoryURI:                 "https://github.com/packcloser/curl",
		SourceRepositoryDigest:              commit,
		SourceRepositoryRef:                 "refs/tags/v8.23.0.5",
		SourceRepositoryIdentifier:          "1368697612",
		SourceRepositoryOwnerURI:            "https://github.com/packcloser",
		SourceRepositoryOwnerIdentifier:     "361740014",
		BuildConfigURI:                      "https://github.com/packcloser/curl/.github/workflows/release.yaml@refs/tags/v8.23.0.5",
		BuildConfigDigest:                   commit,
		BuildTrigger:                        "push",
		RunInvocationURI:                    "https://github.com/packcloser/curl/actions/runs/47560468354/attempts/1",
		SourceRepositoryVisibilityAtSigning: "public",
	}

	if told != want {
		t.Errorf("signed by\n%+v, want\n%+v", told, want)
	}

	if stated.Type != "" || stated.Predicate != nil {
		t.Errorf("the content itself was signed, and a statement is returned: %+v", stated)
	}
}

// TestAStatementIsReturnedAsItWasSigned: its type, and its predicate byte for
// byte; and its signer has no issuer, GitHub's sigstore naming none.
func TestAStatementIsReturnedAsItWasSigned(t *testing.T) {
	t.Parallel()

	var told sigstore.Signer

	stated, err := gitHub(t).Signed(released(t), read(t, releaseBundle), whoever(&told))
	if err != nil {
		t.Fatal(err)
	}

	if want := (sigstore.Signer{Subject: "https://dotcom.releases.github.com"}); told != want {
		t.Errorf("signed by %+v, want %+v", told, want)
	}

	if stated.Type != releasePredicate {
		t.Errorf("a statement of type %q, want %q", stated.Type, releasePredicate)
	}

	signed := predicate(t, read(t, releaseBundle))

	if !bytes.Equal(stated.Predicate, signed) {
		t.Errorf("the predicate returned is\n%s, and the one signed\n%s", stated.Predicate, signed)
	}

	var fields map[string]string

	if err = json.Unmarshal(stated.Predicate, &fields); err != nil {
		t.Fatalf("the predicate is not JSON: %v\n%s", err, stated.Predicate)
	}

	for field, want := range map[string]string{
		"repository": "uutils/coreutils", "repositoryId": "11847500", "ownerId": "5148717", "tag": "0.12.0",
	} {
		if fields[field] != want {
			t.Errorf("the predicate's %s is %q, want %q", field, fields[field], want)
		}
	}
}

// predicate is the predicate of the statement a bundle signs, as its bytes
// are in the payload signed.
func predicate(t *testing.T, bundle []byte) []byte {
	t.Helper()

	var (
		fields, envelope, statement map[string]json.RawMessage
		encoded                     string
		payload                     []byte
	)

	err := json.Unmarshal(bundle, &fields)
	if err == nil {
		err = json.Unmarshal(fields["dsseEnvelope"], &envelope)
	}

	if err == nil {
		err = json.Unmarshal(envelope["payload"], &encoded)
	}

	if err == nil {
		payload, err = base64.StdEncoding.DecodeString(encoded)
	}

	if err == nil {
		err = json.Unmarshal(payload, &statement)
	}

	if err != nil || len(statement["predicate"]) == 0 {
		t.Fatalf("the statement signed: %v", err)
	}

	return statement["predicate"]
}

// TestASignerThePublisherIsNotIsRefused: with the publisher's own error
// within the refusal, and no statement; and with no publisher, anyone is
// refused.
func TestASignerThePublisherIsNotIsRefused(t *testing.T) {
	t.Parallel()

	stated, err := gitHub(t).Signed(released(t), read(t, releaseBundle), func(sigstore.Signer) error {
		return errNobody
	})
	if !refused(err) || !errors.Is(err, errNobody) || stated.Type != "" || stated.Predicate != nil {
		t.Errorf("a signer the publisher is not: %+v, %v: want a refusal, the publisher's error in it", stated, err)
	}

	stated, err = gitHub(t).Signed(released(t), read(t, releaseBundle), nil)
	if !refused(err) || stated.Type != "" || stated.Predicate != nil {
		t.Errorf("no publisher: %+v, %v: want a refusal", stated, err)
	}
}

// TestAProofCountsWhatItAsksFor: a log's date is a time only among the logs
// asked for.
func TestAProofCountsWhatItAsksFor(t *testing.T) {
	t.Parallel()

	content := digest.SHA256.Of(read(t, checksums))

	// The public bundle is in one log, and dated by one timestamp authority.
	for _, proof := range []struct {
		needs sigstore.Proof
		holds bool
	}{
		{sigstore.Proof{Times: 1}, true},
		{sigstore.Proof{Timestamps: 1}, true},
		{sigstore.Proof{Logs: 1, Times: 2}, true},
		{sigstore.Proof{CertificateLogs: 1, Logs: 1, Timestamps: 1, Times: 2}, true},
		{sigstore.Proof{Times: 2}, false},
		{sigstore.Proof{Logs: 1, Times: 3}, false},
		{sigstore.Proof{Timestamps: 2}, false},
		{sigstore.Proof{Logs: 2, Times: 1}, false},
		{sigstore.Proof{CertificateLogs: 2, Times: 1}, false},
	} {
		authority, err := sigstore.ParseAuthority(read(t, publicRoot), proof.needs)
		if err != nil {
			t.Fatal(err)
		}

		var told sigstore.Signer

		_, err = authority.Signed(content, read(t, checksumsBundle), whoever(&told))

		switch {
		case proof.holds && (err != nil || told.Subject == ""):
			t.Errorf("%+v: %v, signed by %q: want it to hold", proof.needs, err, told.Subject)
		case !proof.holds && (!refused(err) || told != sigstore.Signer{}):
			t.Errorf(
				"%+v: %v, signed by %q: want a refusal, and the publisher not asked",
				proof.needs,
				err,
				told.Subject,
			)
		}
	}
}

// altered is a bundle with one of its objects changed: the material its
// signature is verified with, or the signature of a message.
func altered(t *testing.T, name, object string, alter func(object map[string]any)) []byte {
	t.Helper()

	var (
		bundle map[string]json.RawMessage
		fields map[string]any
	)

	err := json.Unmarshal(read(t, name), &bundle)
	if err == nil {
		err = json.Unmarshal(bundle[object], &fields)
	}

	if err != nil {
		t.Fatalf("%s, its %s: %v", name, object, err)
	}

	alter(fields)

	if bundle[object], err = json.Marshal(fields); err != nil {
		t.Fatal(err)
	}

	content, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}

	return content
}

// TestWhatDoesNotHoldIsRefused: each names nobody, and the publisher is not
// asked.
func TestWhatDoesNotHoldIsRefused(t *testing.T) {
	t.Parallel()

	content := digest.SHA256.Of(read(t, checksums))

	proof := func(root string, needs sigstore.Proof) sigstore.Authority {
		authority, err := sigstore.ParseAuthority(read(t, root), needs)
		if err != nil {
			t.Fatal(err)
		}

		return authority
	}

	for name, signature := range map[string]struct {
		authority sigstore.Authority
		bundle    []byte
		content   digest.Digest
	}{
		"other content":        {public(t), read(t, checksumsBundle), digest.SHA256.Of([]byte("other content"))},
		"another digest of it": {public(t), read(t, checksumsBundle), digest.SHA512.Of(read(t, checksums))},
		"a statement about other content": {
			gitHub(t), read(t, releaseBundle), digest.SHA256.Of([]byte("other content")),
		},
		"under another sigstore":         {gitHub(t), read(t, checksumsBundle), content},
		"another sigstore's, under this": {public(t), read(t, releaseBundle), released(t)},
		"in no log, and one is asked for": {
			proof(gitHubRoot, sigstore.Proof{Logs: 1, Timestamps: 1}), read(t, releaseBundle), released(t),
		},
		"a signature that is another's": {
			public(t),
			altered(t, checksumsBundle, "messageSignature", func(signed map[string]any) {
				signed["signature"] = "MEUCIQDf3sCkGv8rU3nX0Gk2c0kHh2pZ0mJm3o3o9oXcYxk9dAIgQy0R3zH3o0m0m9o3o9oXcYxk9dQy0R3zH3o0m0k="
			}),
			content,
		},
		"no log entry left": {
			public(t),
			altered(t, checksumsBundle, "verificationMaterial", func(material map[string]any) {
				delete(material, "tlogEntries")
			}),
			content,
		},
		"no certificate left": {
			public(t),
			altered(t, checksumsBundle, "verificationMaterial", func(material map[string]any) {
				delete(material, "certificate")
			}),
			content,
		},
		"cut short":    {public(t), read(t, checksumsBundle)[:4096], content},
		"an object":    {public(t), []byte("{}"), content},
		"no JSON":      {public(t), []byte("<html>"), content},
		"nothing":      {public(t), nil, content},
		"no authority": {sigstore.Authority{}, read(t, checksumsBundle), content},
	} {
		stated, err := signature.authority.Signed(signature.content, signature.bundle, unasked(t, name))
		if !refused(err) || stated.Type != "" || stated.Predicate != nil {
			t.Errorf("%s: %+v, %v: want a refusal, and nothing returned", name, stated, err)
		}
	}
}

// TestContentNoSignatureIsOverIsNoRefusal: the caller's doing, and no word
// on the signature.
func TestContentNoSignatureIsOverIsNoRefusal(t *testing.T) {
	t.Parallel()

	for name, content := range map[string]digest.Digest{
		"no digest": {},
		"a BLAKE3":  digest.BLAKE3256.Of(read(t, checksums)),
		"a SHA-1":   digest.SHA1.Of(read(t, checksums)),
	} {
		if _, err := public(t).Signed(content, read(t, checksumsBundle), unasked(t, name)); err == nil || refused(err) {
			t.Errorf("%s: %v, want an error that is no refusal", name, err)
		}
	}
}

// TestAPinIsCheckedWhereItIsWritten: what is no trusted root, and a proof
// that dates nothing, are refused before any signature is read.
func TestAPinIsCheckedWhereItIsWritten(t *testing.T) {
	t.Parallel()

	dated := sigstore.Proof{Times: 1}

	for name, pin := range map[string]struct {
		root  []byte
		needs sigstore.Proof
	}{
		"no trusted root":    {nil, dated},
		"an object":          {[]byte("{}"), dated},
		"no JSON":            {[]byte("<html>"), dated},
		"a trusted root cut": {read(t, publicRoot)[:2048], dated},
		"a bundle":           {read(t, checksumsBundle), dated},
		"a trusted root of no authority": {
			[]byte(`{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1"}`), dated,
		},
		"no proof":               {read(t, publicRoot), sigstore.Proof{}},
		"a proof with no time":   {read(t, publicRoot), sigstore.Proof{CertificateLogs: 1, Logs: 1}},
		"fewer logs than none":   {read(t, publicRoot), sigstore.Proof{Logs: -1, Times: 1}},
		"fewer times than none":  {read(t, publicRoot), sigstore.Proof{Times: -1, Timestamps: 1}},
		"fewer stamps than none": {read(t, publicRoot), sigstore.Proof{Timestamps: -1, Times: 1}},
	} {
		if _, err := sigstore.ParseAuthority(pin.root, pin.needs); err == nil {
			t.Errorf("%s: read as a pin", name)
		}
	}

	for _, needs := range []sigstore.Proof{{Times: 1}, {Timestamps: 1}, {CertificateLogs: 3, Logs: 3, Timestamps: 3, Times: 3}} {
		if _, err := sigstore.ParseAuthority(read(t, publicRoot), needs); err != nil {
			t.Errorf("%+v: %v", needs, err)
		}
	}
}
