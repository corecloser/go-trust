package cms_test

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"go.farcloser.world/trust"
	"go.farcloser.world/trust/cms"
	"go.farcloser.world/trust/cms/cmstest"
)

var errStore = errors.New("the store is away")

// The test publishers' certificates run from an hour ago for a year.
const (
	beforeIssue = -2 * time.Hour
	afterExpiry = 2 * 365 * 24 * time.Hour
)

// pinned is the publisher a program reads from a pin.
func pinned(tb testing.TB, pin cms.Pin) cms.Publisher {
	tb.Helper()

	publisher, err := cms.ParsePublisher(pin)
	if err != nil {
		tb.Fatal(err)
	}

	return publisher
}

// with is a publisher with a file of certificates served for it.
func with(tb testing.TB, publisher cms.Publisher, served []byte) cms.Publisher {
	tb.Helper()

	publisher, err := publisher.Roots(served)
	if err != nil {
		tb.Fatal(err)
	}

	return publisher
}

// pieces is content written a few bytes at a time, as a store streams it,
// and counts how often it was asked for.
func pieces(content []byte, asked *int) trust.Content {
	return func(into io.Writer) error {
		*asked++

		for from := 0; from < len(content); from += 7 {
			if _, err := into.Write(content[from:min(from+7, len(content))]); err != nil {
				return err
			}
		}

		return nil
	}
}

// refused fails the test unless err is a refusal whose text holds every one
// of words.
func refused(t *testing.T, what string, err error, words ...string) {
	t.Helper()

	if err == nil || !errors.Is(err, trust.ErrRefused) || errors.Is(err, errStore) {
		t.Errorf("%s: %v; want ErrRefused, and no other error", what, err)

		return
	}

	for _, word := range append(words, "cms") {
		if !strings.Contains(err.Error(), word) {
			t.Errorf("%s: %q does not say %q", what, err, word)
		}
	}
}

// TestThePublisherPinnedSignedIt: whether the signature carries its root or
// the root is served, and whatever way the content comes.
func TestThePublisherPinnedSignedIt(t *testing.T) {
	t.Parallel()

	signs, another := cmstest.New(t, "Releases", "Publisher Ltd"), cmstest.New(t, "Releases", "Another Ltd")
	content := []byte(strings.Repeat("what the publisher released\n", 500))
	now := time.Now()
	publisher := pinned(t, signs.Pin())

	for name, given := range map[string]struct {
		publisher cms.Publisher
		signature []byte
	}{
		"the root carried":                    {publisher, signs.Sign(content)},
		"the root served":                     {with(t, publisher, signs.Roots()), signs.SignWithoutRoot(content)},
		"the root carried and served":         {with(t, publisher, signs.Roots()), signs.Sign(content)},
		"another's root served before":        {with(t, with(t, publisher, another.Roots()), signs.Roots()), signs.SignWithoutRoot(content)},
		"another's root served after":         {with(t, with(t, publisher, signs.Roots()), another.Roots()), signs.SignWithoutRoot(content)},
		"both roots served in one file":       {with(t, publisher, append(another.Roots(), signs.Roots()...)), signs.SignWithoutRoot(content)},
		"the root served with CRLF line ends": {with(t, publisher, bytes.ReplaceAll(signs.Roots(), []byte("\n"), []byte("\r\n"))), signs.SignWithoutRoot(content)},
	} {
		if err := given.publisher.Signed(trust.Bytes(content), given.signature, now); err != nil {
			t.Errorf("%s, content in memory: %v", name, err)
		}

		asked := 0
		if err := given.publisher.Signed(pieces(content, &asked), given.signature, now); err != nil || asked == 0 {
			t.Errorf("%s, content in pieces: %v, asked for %d times", name, err, asked)
		}
	}

	// The pin's digits hold in either case.
	capitals := signs.Pin()
	capitals.Root = strings.ToUpper(capitals.Root)

	if err := pinned(t, capitals).Signed(trust.Bytes(content), signs.Sign(content), now); err != nil {
		t.Errorf("a root pinned in capitals: %v", err)
	}

	if err := publisher.Signed(trust.Bytes(nil), signs.Sign(nil), now); err != nil {
		t.Errorf("no content, signed as such: %v", err)
	}

	// Serving a file for one publisher serves it for no other.
	if err := publisher.Signed(trust.Bytes(content), signs.SignWithoutRoot(content), now); err == nil {
		t.Error("the root served for another value of the publisher was found by this one")
	}
}

// TestAPinnedIntermediateIsThePin: "The certificate a pin names is the only
// one trusted, and a chain is held to end at it": pinned to the intermediate
// that issued its certificate, a publisher signed what it signed with the
// root carried, served or nowhere, and no one else did.
func TestAPinnedIntermediateIsThePin(t *testing.T) {
	t.Parallel()

	signs, another := cmstest.New(t, "Releases", "Publisher Ltd"), cmstest.New(t, "Releases", "Publisher Ltd")
	content := []byte("what the publisher released")
	now := time.Now()

	pin := signs.Pin()
	pin.Root = signs.Issuer()
	publisher := pinned(t, pin)

	for name, given := range map[string]struct {
		publisher cms.Publisher
		signature []byte
	}{
		"the root carried":                    {publisher, signs.Sign(content)},
		"the root neither carried nor served": {publisher, signs.SignWithoutRoot(content)},
		"the root served":                     {with(t, publisher, signs.Roots()), signs.SignWithoutRoot(content)},
		"another's root served, and no use":   {with(t, publisher, another.Roots()), signs.SignWithoutRoot(content)},
	} {
		if err := given.publisher.Signed(trust.Bytes(content), given.signature, now); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	// The same name under another authority, whose intermediate is not the
	// one pinned.
	refused(t, "another authority's customer", publisher.Signed(trust.Bytes(content), another.Sign(content), now))
	refused(t, "another authority's customer, its root served",
		with(t, publisher, another.Roots()).Signed(trust.Bytes(content), another.Sign(content), now))

	// The intermediate vouches for every certificate it issued: the name is
	// still the publisher's to bear.
	pin.Organization = "Another Ltd"
	refused(t, "another organization under the intermediate",
		pinned(t, pin).Signed(trust.Bytes(content), signs.Sign(content), now), "Publisher Ltd", "Another Ltd")

	// And held to the time given, as under a root.
	refused(t, "before the certificate was issued",
		publisher.Signed(trust.Bytes(content), signs.SignWithoutRoot(content), now.Add(beforeIssue)))

	// A timestamp authority is pinned the same way: by the intermediate
	// that issued its certificate, it dates a signature past the
	// publisher's certificate, and another authority does not.
	authority, other := cmstest.NewAuthority(t), cmstest.NewAuthority(t)
	made, later := now.Add(-time.Minute), now.Add(afterExpiry)

	pin = signs.Pin()
	pin.Root, pin.TimestampRoot = signs.Issuer(), authority.Issuer()
	dating := pinned(t, pin)

	if err := dating.Signed(trust.Bytes(content), signs.SignDated(content, authority, made), later); err != nil {
		t.Errorf("dated by the authority whose intermediate is pinned, held after the certificate expired: %v", err)
	}

	refused(t, "dated by another authority, held after the certificate expired",
		dating.Signed(trust.Bytes(content), signs.SignDated(content, other, made), later))
}

// TestWhatThePublisherDidNotSignIsRefused: other content, another
// authority's customer, and another customer of the same authority.
func TestWhatThePublisherDidNotSignIsRefused(t *testing.T) {
	t.Parallel()

	signs, another := cmstest.New(t, "Releases", "Publisher Ltd"), cmstest.New(t, "Releases", "Publisher Ltd")
	content := []byte("what the publisher released")
	signature := signs.Sign(content)
	now := time.Now()
	publisher := pinned(t, signs.Pin())

	for name, given := range map[string]struct {
		content, signature []byte
	}{
		"other content":                {[]byte("what someone else released"), signature},
		"content with one byte more":   {append(bytes.Clone(content), '\n'), signature},
		"no content":                   {nil, signature},
		"a signature of other content": {content, signs.Sign([]byte("another release"))},
		"a signature cut short":        {content, signature[:len(signature)/2]},
		"a signature with a byte more": {content, append(bytes.Clone(signature), 0)},
		"no signature":                 {content, nil},
		"the root for a signature":     {content, signs.Roots()},
		"the content for a signature":  {content, content},
		// The same name, under a root that is not the one pinned.
		"another authority's customer":         {content, another.Sign(content)},
		"another's signature, the root served": {content, another.SignWithoutRoot(content)},
	} {
		refused(t, name, publisher.Signed(trust.Bytes(given.content), given.signature, now))
		refused(t, name+", with the root served",
			with(t, publisher, signs.Roots()).Signed(trust.Bytes(given.content), given.signature, now))
	}

	refused(t, "the root neither carried nor served",
		publisher.Signed(trust.Bytes(content), signs.SignWithoutRoot(content), now))
	refused(t, "the root not carried, and another's served",
		with(t, publisher, another.Roots()).Signed(trust.Bytes(content), signs.SignWithoutRoot(content), now))

	// The root pinned vouches for every customer of its authority: a
	// signature under it by another name is not the publisher's.
	for name, change := range map[string]func(*cms.Pin){
		"another organization":           func(pin *cms.Pin) { pin.Organization = "Another Ltd" },
		"another common name":            func(pin *cms.Pin) { pin.CommonName = "Nightlies" },
		"the organization in other case": func(pin *cms.Pin) { pin.Organization = "PUBLISHER LTD" },
		"the two names exchanged":        func(pin *cms.Pin) { pin.CommonName, pin.Organization = pin.Organization, pin.CommonName },
	} {
		pin := signs.Pin()
		change(&pin)

		refused(t, name, pinned(t, pin).Signed(trust.Bytes(content), signature, now),
			"Releases", "Publisher Ltd", pin.CommonName, pin.Organization)
	}
}

// TestTheCertificateIsHeldToTheTimeGiven: and to no clock.
func TestTheCertificateIsHeldToTheTimeGiven(t *testing.T) {
	t.Parallel()

	signs := cmstest.New(t, "Releases", "Publisher Ltd")
	content := []byte("what the publisher released")
	signature := signs.Sign(content)
	publisher := pinned(t, signs.Pin())
	now := time.Now()

	if err := publisher.Signed(trust.Bytes(content), signature, now.Add(300*24*time.Hour)); err != nil {
		t.Errorf("within the certificate's year: %v", err)
	}

	refused(
		t,
		"before the certificate was issued",
		publisher.Signed(trust.Bytes(content), signature, now.Add(beforeIssue)),
	)
	refused(
		t,
		"after the certificate expired",
		publisher.Signed(trust.Bytes(content), signature, now.Add(afterExpiry)),
	)

	// No time is not the present: the certificate is valid now.
	asked := 0
	refused(t, "at no time", publisher.Signed(pieces(content, &asked), signature, time.Time{}))

	if asked != 0 {
		t.Errorf("content was read %d times to be refused for want of a time", asked)
	}
}

// TestASignatureAnAuthorityDatedOutlivesItsCertificate: when the pin names
// the authority, and only then.
func TestASignatureAnAuthorityDatedOutlivesItsCertificate(t *testing.T) {
	t.Parallel()

	signs := cmstest.New(t, "Releases", "Publisher Ltd")
	authority, another := cmstest.NewAuthority(t), cmstest.NewAuthority(t)
	content := trust.Bytes([]byte("what the publisher released"))
	now := time.Now()
	made := now.Add(-time.Minute)
	later := now.Add(afterExpiry)

	dated := signs.SignDated([]byte("what the publisher released"), authority, made)
	undated := signs.Sign([]byte("what the publisher released"))

	pin := signs.Pin()
	pin.TimestampRoot = authority.Root()
	trusting := pinned(t, pin)

	for name, at := range map[string]time.Time{"now": now, "after the certificate expired": later} {
		if err := trusting.Signed(content, dated, at); err != nil {
			t.Errorf("dated, held %s: %v", name, err)
		}

		if err := with(t, trusting, authority.Roots()).Signed(content, dated, at); err != nil {
			t.Errorf("dated, the authority's root served too, held %s: %v", name, err)
		}

		refused(t, "undated, held "+name, trusting.Signed(content, undated, at))
		refused(t, "dated by another authority, held "+name,
			trusting.Signed(content, signs.SignDated([]byte("what the publisher released"), another, made), at))
	}

	// The authority's word is of the past: a time yet to come dates nothing.
	refused(t, "dated after the time given", trusting.Signed(content, dated, made.Add(-time.Minute)))
	refused(
		t,
		"dated before the certificate was issued",
		trusting.Signed(
			content,
			signs.SignDated([]byte("what the publisher released"), authority, now.Add(beforeIssue)),
			now,
		),
	)
	refused(t, "dated, of other content",
		trusting.Signed(trust.Bytes([]byte("another release")), dated, now))

	// A pin that names no authority believes none.
	plain := pinned(t, signs.Pin())
	if err := plain.Signed(content, dated, now); err != nil {
		t.Errorf("dated, no authority pinned, held now: %v", err)
	}

	refused(t, "dated, no authority pinned, held after the certificate expired", plain.Signed(content, dated, later))

	// And an authority is not a publisher: its root pins no signer.
	pin.Root, pin.TimestampRoot = authority.Root(), signs.Pin().Root
	refused(t, "the two roots exchanged", pinned(t, pin).Signed(content, dated, now))
}

// TestContentThatCannotBeReadIsNoVerdict: the content's error comes back,
// and is no refusal, even with a signature that would hold.
func TestContentThatCannotBeReadIsNoVerdict(t *testing.T) {
	t.Parallel()

	signs := cmstest.New(t, "Releases", "Publisher Ltd")
	content := []byte("what the publisher released")

	failing := func(into io.Writer) error {
		_, _ = into.Write(content)

		return errStore
	}

	err := pinned(t, signs.Pin()).Signed(failing, signs.Sign(content), time.Now())
	if !errors.Is(err, errStore) || errors.Is(err, trust.ErrRefused) {
		t.Errorf("%v; want the content's error, and no refusal", err)
	}
}

// TestWhatIsNoFileOfCertificatesIsRefused: where it is read.
func TestWhatIsNoFileOfCertificatesIsRefused(t *testing.T) {
	t.Parallel()

	signs := cmstest.New(t, "Releases", "Publisher Ltd")
	content := []byte("what the publisher released")
	publisher := pinned(t, signs.Pin())
	roots := signs.Roots()

	for name, served := range map[string][]byte{
		"nothing":                 nil,
		"a page":                  []byte("<html><body>404</body></html>"),
		"a PEM cut short":         roots[:len(roots)/2],
		"a PEM of no certificate": []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"),
		"the fingerprint":         []byte(signs.Pin().Root),
		"the content":             content,
	} {
		got, err := publisher.Roots(served)
		refused(t, name, err)

		// And what comes back has signed nothing.
		refused(t, name+", what came back", got.Signed(trust.Bytes(content), signs.Sign(content), time.Now()))
	}

	// A detached signature is a file of certificates too: those it carries.
	if _, err := publisher.Roots(signs.Sign(content)); err != nil {
		t.Errorf("a signature served for its certificates: %v", err)
	}
}

// TestNobodyPinnedSignedNothing: the zero value refuses what a publisher
// signed, and reads no content to do so.
func TestNobodyPinnedSignedNothing(t *testing.T) {
	t.Parallel()

	signs := cmstest.New(t, "Releases", "Publisher Ltd")
	content := []byte("what the publisher released")

	var (
		nobody cms.Publisher
		asked  int
	)

	refused(t, "nobody", nobody.Signed(pieces(content, &asked), signs.Sign(content), time.Now()), "no publisher")

	served, err := nobody.Roots(signs.Roots())
	refused(t, "nobody's roots", err)
	refused(
		t,
		"nobody, with roots",
		served.Signed(pieces(content, &asked), signs.Sign(content), time.Now()),
		"no publisher",
	)

	if asked != 0 {
		t.Errorf("content asked for %d times; want none", asked)
	}
}

// TestAPinThatIsNoneIsNoPublisher: refused where it is read, as no verdict
// on any content, and what comes back is nobody.
func TestAPinThatIsNoneIsNoPublisher(t *testing.T) {
	t.Parallel()

	signs, authority := cmstest.New(t, "Releases", "Publisher Ltd"), cmstest.NewAuthority(t)
	content := []byte("what the publisher released")
	root := signs.Pin().Root

	for name, change := range map[string]func(*cms.Pin){
		"no root":                          func(pin *cms.Pin) { pin.Root = "" },
		"no common name":                   func(pin *cms.Pin) { pin.CommonName = "" },
		"no organization":                  func(pin *cms.Pin) { pin.Organization = "" },
		"a root a digit short":             func(pin *cms.Pin) { pin.Root = root[1:] },
		"a root a digit long":              func(pin *cms.Pin) { pin.Root = root + "0" },
		"a root with a digit that is none": func(pin *cms.Pin) { pin.Root = "g" + root[1:] },
		// As openssl prints it, which is not as a pin writes it.
		"a root with colons": func(pin *cms.Pin) {
			pairs := make([]string, 0, len(root)/2)
			for at := 0; at < len(root); at += 2 {
				pairs = append(pairs, root[at:at+2])
			}

			pin.Root = strings.Join(pairs, ":")
		},
		"a root with a space before":     func(pin *cms.Pin) { pin.Root = " " + root },
		"a root with a line end":         func(pin *cms.Pin) { pin.Root = root + "\n" },
		"a SHA-1 for a root":             func(pin *cms.Pin) { pin.Root = root[:40] },
		"a timestamp root a digit short": func(pin *cms.Pin) { pin.TimestampRoot = authority.Root()[1:] },
		"a timestamp root that is none":  func(pin *cms.Pin) { pin.TimestampRoot = "none" },
	} {
		pin := signs.Pin()
		change(&pin)

		publisher, err := cms.ParsePublisher(pin)
		if err == nil || errors.Is(err, trust.ErrRefused) || !strings.Contains(err.Error(), "cms") {
			t.Errorf("%s: %v; want an error that names cms, and is no refusal", name, err)
		}

		refused(t, name+", what came back", publisher.Signed(trust.Bytes(content), signs.Sign(content), time.Now()))
	}
}

// FuzzSigned: nothing the fuzzer writes for a signature or for a file of
// certificates makes content nobody signed the publisher's.
func FuzzSigned(f *testing.F) {
	signs, another := cmstest.New(f, "Releases", "Publisher Ltd"), cmstest.New(f, "Releases", "Publisher Ltd")
	authority := cmstest.NewAuthority(f)
	signed := []byte("what the publisher released")
	other := trust.Bytes([]byte("what nobody released"))
	now := time.Now()

	pin := signs.Pin()
	plain := pinned(f, pin)

	pin.TimestampRoot = authority.Root()
	trusting := pinned(f, pin)

	f.Add(signs.Sign(signed), signs.Roots())
	f.Add(signs.SignWithoutRoot(signed), another.Roots())
	f.Add(signs.SignDated(signed, authority, now.Add(-time.Minute)), authority.Roots())
	f.Add(another.Sign([]byte("what nobody released")), signs.Roots())
	f.Add([]byte(nil), []byte(nil))

	f.Fuzz(func(t *testing.T, signature, served []byte) {
		for _, publisher := range []cms.Publisher{plain, trusting} {
			if with, err := publisher.Roots(served); err == nil {
				publisher = with
			} else if !errors.Is(err, trust.ErrRefused) {
				t.Fatalf("a file refused as no refusal: %v", err)
			}

			if err := publisher.Signed(other, signature, now); !errors.Is(err, trust.ErrRefused) {
				t.Fatalf("a signature nobody made: %v", err)
			}
		}
	})
}
