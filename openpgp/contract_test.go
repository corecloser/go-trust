package openpgp_test

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"go.farcloser.world/trust"
	"go.farcloser.world/trust/openpgp"
	"go.farcloser.world/trust/openpgp/openpgptest"
)

var errStore = errors.New("the store is away")

const sums = "0f343b0931126a20f133d67c2b018a3b  release.tar.gz\n" +
	"- a line that opens with a dash\n" +
	"the last line\n"

// pinned is what a program holds once it has read a publisher's pin and the
// key block served.
func pinned(tb testing.TB, signs openpgptest.Publisher, block []byte) openpgp.Keys {
	tb.Helper()

	publisher, err := openpgp.ParsePublisher(signs.Fingerprint())
	if err != nil {
		tb.Fatal(err)
	}

	keys, err := publisher.Keys(block)
	if err != nil {
		tb.Fatal(err)
	}

	return keys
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
// of words, and is or is not the key block's doing as noKey says.
func refused(t *testing.T, err error, noKey bool, words ...string) {
	t.Helper()

	if err == nil || !errors.Is(err, trust.ErrRefused) || errors.Is(err, errStore) {
		t.Fatalf("%v; want ErrRefused, and no other error", err)

		return
	}

	if errors.Is(err, openpgp.ErrNoKey) != noKey {
		t.Errorf("%v; ErrNoKey is %t, want %t", err, !noKey, noKey)
	}

	for _, word := range append(words, "openpgp") {
		if !strings.Contains(err.Error(), word) {
			t.Errorf("%q does not say %q", err, word)
		}
	}
}

// TestThePublisherPinnedSignedIt: whatever way the content comes, whatever
// else the key block holds, and whoever else signed.
func TestThePublisherPinnedSignedIt(t *testing.T) {
	t.Parallel()

	signs, another := openpgptest.New(t), openpgptest.New(t)
	content := []byte(strings.Repeat("what the publisher released\n", 500))
	signature := signs.Sign(content)

	for name, block := range map[string][]byte{
		"its own key block":             signs.KeyBlock(),
		"a block with another's first":  openpgptest.KeyBlock(another, signs),
		"a block with another's after":  openpgptest.KeyBlock(signs, another),
		"a block with CRLF line ends":   bytes.ReplaceAll(signs.KeyBlock(), []byte("\n"), []byte("\r\n")),
		"a block that holds it twice":   openpgptest.KeyBlock(signs, signs),
		"a block with text around it":   append([]byte("the release key\n\n"), signs.KeyBlock()...),
		"a block among three, the last": openpgptest.KeyBlock(another, openpgptest.New(t), signs),
	} {
		keys := pinned(t, signs, block)

		if err := keys.Signed(trust.Bytes(content), signature); err != nil {
			t.Errorf("%s, content in memory: %v", name, err)
		}

		asked := 0
		if err := keys.Signed(pieces(content, &asked), signature); err != nil || asked == 0 {
			t.Errorf("%s, content in pieces: %v, asked for %d times", name, err, asked)
		}

		// Two publishers signed, each appending a block of their own.
		for order, both := range map[string][]byte{
			"after another's":  append(another.Sign(content), signature...),
			"before another's": append(bytes.Clone(signature), another.Sign(content)...),
		} {
			if err := keys.Signed(trust.Bytes(content), both); err != nil {
				t.Errorf("%s, its signature %s: %v", name, order, err)
			}
		}
	}

	// The pin holds in either case.
	lower, err := openpgp.ParsePublisher(strings.ToLower(signs.Fingerprint()))
	if err != nil {
		t.Fatal(err)
	}

	keys, err := lower.Keys(signs.KeyBlock())
	if err != nil {
		t.Fatal(err)
	}

	if err := keys.Signed(trust.Bytes(content), signature); err != nil {
		t.Errorf("a pin in lower case: %v", err)
	}

	if err := keys.Signed(trust.Bytes(nil), signs.Sign(nil)); err != nil {
		t.Errorf("no content, signed as such: %v", err)
	}
}

// TestWhatThePublisherDidNotSignIsRefused: as the signature's doing, which
// says whose it claims to be.
func TestWhatThePublisherDidNotSignIsRefused(t *testing.T) {
	t.Parallel()

	signs, another := openpgptest.New(t), openpgptest.New(t)
	content := []byte("what the publisher released")
	signature := signs.Sign(content)
	alone := pinned(t, signs, signs.KeyBlock())
	both := pinned(t, signs, openpgptest.KeyBlock(another, signs))

	for name, keys := range map[string]openpgp.Keys{"its own block": alone, "a block of two": both} {
		for what, given := range map[string]struct {
			content, signature []byte
		}{
			"other content":                {[]byte("what someone else released"), signature},
			"content with one byte more":   {append(bytes.Clone(content), '\n'), signature},
			"no content":                   {nil, signature},
			"a signature of other content": {content, signs.Sign([]byte("another release"))},
			"a signature cut short":        {content, signature[:len(signature)/2]},
			"no signature":                 {content, nil},
			"the key block for one":        {content, signs.KeyBlock()},
			"the content for one":          {content, content},
			"a clearsigned message":        {content, signs.Clearsign(string(content))},
		} {
			refused(t, keys.Signed(trust.Bytes(given.content), given.signature), false)

			t.Log(name, what)
		}
	}

	// Another publisher's: the refusal says whose the signature claims to be,
	// the same whether the block holds that key or not.
	for name, keys := range map[string]openpgp.Keys{"its own block": alone, "a block of two": both} {
		refused(t, keys.Signed(trust.Bytes(content), another.Sign(content)), false, another.Fingerprint())
		t.Log(name)
	}
}

// TestABlockWithoutTheKeyPinnedIsTheBlocksDoing: the refusal is ErrNoKey,
// where the block is read, and what comes back has signed nothing: no
// content is read for it, whoever among the block's keys signed.
func TestABlockWithoutTheKeyPinnedIsTheBlocksDoing(t *testing.T) {
	t.Parallel()

	signs, another := openpgptest.New(t), openpgptest.New(t)
	content := []byte("what the publisher released")

	publisher, err := openpgp.ParsePublisher(signs.Fingerprint())
	if err != nil {
		t.Fatal(err)
	}

	for name, block := range map[string][]byte{
		"another's key":    another.KeyBlock(),
		"two others' keys": openpgptest.KeyBlock(another, openpgptest.New(t)),
	} {
		keys, err := publisher.Keys(block)
		refused(t, err, true, signs.Fingerprint())

		for whose, signature := range map[string][]byte{
			"the publisher's": signs.Sign(content),
			"another's":       another.Sign(content),
			"nobody's":        nil,
		} {
			asked := 0
			refused(t, keys.Signed(pieces(content, &asked), signature), false)

			if asked != 0 {
				t.Errorf("%s, %s signature: content read %d times for a block without the key", name, whose, asked)
			}
		}

		for _, message := range [][]byte{signs.Clearsign(sums), another.Clearsign(sums)} {
			text, err := keys.Clearsigned(message)
			refused(t, err, false)

			if text != nil {
				t.Errorf("%s: %q came back with a refusal", name, text)
			}
		}
	}
}

// TestContentThatCannotBeReadIsNoVerdict: the content's error comes back,
// and is no refusal, whatever else the signature file holds.
func TestContentThatCannotBeReadIsNoVerdict(t *testing.T) {
	t.Parallel()

	signs, another := openpgptest.New(t), openpgptest.New(t)
	content := []byte("what the publisher released")
	keys := pinned(t, signs, openpgptest.KeyBlock(another, signs))

	failing := func(into io.Writer) error {
		_, _ = into.Write(content)

		return errStore
	}

	for name, signature := range map[string][]byte{
		"the publisher's signature": signs.Sign(content),
		"after another's":           append(another.Sign(content), signs.Sign(content)...),
		"before another's":          append(signs.Sign(content), another.Sign(content)...),
	} {
		err := keys.Signed(failing, signature)
		if !errors.Is(err, errStore) || errors.Is(err, trust.ErrRefused) || errors.Is(err, openpgp.ErrNoKey) {
			t.Errorf("%s: %v; want the content's error, and no refusal", name, err)
		}
	}
}

// TestAClearsignedMessageIsThePublishers: and the text that comes back is
// what the signature covers, not what was served around it.
func TestAClearsignedMessageIsThePublishers(t *testing.T) {
	t.Parallel()

	signs, another := openpgptest.New(t), openpgptest.New(t)
	keys := pinned(t, signs, openpgptest.KeyBlock(another, signs))

	for name, message := range map[string][]byte{
		"signed by the publisher":   signs.Clearsign(sums),
		"signed after another":      openpgptest.Clearsign(sums, another, signs),
		"signed before another":     openpgptest.Clearsign(sums, signs, another),
		"with CRLF line ends":       bytes.ReplaceAll(signs.Clearsign(sums), []byte("\n"), []byte("\r\n")),
		"with blanks ending a line": signs.Clearsign(strings.ReplaceAll(sums, "release.tar.gz\n", "release.tar.gz \t\n")),
		// What is served around the message is nobody's word, and is not text.
		"with a line served before": append([]byte("ffffff  release.tar.gz\n"), signs.Clearsign(sums)...),
		"with a line served after":  append(signs.Clearsign(sums), []byte("ffffff  release.tar.gz\n")...),
	} {
		text, err := keys.Clearsigned(message)
		if err != nil || string(text) != sums {
			t.Errorf("%s: %q, %v; want the text signed", name, text, err)
		}
	}

	message := signs.Clearsign(sums)

	for name, served := range map[string][]byte{
		"a digest changed":         bytes.Replace(message, []byte("0f343b"), []byte("0f343c"), 1),
		"a line added":             bytes.Replace(message, []byte("the last line\n"), []byte("the last line\none more\n"), 1),
		"a line removed":           bytes.Replace(message, []byte("the last line\n"), nil, 1),
		"the text alone":           []byte(sums),
		"a detached signature":     signs.Sign([]byte(sums)),
		"the message cut short":    message[:len(message)-40],
		"nothing":                  nil,
		"another publisher's":      nil,
		"a message of other text":  nil,
		"the key block for one":    signs.KeyBlock(),
		"a message signed by none": openpgptest.Clearsign(sums),
	} {
		switch name {
		case "another publisher's":
			served = another.Clearsign(sums)
		case "a message of other text":
			served = bytes.Replace(signs.Clearsign("ffffff  release.tar.gz\n"), []byte("ffffff"), []byte("0f343b"), 1)
		}

		text, err := keys.Clearsigned(served)
		if text != nil {
			t.Errorf("%s: %q came back with a refusal", name, text)
		}

		refused(t, err, false)
	}
}

// TestWhatIsNoKeyBlockIsRefused: as the block's own refusal, where it is read.
func TestWhatIsNoKeyBlockIsRefused(t *testing.T) {
	t.Parallel()

	signs := openpgptest.New(t)

	publisher, err := openpgp.ParsePublisher(signs.Fingerprint())
	if err != nil {
		t.Fatal(err)
	}

	block := signs.KeyBlock()

	for name, served := range map[string][]byte{
		"nothing":               nil,
		"a page":                []byte("<html><body>404</body></html>"),
		"a block cut short":     block[:len(block)/2],
		"a signature":           signs.Sign([]byte("content")),
		"the fingerprint":       []byte(signs.Fingerprint()),
		"a block with no key":   openpgptest.KeyBlock(),
		"a block with its sum":  bytes.Replace(block, []byte("\n="), []byte("\n=A"), 1),
		"a clearsigned message": signs.Clearsign(sums),
	} {
		keys, err := publisher.Keys(served)
		refused(t, err, false)

		// And what comes back has signed nothing.
		refused(t, keys.Signed(trust.Bytes(nil), signs.Sign(nil)), false)
		t.Log(name)
	}
}

// TestNobodyPinnedSignedNothing: the zero values refuse what a publisher
// signed, and read no content to do so.
func TestNobodyPinnedSignedNothing(t *testing.T) {
	t.Parallel()

	signs := openpgptest.New(t)
	content := []byte("what the publisher released")

	var (
		nobody openpgp.Publisher
		none   openpgp.Keys
		asked  int
	)

	keys, err := nobody.Keys(signs.KeyBlock())
	refused(t, err, false, "no publisher")

	for _, of := range []openpgp.Keys{keys, none} {
		refused(t, of.Signed(pieces(content, &asked), signs.Sign(content)), false, "no publisher")

		text, err := of.Clearsigned(signs.Clearsign(sums))
		refused(t, err, false, "no publisher")

		if text != nil || asked != 0 {
			t.Errorf("%q came back, content asked for %d times; want neither", text, asked)
		}
	}
}

// TestAPinThatIsNoFingerprintIsNoPublisher: refused where it is read, as no
// verdict on any content, and what comes back is nobody.
func TestAPinThatIsNoFingerprintIsNoPublisher(t *testing.T) {
	t.Parallel()

	signs := openpgptest.New(t)
	whole := signs.Fingerprint()

	for name, pin := range map[string]string{
		"nothing":                   "",
		"the key's long identifier": whole[24:],
		"a digit short":             whole[1:],
		"a digit more":              whole + "0",
		"a digit that is none":      "G" + whole[1:],
		"spaced as gpg prints it":   whole[:20] + " " + whole[20:],
		"with a line end":           whole + "\n",
		"with 0x before it":         "0x" + whole[2:],
		"the key block":             string(signs.KeyBlock()),
	} {
		publisher, err := openpgp.ParsePublisher(pin)
		if err == nil || errors.Is(err, trust.ErrRefused) || !strings.Contains(err.Error(), "openpgp") {
			t.Errorf("%s: %v; want an error that is no refusal", name, err)
		}

		_, err = publisher.Keys(signs.KeyBlock())
		refused(t, err, false)
	}
}

// FuzzSigned: nothing the fuzzer writes for a signature or a key block makes
// content nobody signed the publisher's.
func FuzzSigned(f *testing.F) {
	signs, another := openpgptest.New(f), openpgptest.New(f)
	signed := []byte("what the publisher released")
	other := trust.Bytes([]byte("what nobody released"))

	publisher, err := openpgp.ParsePublisher(signs.Fingerprint())
	if err != nil {
		f.Fatal(err)
	}

	f.Add(signs.Sign(signed), signs.KeyBlock())
	f.Add(another.Sign([]byte("what nobody released")), openpgptest.KeyBlock(another, signs))
	f.Add(signs.Clearsign("what nobody released"), another.KeyBlock())
	f.Add([]byte(nil), []byte(nil))

	f.Fuzz(func(t *testing.T, signature, block []byte) {
		keys, err := publisher.Keys(block)
		if err != nil {
			if !errors.Is(err, trust.ErrRefused) {
				t.Fatalf("a key block refused as no refusal: %v", err)
			}

			return
		}

		if err := keys.Signed(other, signature); !errors.Is(err, trust.ErrRefused) {
			t.Fatalf("a signature nobody made: %v", err)
		}
	})
}

// FuzzClearsigned: whatever the fuzzer serves, text comes back only with a
// signature of the publisher's over it, which is of the one text it signed.
func FuzzClearsigned(f *testing.F) {
	signs, another := openpgptest.New(f), openpgptest.New(f)
	keys := pinned(f, signs, openpgptest.KeyBlock(another, signs))

	f.Add(signs.Clearsign(sums))
	f.Add(another.Clearsign(sums))
	f.Add(openpgptest.Clearsign(sums, another, signs))
	f.Add([]byte(sums))

	f.Fuzz(func(t *testing.T, message []byte) {
		text, err := keys.Clearsigned(message)

		switch {
		case err == nil && string(text) != sums:
			t.Fatalf("text the publisher did not sign came back: %q", text)
		case err != nil && (text != nil || !errors.Is(err, trust.ErrRefused)):
			t.Fatalf("%q, %v; want no text and a refusal", text, err)
		}
	})
}
