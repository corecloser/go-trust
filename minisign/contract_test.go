package minisign_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"strings"
	"testing"

	"go.farcloser.world/trust"
	"go.farcloser.world/trust/minisign"
	"go.farcloser.world/trust/minisign/minisigntest"
)

var errStore = errors.New("the store is away")

// pinned is the publisher a program reads from the pin of one that signs.
func pinned(tb testing.TB, signs minisigntest.Publisher) minisign.Publisher {
	tb.Helper()

	publisher, err := minisign.ParsePublisher(signs.Key())
	if err != nil {
		tb.Fatal(err)
	}

	return publisher
}

// unnumbered is a signature file with its key number zeroed: the one a key
// that was never read would take for its own.
func unnumbered(tb testing.TB, signature []byte) []byte {
	tb.Helper()

	lines := bytes.Split(signature, []byte("\n"))

	raw, err := base64.StdEncoding.DecodeString(string(lines[1]))
	if err != nil {
		tb.Fatal(err)
	}

	clear(raw[2:10])
	lines[1] = []byte(base64.StdEncoding.EncodeToString(raw))

	return bytes.Join(lines, []byte("\n"))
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

// TestThePublisherPinnedSignedIt: whatever way the content comes, and
// whichever line ends the signature file has.
func TestThePublisherPinnedSignedIt(t *testing.T) {
	t.Parallel()

	signs := minisigntest.New(t)
	publisher := pinned(t, signs)

	content := []byte(strings.Repeat("what the publisher released\n", 500))
	signature := signs.Sign(content)

	if err := publisher.Signed(trust.Bytes(content), signature); err != nil {
		t.Errorf("content in memory: %v", err)
	}

	asked := 0
	if err := publisher.Signed(pieces(content, &asked), signature); err != nil || asked != 1 {
		t.Errorf("content in pieces: %v, asked for %d times, want once", err, asked)
	}

	windows := bytes.ReplaceAll(signature, []byte("\n"), []byte("\r\n"))
	if err := publisher.Signed(trust.Bytes(content), windows); err != nil {
		t.Errorf("a signature with Windows line ends: %v", err)
	}

	if err := publisher.Signed(trust.Bytes(nil), signs.Sign(nil)); err != nil {
		t.Errorf("no content, signed as such: %v", err)
	}
}

// TestWhatThePublisherDidNotSignIsRefused: each as ErrRefused, with a reason.
func TestWhatThePublisherDidNotSignIsRefused(t *testing.T) {
	t.Parallel()

	signs, another := minisigntest.New(t), minisigntest.New(t)
	publisher := pinned(t, signs)

	content := []byte("what the publisher released")
	signature := signs.Sign(content)

	lines := bytes.Split(signature, []byte("\n"))
	commented := bytes.Join(
		[][]byte{lines[0], lines[1], []byte("trusted comment: another"), lines[3], nil},
		[]byte("\n"),
	)

	for name, refused := range map[string]struct {
		content, signature []byte
	}{
		"other content":                {[]byte("what someone else released"), signature},
		"content with one byte more":   {append(bytes.Clone(content), '\n'), signature},
		"no content":                   {nil, signature},
		"a signature of other content": {content, signs.Sign([]byte("another release"))},
		"another publisher's":          {content, another.Sign(content)},
		"a comment changed":            {content, commented},
		"a signature cut short":        {content, signature[:len(signature)/2]},
		"no signature":                 {content, nil},
		"the key for a signature":      {content, []byte(signs.Key())},
		"the content for a signature":  {content, content},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			err := publisher.Signed(trust.Bytes(refused.content), refused.signature)
			if !errors.Is(err, trust.ErrRefused) || err.Error() == trust.ErrRefused.Error() ||
				!strings.Contains(err.Error(), "minisign") {
				t.Errorf("%v; want ErrRefused, with a reason that names minisign", err)
			}

			if errors.Is(err, errStore) {
				t.Errorf("%v is an error it does not wrap", err)
			}
		})
	}
}

// TestContentThatCannotBeReadIsNoVerdict: the content's error comes back,
// and is no refusal, even with a signature that would hold.
func TestContentThatCannotBeReadIsNoVerdict(t *testing.T) {
	t.Parallel()

	signs := minisigntest.New(t)
	content := []byte("what the publisher released")
	failing := func(into io.Writer) error {
		_, _ = into.Write(content)

		return errStore
	}

	err := pinned(t, signs).Signed(failing, signs.Sign(content))
	if !errors.Is(err, errStore) || errors.Is(err, trust.ErrRefused) {
		t.Errorf("%v; want the content's error, and no refusal", err)
	}
}

// TestNobodyPinnedSignedNothing: the zero value refuses a signature that
// holds for a publisher, and reads no content to do so.
func TestNobodyPinnedSignedNothing(t *testing.T) {
	t.Parallel()

	signs := minisigntest.New(t)
	content := []byte("what the publisher released")

	var (
		nobody minisign.Publisher
		asked  int
	)

	for name, signature := range map[string][]byte{
		"a publisher's signature":     signs.Sign(content),
		"one that names key zero":     unnumbered(t, signs.Sign(content)),
		"no signature":                nil,
		"the content for a signature": content,
	} {
		err := nobody.Signed(pieces(content, &asked), signature)
		if !errors.Is(err, trust.ErrRefused) || asked != 0 {
			t.Errorf("%s: %v, content asked for %d times; want ErrRefused and none", name, err, asked)
		}
	}
}

// TestAPinThatIsNoKeyIsNoPublisher: refused where it is read, as no verdict
// on any content, and what comes back has signed nothing.
func TestAPinThatIsNoKeyIsNoPublisher(t *testing.T) {
	t.Parallel()

	signs := minisigntest.New(t)
	content := []byte("what the publisher released")

	for name, pin := range map[string]string{
		"nothing":                 "",
		"not base64":              "RW!",
		"a key cut short":         signs.Key()[:40],
		"a key with a space":      signs.Key() + " ",
		"the comment above a key": "untrusted comment: minisign public key",
		"a signature":             string(signs.Sign(content)),
	} {
		publisher, err := minisign.ParsePublisher(pin)
		if err == nil || errors.Is(err, trust.ErrRefused) || !strings.Contains(err.Error(), "minisign") {
			t.Errorf("%s: %v; want an error that names minisign, and is no refusal", name, err)
		}

		for _, signature := range [][]byte{signs.Sign(content), unnumbered(t, signs.Sign(content))} {
			err = publisher.Signed(trust.Bytes(content), signature)
			if !errors.Is(err, trust.ErrRefused) {
				t.Errorf("%s: what came back signed content: %v", name, err)
			}
		}
	}
}

// FuzzSigned: nothing the fuzzer writes is the publisher's signature of
// content it did not sign, and nothing it writes for a pin is a publisher
// that signed.
func FuzzSigned(f *testing.F) {
	signs := minisigntest.New(f)
	publisher := pinned(f, signs)
	signed := []byte("what the publisher released")
	signature := signs.Sign(signed)

	f.Add(signature, signs.Key())
	f.Add([]byte("untrusted comment: \n\ntrusted comment: \n\n"), "")
	f.Add([]byte(nil), "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3")

	other := trust.Bytes([]byte("what nobody released"))

	f.Fuzz(func(t *testing.T, written []byte, pin string) {
		if err := publisher.Signed(other, written); !errors.Is(err, trust.ErrRefused) {
			t.Fatalf("a signature nobody made: %v", err)
		}

		if !bytes.Equal(written, signature) {
			return
		}

		// The one signature that holds does, and only for the pin's holder.
		if err := publisher.Signed(trust.Bytes(signed), written); err != nil {
			t.Fatalf("the publisher's own signature: %v", err)
		}

		stranger, err := minisign.ParsePublisher(pin)
		if err == nil && pin != signs.Key() {
			if err := stranger.Signed(trust.Bytes(signed), written); !errors.Is(err, trust.ErrRefused) {
				t.Fatalf("held for the pin %q: %v", pin, err)
			}
		}
	})
}
