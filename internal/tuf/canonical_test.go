package tuf_test

import (
	"bytes"
	"errors"
	"testing"

	wire "go.farcloser.world/trust/internal/tuf"
)

func TestCanonicalIsTheFormSigned(t *testing.T) {
	t.Parallel()

	for name, form := range map[string]struct{ written, canonical string }{
		"members sorted":        {`{"b":1,"a":2}`, `{"a":2,"b":1}`},
		"at every depth":        {`{"z":{"b":[{"d":1,"c":2}],"a":null}}`, `{"z":{"a":null,"b":[{"c":2,"d":1}]}}`},
		"nothing between":       {"{ \"a\" : [ 1 ,\n\ttrue , false , null ] }", `{"a":[1,true,false,null]}`},
		"an array as it is":     {`[3,1,2]`, `[3,1,2]`},
		"nothing in them":       {`{"a":{},"b":[]}`, `{"a":{},"b":[]}`},
		"a string as written":   {`"plain"`, `"plain"`},
		"two escapes":           {`"a\"b\\c"`, `"a\"b\\c"`},
		"no other escape":       {`"a\u0022b\u005cc\n\t\u00e9\/"`, "\"a\\\"b\\\\c\n\t\u00e9/\""},
		"a name escaped too":    {`{"a\nb":1}`, "{\"a\nb\":1}"},
		"sorted by their bytes": {`{"é":1,"a":2,"B":3}`, `{"B":3,"a":2,"é":1}`},
		// By UTF-16 units, as RFC 8785 sorts, the second would be first.
		"and not as UTF-16":   {"{\"\U00010000\":1,\"\uffff\":2}", "{\"\uffff\":2,\"\U00010000\":1}"},
		"an integer":          {`[0,-1,42]`, `[0,-1,42]`},
		"one too long for 64": {`92233720368547758089223372036854775808`, `92233720368547758089223372036854775808`},
		"a name that is none": {`{"":1}`, `{"":1}`},
	} {
		got, err := wire.Canonical([]byte(form.written))
		if err != nil || string(got) != form.canonical {
			t.Errorf("%s: %q, %v, want %q", name, got, err, form.canonical)
		}
	}
}

func TestCanonicalRefusesWhatHasNoSuchForm(t *testing.T) {
	t.Parallel()

	for name, written := range map[string]string{
		"a fraction":             `1.0`,
		"an exponent":            `1e3`,
		"a fraction in an array": `{"a":[1,2.5]}`,
		"a sign before zero":     `-0`,
		"a zero before it":       `01`,
		"a name written twice":   `{"a":1,"a":2}`,
		"twice, further down":    `{"b":[{"a":1,"a":1}]}`,
		"text that is not UTF-8": "\"\xff\"",
		"a name that is not":     "{\"\xff\":1}",
		"two values":             `{} {}`,
		"something after it":     `{}x`,
		"cut short":              `{"a":[1`,
		"an object not closed":   `{"a":1`,
		"no value":               `{"a":}`,
		"nothing":                ``,
		"only space":             ` `,
		"a word":                 `nil`,
	} {
		if got, err := wire.Canonical([]byte(written)); !errors.Is(err, wire.ErrMetadata) || got != nil {
			t.Errorf("%s: %q, %v, want ErrMetadata and nothing", name, got, err)
		}
	}
}

func FuzzCanonical(f *testing.F) {
	for _, seed := range []string{
		`{"b":1,"a":[true,false,null,"x\"y\\z"]}`, `[0,-1,42]`, `1.5`, `{"a":1,"a":2}`, "\"\xff\"", `{} {}`, ``,
		"{\"\U00010000\":1,\"\uffff\":2}",
	} {
		f.Add([]byte(seed))
	}

	f.Fuzz(func(t *testing.T, written []byte) {
		canonical, err := wire.Canonical(written)
		if err != nil {
			if canonical != nil {
				t.Fatalf("%q: %q with an error", written, canonical)
			}

			return
		}

		// A control character is written as it is, which is no JSON: the
		// canonical form of anything else is its own.
		if bytes.ContainsFunc(canonical, func(r rune) bool { return r < ' ' }) {
			return
		}

		again, err := wire.Canonical(canonical)
		if err != nil || !bytes.Equal(again, canonical) {
			t.Fatalf("%q: its canonical form %q is read as %q, %v", written, canonical, again, err)
		}
	})
}
