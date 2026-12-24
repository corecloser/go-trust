package conformance_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	gobundle "github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"

	"go.farcloser.world/trust/internal/sigstore"
)

// stampsOf is the timestamps of a bundle, and where they are kept in it.
func stampsOf(bundle tree) (tree, []any) {
	data, ok := in(bundle, "verificationMaterial", "timestampVerificationData").(tree)
	if !ok {
		return nil, nil
	}

	stamps, ok := data["rfc3161Timestamps"].([]any)
	if !ok {
		return data, nil
	}

	return data, stamps
}

// stampChanges is what a bundle is with one thing changed about its first
// timestamp, each by name.
func stampChanges(t *testing.T, raw, other []byte) map[string][]byte {
	t.Helper()

	changed := func(change func(bundle, data tree, stamps []any) bool) []byte {
		var bundle tree

		if err := json.Unmarshal(raw, &bundle); err != nil {
			t.Fatal(err)
		}

		data, stamps := stampsOf(bundle)
		if len(stamps) == 0 || !change(bundle, data, stamps) {
			return nil
		}

		written, err := json.Marshal(bundle)
		if err != nil {
			t.Fatal(err)
		}

		return written
	}

	// The response itself changed: its bytes, read from the bundle and
	// written back.
	response := func(change func([]byte) []byte) []byte {
		return changed(func(_, _ tree, stamps []any) bool {
			first, ok := stamps[0].(tree)
			if !ok {
				return false
			}

			encoded, ok := first["signedTimestamp"].(string)
			if !ok {
				return false
			}

			decoded, err := base64.StdEncoding.DecodeString(encoded)
			if err != nil {
				return false
			}

			after := change(decoded)
			if after == nil {
				return false
			}

			first["signedTimestamp"] = base64.StdEncoding.EncodeToString(after)

			return true
		})
	}

	// A response says what became of the request in a number, the first
	// one it holds.
	status := func(to byte) func([]byte) []byte {
		return func(der []byte) []byte {
			granted := []byte{0x30, 0x03, 0x02, 0x01, 0x00}

			place := bytes.Index(der, granted)
			if place < 0 || place > 8 {
				return nil
			}

			der[place+len(granted)-1] = to

			return der
		}
	}

	all := map[string][]byte{
		"as it is": raw,
		"twice": changed(func(_, data tree, stamps []any) bool {
			data["rfc3161Timestamps"] = append(stamps, stamps[0])

			return true
		}),
		"with none": changed(func(_, data tree, _ []any) bool {
			delete(data, "rfc3161Timestamps")

			return true
		}),
		"beside one that is none": changed(func(_, data tree, stamps []any) bool {
			data["rfc3161Timestamps"] = append(stamps, tree{"signedTimestamp": "MAMCAQA="})

			return true
		}),
		"of a bundle signed otherwise": changed(func(whole, _ tree, _ []any) bool {
			if message, ok := whole["messageSignature"].(tree); ok {
				signature, isText := message["signature"].(string)
				message["signature"] = rewritten(signature)

				return isText
			}

			signatures, ok := in(whole, "dsseEnvelope", "signatures").([]any)
			if !ok || len(signatures) == 0 {
				return false
			}

			first, ok := signatures[0].(tree)
			if !ok {
				return false
			}

			signature, isText := first["sig"].(string)
			first["sig"] = rewritten(signature)

			return isText
		}),
		"granted with changes": response(status(1)),
		"refused":              response(status(2)),
		"with a byte more":     response(func(der []byte) []byte { return append(der, 0) }),
		"cut short":            response(func(der []byte) []byte { return der[:len(der)-1] }),
		"with its last byte another": response(func(der []byte) []byte {
			der[len(der)-1] ^= 1

			return der
		}),
		"with a byte of its middle another": response(func(der []byte) []byte {
			der[len(der)/2] ^= 1

			return der
		}),
		"stating another time": response(func(der []byte) []byte {
			// A time is written as its digits and a Z, under a tag of its
			// own: the first one is the time stated.
			for place := 0; place+17 <= len(der); place++ {
				if der[place] == 0x18 && der[place+1] == 0x0f && der[place+16] == 'Z' {
					der[place+15] ^= 1

					return der
				}
			}

			return nil
		}),
	}

	var theirs tree

	if err := json.Unmarshal(other, &theirs); err == nil {
		_, others := stampsOf(theirs)

		all["of another bundle"] = changed(func(_, data tree, _ []any) bool {
			data["rfc3161Timestamps"] = others

			return len(others) > 0
		})
	}

	for name, each := range all {
		if each == nil {
			delete(all, name)
		}
	}

	return all
}

// authorityChanges is what a trusted root is with one thing changed about
// its first timestamp authority, each by name.
func authorityChanges(t *testing.T, raw []byte) map[string][]byte {
	t.Helper()

	changed := func(change func(trusted tree, authorities []any, first tree) bool) []byte {
		var trusted tree

		if err := json.Unmarshal(raw, &trusted); err != nil {
			t.Fatal(err)
		}

		authorities, ok := trusted["timestampAuthorities"].([]any)
		if !ok || len(authorities) == 0 {
			return nil
		}

		first, ok := authorities[0].(tree)
		if !ok || !change(trusted, authorities, first) {
			return nil
		}

		written, err := json.Marshal(trusted)
		if err != nil {
			t.Fatal(err)
		}

		return written
	}

	// The chain changed: the certificates the authority lists.
	chain := func(change func([]any) []any) []byte {
		return changed(func(_ tree, _ []any, first tree) bool {
			held, ok := first["certChain"].(tree)
			if !ok {
				return false
			}

			listed, ok := held["certificates"].([]any)
			if !ok {
				return false
			}

			after := change(slices.Clone(listed))
			if after == nil {
				return false
			}

			held["certificates"] = after

			return true
		})
	}

	// Every authority changed alike: each is trusted for a time.
	spans := func(name, at string) []byte {
		return changed(func(_ tree, authorities []any, _ tree) bool {
			for _, each := range authorities {
				authority, ok := each.(tree)
				if !ok {
					return false
				}

				span, ok := authority["validFor"].(tree)
				if !ok {
					span = tree{}
					authority["validFor"] = span
				}

				span[name] = at
			}

			return true
		})
	}

	all := map[string][]byte{
		"as it is": raw,
		"with no authority": changed(func(trusted tree, _ []any, _ tree) bool {
			delete(trusted, "timestampAuthorities")

			return true
		}),
		"with authorities trusted from later":    spans("start", "2099-01-01T00:00:00Z"),
		"with authorities trusted until earlier": spans("end", "2001-01-01T00:00:00Z"),
		"with authorities trusted to no end": changed(func(_ tree, authorities []any, _ tree) bool {
			for _, each := range authorities {
				if span, ok := in(each, "validFor").(tree); ok {
					delete(span, "end")
				}
			}

			return true
		}),
		"with its authorities twice": changed(func(trusted tree, authorities []any, _ tree) bool {
			trusted["timestampAuthorities"] = append(authorities, authorities...)

			return true
		}),
		"with its first authority again, under another name": changed(
			func(trusted tree, authorities []any, first tree) bool {
				again := maps.Clone(first)
				again["uri"] = "https://another.example"
				trusted["timestampAuthorities"] = append(authorities, again)

				return true
			},
		),
		"with an authority that has not what it signs with": chain(func(listed []any) []any {
			if len(listed) < 2 {
				return nil
			}

			return listed[1:]
		}),
		"with an authority that has its root alone": chain(func(listed []any) []any {
			if len(listed) < 2 {
				return nil
			}

			return listed[len(listed)-1:]
		}),
		"with an authority that has what it signs with alone": chain(func(listed []any) []any {
			if len(listed) < 2 {
				return nil
			}

			return listed[:1]
		}),
		"with an authority that has no root": chain(func(listed []any) []any {
			if len(listed) < 3 {
				return nil
			}

			return listed[:len(listed)-1]
		}),
		"with an authority listed from its root": chain(func(listed []any) []any {
			if len(listed) < 2 {
				return nil
			}

			slices.Reverse(listed)

			return listed
		}),
	}

	for name, each := range all {
		if each == nil {
			delete(all, name)
		}
	}

	return all
}

// stamped is the authorities sigstore-go counts for a bundle it read, and the
// times it takes from them, or what it refuses the bundle with.
func stamped(bundle *gobundle.Bundle, trusted *root.TrustedRoot) (int, []time.Time, error) {
	stamps, _, err := verify.VerifySignedTimestamp(bundle, trusted)
	if err != nil {
		return 0, nil, err
	}

	times := make([]time.Time, 0, len(stamps))
	for _, stamp := range stamps {
		times = append(times, stamp.Time)
	}

	return len(stamps), times, nil
}

// The timestamp authorities that dated a bundle's signature are counted as
// sigstore-go counts them: over each of the suite's bundles with the trusted
// root of its case, each with one thing changed about its first timestamp,
// and each under its trusted root with one thing changed about a timestamp
// authority, the two agree on how many authorities dated the signature, and
// on the times they state.
func TestTheTimestampsOfASignatureAreCountedAsSigstoreGoCountsThem(t *testing.T) {
	t.Parallel()

	paths := on(
		t,
		filepath.Join("testdata", "bundle-verify", "*", "bundle.sigstore.json"),
		filepath.Join("..", "..", "sigstore", "testdata", "*.sigstore.json"),
		filepath.Join("..", "..", "sigstore", "testdata", "*.release.json"),
	)

	var dated, twice, none, stricterBy int

	compare := func(where string, changed, changedRoot []byte, stricter bool) {
		trusted, rootErr := sigstore.ReadRoot(changedRoot)

		theirRoot, theirRootErr := root.NewTrustedRootFromJSON(changedRoot)
		if rootErr != nil || theirRootErr != nil {
			return
		}

		read, err := sigstore.ReadBundle(changed)
		if err != nil {
			return
		}

		var theirs gobundle.Bundle

		if theirs.UnmarshalJSON(changed) != nil {
			// What sigstore-go refuses of a log entry as it reads the
			// bundle is the log entries' to compare, and says nothing of
			// a timestamp.
			return
		}

		count, times, err := sigstore.Dated(trusted, read)
		theirCount, theirTimes, theirErr := stamped(&theirs, theirRoot)

		switch {
		case stricter && err == nil && theirErr == nil && count == 0 && theirCount > 0:
			stricterBy++
		case (err == nil) != (theirErr == nil):
			t.Errorf("%s: held with %v, and by sigstore-go with %v", where, err, theirErr)
		case err != nil:
		case count != theirCount || !slices.EqualFunc(times, theirTimes, time.Time.Equal):
			t.Errorf(
				"%s: %d authorities at %v, and for sigstore-go %d at %v",
				where,
				count,
				times,
				theirCount,
				theirTimes,
			)
		case count == 0:
			none++
		case count == 1:
			dated++
		default:
			twice++
		}
	}

	for place, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}

		other, err := os.ReadFile(paths[(place+1)%len(paths)])
		if err != nil {
			t.Fatal(err)
		}

		rawRoot := optional(t, filepath.Join(filepath.Dir(path), "trusted_root.json"), publicRoot)

		var whole tree

		if json.Unmarshal(raw, &whole) != nil {
			continue
		}

		for change, changed := range stampChanges(t, raw, other) {
			compare(path+", "+change, changed, rawRoot, false)
		}

		// What the library refuses of an authority and sigstore-go does
		// not: one whose last certificate issues none. sigstore-go takes
		// that certificate for a root, and a timestamp it signed, when
		// the timestamp carries it.
		for change, changedRoot := range authorityChanges(t, rawRoot) {
			compare(path+", "+change, raw, changedRoot, change == "with an authority listed from its root")
		}
	}

	t.Logf(
		"%d dated by an authority, %d by more than one, %d by none, %d by none under the stricter rule",
		dated,
		twice,
		none,
		stricterBy,
	)

	if dated == 0 || none == 0 {
		t.Error("the suite no longer has a bundle of each")
	}
}
