package conformance_test

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	gobundle "github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"

	"go.farcloser.world/trust/internal/sigstore"
)

// tree is a bundle as JSON has it, to change one thing in.
type tree = map[string]any

// in is what a tree has under a path of names, and nothing where the path
// leads nowhere.
func in(value any, names ...string) any {
	for _, name := range names {
		inside, ok := value.(tree)
		if !ok {
			return nil
		}

		value = inside[name]
	}

	return value
}

// entriesOf is the log entries of a bundle, and where they are kept in it.
func entriesOf(t *testing.T, bundle tree) (tree, []any) {
	t.Helper()

	material, ok := in(bundle, "verificationMaterial").(tree)
	if !ok {
		t.Fatal("the bundle has no verification material")
	}

	entries, ok := material["tlogEntries"].([]any)
	if !ok {
		return material, nil
	}

	return material, entries
}

// rewritten is a text with its first letter or digit made another: what is
// in base64 or in hexadecimal stays so, and is of something else.
func rewritten(text string) string {
	for place, letter := range text {
		switch {
		case letter == '0':
			return text[:place] + "1" + text[place+1:]
		case letter >= '1' && letter <= '9', letter == 'B':
			return text[:place] + "0" + text[place+1:]
		case letter >= 'a' && letter <= 'z', letter >= 'A' && letter <= 'Z':
			return text[:place] + "B" + text[place+1:]
		}
	}

	return text + "0"
}

// changes is what a bundle is with one thing changed about its first log
// entry, each by name: the entry of another bundle in its place is one, and
// takes that other bundle.
func changes(t *testing.T, raw, other []byte) map[string][]byte {
	t.Helper()

	// Each change works on a bundle read afresh, so that none shows in
	// another.
	changed := func(change func(bundle, material tree, entries []any, entry tree) bool) []byte {
		var bundle tree

		if err := json.Unmarshal(raw, &bundle); err != nil {
			t.Fatal(err)
		}

		material, entries := entriesOf(t, bundle)
		if len(entries) == 0 {
			return nil
		}

		entry, ok := entries[0].(tree)
		if !ok || !change(bundle, material, entries, entry) {
			return nil
		}

		written, err := json.Marshal(bundle)
		if err != nil {
			t.Fatal(err)
		}

		return written
	}

	text := func(entry tree, change func(string) string, names ...string) bool {
		last := names[len(names)-1]

		inside, ok := in(entry, names[:len(names)-1]...).(tree)
		if !ok {
			return false
		}

		value, ok := inside[last].(string)
		if ok {
			inside[last] = change(value)
		}

		return ok
	}

	more := func(by int64) func(string) string {
		return func(number string) string {
			value, err := strconv.ParseInt(number, 10, 64)
			if err != nil {
				t.Fatal(err)
			}

			return strconv.FormatInt(value+by, 10)
		}
	}

	body := func(change func(string) string) func(string) string {
		return func(encoded string) string {
			decoded, err := base64.StdEncoding.DecodeString(encoded)
			if err != nil {
				t.Fatal(err)
			}

			return base64.StdEncoding.EncodeToString([]byte(change(string(decoded))))
		}
	}

	all := map[string][]byte{
		"as it is": raw,
		"taken a second later": changed(func(_, _ tree, _ []any, entry tree) bool {
			return text(entry, more(1), "integratedTime")
		}),
		"taken ten years later": changed(func(_, _ tree, _ []any, entry tree) bool {
			return text(entry, more(int64(10*365*24*time.Hour/time.Second)), "integratedTime")
		}),
		"taken at no time": changed(func(_, _ tree, _ []any, entry tree) bool {
			return text(entry, func(string) string { return "0" }, "integratedTime")
		}),
		"one place further": changed(func(_, _ tree, _ []any, entry tree) bool {
			return text(entry, more(1), "logIndex")
		}),
		"of another log": changed(func(_, _ tree, _ []any, entry tree) bool {
			return text(entry, rewritten, "logId", "keyId")
		}),
		"twice": changed(func(_, material tree, entries []any, _ tree) bool {
			material["tlogEntries"] = append(entries, entries[0])

			return true
		}),
		"with no promise": changed(func(_, _ tree, _ []any, entry tree) bool {
			_, has := entry["inclusionPromise"]
			delete(entry, "inclusionPromise")

			return has
		}),
		"with another promise": changed(func(_, _ tree, _ []any, entry tree) bool {
			return text(entry, rewritten, "inclusionPromise", "signedEntryTimestamp")
		}),
		"with no proof": changed(func(_, _ tree, _ []any, entry tree) bool {
			_, has := entry["inclusionProof"]
			delete(entry, "inclusionProof")

			return has
		}),
		"proven one place further": changed(func(_, _ tree, _ []any, entry tree) bool {
			return text(entry, more(1), "inclusionProof", "logIndex")
		}),
		"proven in a tree one larger": changed(func(_, _ tree, _ []any, entry tree) bool {
			return text(entry, more(1), "inclusionProof", "treeSize")
		}),
		"proven under another root": changed(func(_, _ tree, _ []any, entry tree) bool {
			return text(entry, rewritten, "inclusionProof", "rootHash")
		}),
		"with a checkpoint of another tree": changed(func(_, _ tree, _ []any, entry tree) bool {
			return text(entry, func(signed string) string {
				return strings.Replace(signed, "\n", "\n1", 1)
			}, "inclusionProof", "checkpoint", "envelope")
		}),
		"with a checkpoint of another name": changed(func(_, _ tree, _ []any, entry tree) bool {
			return text(entry, func(signed string) string {
				_, sized, _ := strings.Cut(signed, "\n")

				return "another.example\n" + sized
			}, "inclusionProof", "checkpoint", "envelope")
		}),
		"of another version": changed(func(_, _ tree, _ []any, entry tree) bool {
			return text(entry, body(func(written string) string {
				return strings.Replace(written, `"apiVersion":"0.0.`, `"apiVersion":"0.1.`, 1)
			}), "canonicalizedBody")
		}),
		"of another kind": changed(func(_, _ tree, _ []any, entry tree) bool {
			return text(entry, body(func(written string) string {
				return strings.Replace(written, `"kind":"`, `"kind":"x`, 1)
			}), "canonicalizedBody")
		}),
		"with a member more": changed(func(_, _ tree, _ []any, entry tree) bool {
			return text(entry, body(func(written string) string {
				return strings.Replace(written, `{`, `{"more":1,`, 1)
			}), "canonicalizedBody")
		}),
		"with a space in it": changed(func(_, _ tree, _ []any, entry tree) bool {
			return text(entry, body(func(written string) string {
				return strings.Replace(written, `:`, `: `, 1)
			}), "canonicalizedBody")
		}),
		"that is no JSON": changed(func(_, _ tree, _ []any, entry tree) bool {
			return text(entry, body(func(written string) string { return written[1:] }), "canonicalizedBody")
		}),
		// The bundle's own signature made another: the entry is then of
		// a signature the bundle has not.
		"of a bundle signed otherwise": changed(func(whole, _ tree, _ []any, _ tree) bool {
			if text(whole, rewritten, "messageSignature", "signature") {
				return true
			}

			signatures, ok := in(whole, "dsseEnvelope", "signatures").([]any)
			if !ok || len(signatures) == 0 {
				return false
			}

			first, ok := signatures[0].(tree)

			return ok && text(first, rewritten, "sig")
		}),
	}

	// The entries of another bundle: each is what a log holds, of another
	// signature.
	var theirs tree

	if err := json.Unmarshal(other, &theirs); err == nil {
		_, others := entriesOf(t, theirs)

		all["of another bundle"] = changed(func(_, material tree, _ []any, _ tree) bool {
			material["tlogEntries"] = others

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

// counted is how many logs sigstore-go counts for a bundle and the times it
// takes from them, or what it refuses the bundle with however few logs are
// asked for.
func counted(raw []byte, trusted *root.TrustedRoot) (int, []time.Time, error) {
	var bundle gobundle.Bundle

	if err := bundle.UnmarshalJSON(raw); err != nil {
		return 0, nil, err
	}

	stamps, err := verify.VerifyTlogEntry(&bundle, trusted, 0, true)
	if err != nil {
		return 0, nil, err
	}

	times := make([]time.Time, 0, len(stamps))
	for _, stamp := range stamps {
		times = append(times, stamp.Time)
	}

	// It tells no count: it is asked for one log more until it has not as
	// many.
	enough := func(logs int) bool {
		_, err := verify.VerifyTlogEntry(&bundle, trusted, logs, true)

		return err == nil
	}

	count := 0
	for enough(count + 1) {
		count++
	}

	return count, times, nil
}

// The logs that hold a bundle's signature are counted as sigstore-go counts
// them: over each of the suite's bundles with the trusted root of its case,
// and each with one thing changed about its first log entry, the two agree
// on which are refused, on how many logs hold the others, and on the times
// the logs signed.
func TestTheLogsOfASignatureAreCountedAsSigstoreGoCountsThem(t *testing.T) {
	t.Parallel()

	paths := on(
		t,
		filepath.Join("testdata", "bundle-verify", "*", "bundle.sigstore.json"),
		filepath.Join("..", "..", "sigstore", "testdata", "*.sigstore.json"),
		filepath.Join("..", "..", "sigstore", "testdata", "*.release.json"),
	)

	// What the library refuses of an entry and sigstore-go may not: a
	// member the entry's kind has not, and a proof for a tree of another
	// size than its checkpoint's, which sigstore-go takes when the path is
	// the same in both.
	stricter := map[string]bool{
		"with a member more":          true,
		"proven in a tree one larger": true,
	}

	// What the library refuses of an entry of the second Rekor and
	// sigstore-go does not look at: it goes by the checkpoint and by the
	// entry it writes anew, whatever the proof says of its tree and
	// whatever the entry given is.
	stricterOfTheSecond := map[string]bool{
		"proven under another root": true,
		"proven one place further":  true,
		"of another kind":           true,
		"with a space in it":        true,
	}

	var held, none, refused, stricterBy int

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

		trusted, rootErr := sigstore.ReadRoot(rawRoot)

		theirRoot, theirRootErr := root.NewTrustedRootFromJSON(rawRoot)
		if rootErr != nil || theirRootErr != nil {
			continue
		}

		var whole tree

		if json.Unmarshal(raw, &whole) != nil {
			continue
		}

		for change, changed := range changes(t, raw, other) {
			where := path + ", " + change

			read, err := sigstore.ReadBundle(changed)
			if err != nil {
				continue
			}

			count, times, err := sigstore.Entered(trusted, read)
			theirCount, theirTimes, theirErr := counted(changed, theirRoot)

			second := len(read.Entries) > 0 && read.Entries[0].Kind == "hashedrekord" &&
				read.Entries[0].Version == "0.0.2"

			switch {
			case (stricter[change] || (second && stricterOfTheSecond[change])) && err != nil && theirErr == nil:
				stricterBy++
			case theirErr != nil && strings.Contains(theirErr.Error(), "verifying signature"):
				// sigstore-go holds the signature an entry carries as it
				// reads the entry. Here an entry is held to the bundle's
				// signature, and that one is verified once, as the
				// bundle's.
			case (err == nil) != (theirErr == nil):
				t.Errorf("%s: held with %v, and by sigstore-go with %v", where, err, theirErr)
			case err != nil:
				refused++
			case count != theirCount || !slices.EqualFunc(times, theirTimes, time.Time.Equal):
				t.Errorf(
					"%s: %d logs at %v, and for sigstore-go %d at %v",
					where,
					count,
					times,
					theirCount,
					theirTimes,
				)
			case count == 0:
				none++
			default:
				held++
			}
		}
	}

	t.Logf(
		"%d held by a log, %d by none, %d refused, %d refused by the stricter rules",
		held,
		none,
		refused,
		stricterBy,
	)

	if held == 0 || none == 0 || refused == 0 || stricterBy == 0 {
		t.Error("the suite no longer has a bundle of each")
	}
}
