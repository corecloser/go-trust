package conformance_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/root"

	"go.farcloser.world/trust/internal/sigstore"
)

// span is where a trusted root says when its first log, or its first
// certificate authority, is trusted.
func span(t *testing.T, trusted map[string]any, list string) map[string]any {
	t.Helper()

	listed, held := trusted[list].([]any)
	if !held || len(listed) == 0 {
		t.Fatalf("the trusted root lists no %s", list)
	}

	first, held := listed[0].(map[string]any)
	if !held {
		t.Fatalf("the first of %s is a %T", list, listed[0])
	}

	if key, keyed := first["publicKey"].(map[string]any); keyed {
		first = key
	}

	valid, held := first["validFor"].(map[string]any)
	if !held {
		t.Fatalf("the first of %s says no time", list)
	}

	return valid
}

// A time of a trusted root is bounded as sigstore-go bounds it: as an
// instant of the years 1 to 9999, whatever year its zone has it written in.
// The first instant there is, which reads as no time, is refused here where
// it would be the time a log's key is good from, or the time anything is
// trusted until; sigstore-go reads it.
func TestATimeAtEachBoundIsReadAsSigstoreGoReadsIt(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(filepath.Join("..", "..", "sigstore", "testdata", "trusted_root.json"))
	if err != nil {
		t.Fatal(err)
	}

	const (
		refused = iota
		read
		first
	)

	for _, place := range []struct{ list, member string }{
		{"tlogs", "start"},
		{"tlogs", "end"},
		{"certificateAuthorities", "start"},
		{"certificateAuthorities", "end"},
	} {
		for written, instant := range map[string]int{
			"0001-01-01T00:00:00+01:00": refused,
			"0001-01-01T00:59:59+01:00": refused,
			"9999-12-31T23:59:59-01:00": refused,
			"0001-01-01T01:00:01+01:00": read,
			"0000-12-31T23:00:01-01:00": read,
			"9999-12-31T22:59:59-01:00": read,
			"9999-12-31T23:59:59Z":      read,
			"0001-01-01T00:00:00Z":      first,
			"0000-12-31T23:00:00-01:00": first,
			"0001-01-01T01:00:00+01:00": first,
		} {
			t.Run(place.list+" "+place.member+" "+written, func(t *testing.T) {
				t.Parallel()

				var trusted map[string]any

				if err := json.Unmarshal(raw, &trusted); err != nil {
					t.Fatal(err)
				}

				span(t, trusted, place.list)[place.member] = written

				edited, err := json.Marshal(trusted)
				if err != nil {
					t.Fatal(err)
				}

				_, ours := sigstore.ReadRoot(edited)
				_, theirs := root.NewTrustedRootFromJSON(edited)

				// An authority trusted from the first instant is one trusted
				// from no time in particular, which is what it says.
				stricter := instant == first && (place.list == "tlogs" || place.member == "end")

				if (theirs == nil) != (instant != refused) {
					t.Errorf("sigstore-go reads it with %v", theirs)
				}

				if (ours == nil) != (instant != refused && !stricter) {
					t.Errorf("read with %v", ours)
				}
			})
		}
	}
}
