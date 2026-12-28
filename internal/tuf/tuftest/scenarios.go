package tuftest

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"testing"

	wire "go.farcloser.world/trust/internal/tuf"
)

// Scenario is a repository whose roles delegate, and what is read of it.
type Scenario struct {
	// Build has a repository that published nothing delegate and publish.
	Build func(tb testing.TB, repository *Repository)
	// Wants is what is read of it, by name, and Refuses the names of which
	// nothing is.
	Wants   map[string]string
	Refuses []string
}

const (
	delegated = "delegated/file"
	pattern   = "delegated/*"
	holder    = "holder"
	heldBy    = "the holder's"
)

// Delegation is a delegation as targets metadata lists it: to one role,
// under keys of which it requires so many, of the names its members say.
func Delegation(role string, threshold int, names map[string]any, keys ...*Key) map[string]any {
	listed, ids := map[string]any{}, []string{}

	for _, key := range keys {
		listed[key.ID] = key.Listed
		ids = append(ids, key.ID)
	}

	listing := map[string]any{"name": role, "keyids": ids, "threshold": threshold, "terminating": false}
	maps.Copy(listing, names)

	return map[string]any{keysMember: listed, rolesMember: []map[string]any{listing}}
}

// Prefix is how the hash of a name begins.
func Prefix(name string) string {
	sum := sha256.Sum256([]byte(name))

	return hex.EncodeToString(sum[:])[:3]
}

// held has the repository's targets delegate the pattern to a role that
// publishes under it, and returns the role's key.
func held(repository *Repository) *Key {
	repository.Delegate(wire.TargetsRole, holder, false, pattern)
	repository.Publish(holder, delegated, []byte(heldBy))

	return repository.Key(holder)
}

// odd are names of roles that are no file's name as they are, nor part of
// a URL.
func odd() [4]string {
	return [...]string{"registry.npmjs.org", "a role/of a directory & more: 100%?#", "../above", "é"}
}

func byPath() map[string]any { return map[string]any{"paths": []string{pattern}} }

// Scenarios are the ways roles delegate, each by what it shows.
func Scenarios() map[string]Scenario {
	return map[string]Scenario{
		"the role a name is delegated to publishes it": {
			Build: func(_ testing.TB, repository *Repository) {
				held(repository)
				repository.Publish(holder, "elsewhere/file", []byte("not the holder's to publish"))
				repository.Publish(holder, "delegated/deeper/file", []byte("nor this"))
			},
			Wants:   map[string]string{delegated: heldBy},
			Refuses: []string{"delegated/another", "elsewhere/file", "delegated/deeper/file"},
		},
		"the repository's own targets are asked first": {
			Build: func(_ testing.TB, repository *Repository) {
				held(repository)
				repository.Publish(wire.TargetsRole, delegated, []byte("the repository's"))
			},
			Wants: map[string]string{delegated: "the repository's"},
		},
		"a role delegates further": {
			Build: func(_ testing.TB, repository *Repository) {
				repository.Delegate(wire.TargetsRole, holder, false, pattern, "other/*")
				repository.Delegate(holder, "deeper", false, pattern, "elsewhere/*")
				repository.Delegate(holder, "aside", false, "aside/*")
				repository.Publish("deeper", delegated, []byte("the deeper's"))
				repository.Publish("deeper", "elsewhere/file", []byte("not delegated from the top"))
				repository.Publish("aside", "other/file", []byte("not delegated to it"))
			},
			Wants:   map[string]string{delegated: "the deeper's"},
			Refuses: []string{"elsewhere/file", "other/file"},
		},
		"roles are asked in the order they are listed": {
			Build: func(_ testing.TB, repository *Repository) {
				repository.Delegate(wire.TargetsRole, "first", false, pattern)
				repository.Delegate(wire.TargetsRole, "second", false, "*/*")
				repository.Publish("second", delegated, []byte("the second's"))
				repository.Publish("first", delegated, []byte("the first's"))
				repository.Publish("second", "delegated/left", []byte("left to the second"))
			},
			Wants: map[string]string{delegated: "the first's", "delegated/left": "left to the second"},
		},
		"a role that ends the search": {
			Build: func(_ testing.TB, repository *Repository) {
				repository.Delegate(wire.TargetsRole, "first", true, "ended/*")
				repository.Delegate(wire.TargetsRole, "second", false, "*/*")
				repository.Publish("second", "ended/file", []byte("not asked for"))
				repository.Publish("second", "open/file", []byte("the second's"))
				repository.Publish("first", "ended/held", []byte("the first's"))
			},
			Wants:   map[string]string{"open/file": "the second's", "ended/held": "the first's"},
			Refuses: []string{"ended/file"},
		},
		"a role that ends the search ends it for the roles above it": {
			Build: func(_ testing.TB, repository *Repository) {
				repository.Delegate(wire.TargetsRole, "first", false, pattern)
				repository.Delegate(wire.TargetsRole, "second", false, pattern)
				repository.Delegate("first", "last", true, pattern)
				repository.Publish("second", delegated, []byte("not asked for"))
			},
			Refuses: []string{delegated},
		},
		"roles that delegate to one another": {
			Build: func(_ testing.TB, repository *Repository) {
				repository.Delegate(wire.TargetsRole, "one", false, "*/*")
				repository.Delegate(wire.TargetsRole, "other", false, "*/*")
				repository.Delegate(wire.TargetsRole, "last", false, pattern)
				repository.Delegate("one", "other", false, "*/*")
				repository.Delegate("other", "one", false, "*/*")
				repository.Publish("last", delegated, []byte("the last's"))
			},
			Wants:   map[string]string{delegated: "the last's"},
			Refuses: []string{"nowhere/published"},
		},
		"roles of any name": {
			Build: func(_ testing.TB, repository *Repository) {
				for index, role := range odd() {
					repository.Delegate(wire.TargetsRole, role, false, fmt.Sprintf("%d/*", index))
					repository.Publish(role, fmt.Sprintf("%d/file", index), []byte(role))
				}
			},
			Wants: map[string]string{"0/file": odd()[0], "1/file": odd()[1], "2/file": odd()[2], "3/file": odd()[3]},
		},
		"a role the snapshot does not name": {
			Build: func(_ testing.TB, repository *Repository) {
				held(repository)
				repository.Drop(holder)
			},
			Refuses: []string{delegated},
		},
		"a delegation as the next cases write it": {
			Build: func(_ testing.TB, repository *Repository) {
				key := held(repository)
				repository.Delegations(wire.TargetsRole, Delegation(holder, 1, byPath(), key))
			},
			Wants: map[string]string{delegated: heldBy},
		},
		"a role signed with another key than the one it is delegated under": {
			Build: func(tb testing.TB, repository *Repository) {
				tb.Helper()
				held(repository)
				repository.Delegations(wire.TargetsRole, Delegation(holder, 1, byPath(), NewKey(tb, Ed25519)))
			},
			Refuses: []string{delegated},
		},
		"a delegation to a role that takes the name of the snapshot": {
			Build: func(_ testing.TB, repository *Repository) {
				repository.Delegations(wire.TargetsRole,
					Delegation(wire.SnapshotRole, 1, byPath(), repository.Key(wire.SnapshotRole)))
			},
			Refuses: []string{delegated},
		},
		"a role that requires two signatures and has one": {
			Build: func(tb testing.TB, repository *Repository) {
				tb.Helper()

				key := held(repository)
				repository.Delegations(wire.TargetsRole, Delegation(holder, 2, byPath(), key, NewKey(tb, Ed25519)))
			},
			Refuses: []string{delegated},
		},
		"a name delegated by its hash": {
			Build: func(tb testing.TB, repository *Repository) {
				tb.Helper()

				if Prefix(delegated) == Prefix("delegated/another") {
					tb.Fatal("the two names of the case have hashes that begin alike")
				}

				key := held(repository)
				repository.Publish(holder, "delegated/another", []byte("of another hash"))
				repository.Delegations(wire.TargetsRole, Delegation(holder, 1,
					map[string]any{"path_hash_prefixes": []string{"zz", Prefix(delegated)}}, key))
			},
			Wants:   map[string]string{delegated: heldBy},
			Refuses: []string{"delegated/another"},
		},
	}
}
