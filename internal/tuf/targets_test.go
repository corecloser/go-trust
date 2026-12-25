package tuf_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"reflect"
	"testing"

	wire "go.farcloser.world/trust/internal/tuf"
	"go.farcloser.world/trust/internal/tuf/tuftest"
)

// delegated is a delegation to a role, held by one signature of one key.
func delegated(name string, key *tuftest.Key, more map[string]any) map[string]any {
	return with(with(tuftest.Role(key), map[string]any{"name": name}), more)
}

func readTargets(t *testing.T, key *tuftest.Key, more map[string]any) *wire.Targets {
	t.Helper()

	targets, err := wire.ReadTargets(tuftest.Sign(t, tuftest.Signed(wire.TargetsRole, 1, expires(), more), key))
	if err != nil {
		t.Fatal(err)
	}

	return targets
}

func TestTargetsPublishFiles(t *testing.T) {
	t.Parallel()

	key := tuftest.NewKey(t, tuftest.Ed25519)
	targets := readTargets(t, key, map[string]any{
		"targets": map[string]any{
			"a/file": with(
				tuftest.File([]byte("content")),
				map[string]any{"custom": map[string]any{"of": "the writer"}},
			),
		},
	})

	file, published := targets.Files["a/file"]
	if !published || file.Check([]byte("content")) != nil || file.Check([]byte("another")) == nil {
		t.Errorf("the file published: %+v, %t", file, published)
	}

	// With no delegation, nobody else is asked, and nobody is delegated to.
	if delegates, err := targets.Delegates("another"); err != nil || len(delegates) != 0 {
		t.Errorf("with no delegation: %v, %v", delegates, err)
	}

	if err := targets.Verify("anyone", &targets.Signed); !errors.Is(err, wire.ErrMetadata) {
		t.Errorf("a role that is not delegated to: %v, want ErrMetadata", err)
	}

	for name, more := range map[string]map[string]any{
		"a length below nothing":   {"targets": map[string]any{"a": map[string]any{"length": -1}}},
		"a file that is no object": {"targets": map[string]any{"a": "b"}},
		"targets that are a list":  {"targets": []string{"a"}},
	} {
		document := tuftest.Sign(t, tuftest.Signed(wire.TargetsRole, 1, expires(), more), key)
		if got, err := wire.ReadTargets(document); !errors.Is(err, wire.ErrMetadata) || got != nil {
			t.Errorf("%s: %v, want ErrMetadata", name, err)
		}
	}
}

// TestARoleDelegatesNamesToOthers: by pattern, part for part, or by the
// start of the name's hash, in the order the roles are listed and no further
// than the first that ends the search.
func TestARoleDelegatesNamesToOthers(t *testing.T) {
	t.Parallel()

	key := tuftest.NewKey(t, tuftest.Ed25519)
	sum := sha256.Sum256([]byte("hashed/name"))
	prefix := hex.EncodeToString(sum[:])[:3]

	targets := readTargets(t, key, map[string]any{
		"targets": map[string]any{},
		"delegations": map[string]any{
			"keys": map[string]any{key.ID: key.Listed},
			"roles": []any{
				delegated("exact", key, map[string]any{"paths": []string{"one/file"}}),
				delegated("directory", key, map[string]any{"paths": []string{"dir/*", "one/*"}}),
				delegated("anywhere", key, map[string]any{"paths": []string{"*"}}),
				delegated("letters", key, map[string]any{"paths": []string{"v?/[a-c]*.txt"}}),
				delegated("no pattern", key, map[string]any{"paths": []string{"bad/[", "bad\\"}}),
				delegated("ends", key, map[string]any{"paths": []string{"end/*"}, "terminating": true}),
				delegated("after the end", key, map[string]any{"paths": []string{"end/*", "*/*"}}),
				delegated("by hash", key, map[string]any{"path_hash_prefixes": []string{"zz", prefix}}),
				delegated("nothing", key, nil),
			},
		},
	})

	for name, want := range map[string][]wire.Delegate{
		"one/file":      {{Name: "exact"}, {Name: "directory"}, {Name: "after the end"}},
		"one/other":     {{Name: "directory"}, {Name: "after the end"}},
		"dir/file":      {{Name: "directory"}, {Name: "after the end"}},
		"dir/in/deeper": nil,
		"top":           {{Name: "anywhere"}},
		"":              {{Name: "anywhere"}},
		"v1/b.txt":      {{Name: "letters"}, {Name: "after the end"}},
		"v1/d.txt":      {{Name: "after the end"}},
		"v10/b.txt":     {{Name: "after the end"}},
		"bad/[":         {{Name: "after the end"}},
		"end/file":      {{Name: "ends", Terminating: true}},
		"hashed/name":   {{Name: "after the end"}, {Name: "by hash"}},
		"a/b/c":         nil,
	} {
		if got, err := targets.Delegates(name); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%q: asked of %v, %v, want %v", name, got, err, want)
		}
	}
}

// TestADelegatedRoleIsSignedAsItsDelegationRequires: by the keys the role
// that delegates lists, and by no other.
func TestADelegatedRoleIsSignedAsItsDelegationRequires(t *testing.T) {
	t.Parallel()

	key, own, another := tuftest.NewKey(
		t,
		tuftest.Ed25519,
	), tuftest.NewKey(
		t,
		tuftest.P256,
	), tuftest.NewKey(
		t,
		tuftest.Ed25519,
	)

	targets := readTargets(t, key, map[string]any{
		"targets": map[string]any{},
		"delegations": map[string]any{
			"keys": map[string]any{own.ID: own.Listed, another.ID: another.Listed},
			"roles": []any{
				delegated("one", own, map[string]any{"paths": []string{"*"}}),
				with(delegated("both", own, map[string]any{"paths": []string{"*"}}),
					map[string]any{"keyids": []string{own.ID, another.ID}, "threshold": 2}),
			},
		},
	})

	signed := tuftest.Signed(wire.TargetsRole, 1, expires(), map[string]any{"targets": map[string]any{}})

	for name, role := range map[string]struct {
		role    string
		signers []*tuftest.Key
		want    error
	}{
		"by its key":                            {"one", []*tuftest.Key{own}, nil},
		"by another the delegation lists not":   {"one", []*tuftest.Key{another}, wire.ErrSignature},
		"by the key of the role that delegates": {"one", []*tuftest.Key{key}, wire.ErrSignature},
		"by both, where both are required":      {"both", []*tuftest.Key{own, another}, nil},
		"by one, where both are required":       {"both", []*tuftest.Key{own}, wire.ErrSignature},
		"a role that is not delegated to":       {"neither", []*tuftest.Key{own}, wire.ErrMetadata},
	} {
		read, err := wire.ReadTargets(tuftest.Sign(t, signed, role.signers...))
		if err != nil {
			t.Fatal(err)
		}

		if err = targets.Verify(role.role, &read.Signed); !errors.Is(err, role.want) {
			t.Errorf("%s: %v, want %v", name, err, role.want)
		}
	}
}

func TestADelegationThatIsNotReadIsRefused(t *testing.T) {
	t.Parallel()

	key := tuftest.NewKey(t, tuftest.Ed25519)
	keys := map[string]any{key.ID: key.Listed}

	for _, name := range []string{"", wire.RootRole, wire.TimestampRole, wire.SnapshotRole, wire.TargetsRole} {
		document := tuftest.Sign(t, tuftest.Signed(wire.TargetsRole, 1, expires(), map[string]any{
			"targets":     map[string]any{},
			"delegations": map[string]any{"keys": keys, "roles": []any{delegated(name, key, nil)}},
		}), key)

		if got, err := wire.ReadTargets(document); !errors.Is(err, wire.ErrMetadata) || got != nil {
			t.Errorf("a delegation to a role named %q: %v, want ErrMetadata", name, err)
		}
	}

	twice := tuftest.Sign(t, tuftest.Signed(wire.TargetsRole, 1, expires(), map[string]any{
		"targets": map[string]any{},
		"delegations": map[string]any{"keys": keys, "roles": []any{
			delegated("one", key, nil), delegated("other", key, nil), delegated("one", key, nil),
		}},
	}), key)

	if got, err := wire.ReadTargets(twice); !errors.Is(err, wire.ErrMetadata) || got != nil {
		t.Errorf("two delegations to one role: %v, want ErrMetadata", err)
	}

	// Succinct roles are read as such where a name is looked for, not before:
	// what the role publishes itself is read all the same.
	succinct := readTargets(t, key, map[string]any{
		"targets": map[string]any{"own": tuftest.File(nil)},
		"delegations": map[string]any{"keys": keys, "succinct_roles": map[string]any{
			"keyids": []string{key.ID}, "threshold": 1, "bit_length": 4, "name_prefix": "bin",
		}},
	})

	if _, published := succinct.Files["own"]; !published {
		t.Error("what a role with succinct roles publishes itself is not read")
	}

	if delegates, err := succinct.Delegates("another"); !errors.Is(err, wire.ErrUnsupported) || delegates != nil {
		t.Errorf("a delegation to succinct roles: %v, %v, want ErrUnsupported", delegates, err)
	}

	none := readTargets(t, key, map[string]any{
		"targets":     map[string]any{},
		"delegations": map[string]any{"keys": keys, "roles": []any{}, "succinct_roles": nil},
	})

	if delegates, err := none.Delegates("another"); err != nil || len(delegates) != 0 {
		t.Errorf("succinct roles that are null: %v, %v", delegates, err)
	}
}

func FuzzRead(f *testing.F) {
	key := tuftest.NewKey(f, tuftest.P256)

	f.Add(tuftest.Sign(f, rootOf(1, key), key))
	f.Add(
		tuftest.Sign(
			f,
			tuftest.Signed(wire.TimestampRole, 1, expires(), meta(map[string]any{"snapshot.json": named(1)})),
			key,
		),
	)
	f.Add(
		tuftest.Sign(
			f,
			tuftest.Signed(wire.SnapshotRole, 1, expires(), meta(map[string]any{"targets.json": named(1)})),
			key,
		),
	)
	f.Add(tuftest.Sign(f, tuftest.Signed(wire.TargetsRole, 1, expires(), map[string]any{
		"targets": map[string]any{"a": tuftest.File(nil)},
		"delegations": map[string]any{
			"keys":  map[string]any{key.ID: key.Listed},
			"roles": []any{delegated("one", key, map[string]any{"paths": []string{"*"}})},
		},
	}), key))
	f.Add([]byte(`{"signed":{"_type":"root"},"signatures":[{"keyid":"","sig":""}]}`))

	f.Fuzz(func(_ *testing.T, data []byte) {
		if root, err := wire.ReadRoot(data); err == nil {
			_ = root.Verify(wire.TargetsRole, &root.Signed)
			_, _ = root.Next(data)
		}

		_, _ = wire.ReadTimestamp(data)
		_, _ = wire.ReadSnapshot(data)

		if targets, err := wire.ReadTargets(data); err == nil {
			_, _ = targets.Delegates("a/name")
			_ = targets.Verify("one", &targets.Signed)
		}
	})
}
