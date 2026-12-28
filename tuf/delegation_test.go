package tuf_test

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	wire "go.farcloser.world/trust/internal/tuf"
	builder "go.farcloser.world/trust/internal/tuf/tuftest"
	"go.farcloser.world/trust/tuf"
)

const (
	delegated = "delegated/file"
	pattern   = "delegated/*"
)

// holder has the repository's targets delegate the pattern to a role that
// publishes under it.
func holder(repository *shaped) {
	repository.Delegate(wire.TargetsRole, "holder", false, pattern)
	repository.Publish("holder", delegated, []byte("the holder's"))
}

// TestANameIsReadFromTheRoleItIsDelegated: the first to publish it of the
// repository's targets and the roles they delegate the name to, each asked
// before those it delegates to, under the keys it was delegated with.
func TestANameIsReadFromTheRoleItIsDelegated(t *testing.T) {
	t.Parallel()

	for name, scenario := range builder.Scenarios() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			repository := shape(t, builder.Options{})
			scenario.Build(t, repository.Repository)

			for name, content := range scenario.Wants {
				repository.wants(t, name, content)
			}

			for _, name := range scenario.Refuses {
				repository.refuses(t, name)
			}
		})
	}
}

// TestNoMoreRolesAreAskedThanMayBe: thirty-two for a name, the repository's
// own targets among them.
func TestNoMoreRolesAreAskedThanMayBe(t *testing.T) {
	t.Parallel()

	repository := shape(t, builder.Options{})

	from := wire.TargetsRole

	for index := 1; index <= 32; index++ {
		role := fmt.Sprintf("role %d", index)
		repository.Delegate(from, role, false, "*")
		from = role
	}

	repository.Publish("role 31", "the last asked", []byte("read"))
	repository.Publish("role 32", "one further", []byte("not read"))

	repository.wants(t, "the last asked", "read")
	repository.refuses(t, "one further")
}

// TestSuccinctRolesAreNotRead: a name looked for under a delegation to them
// is errors.ErrUnsupported and no refusal, since nothing is known of who
// publishes it; a name the role publishes itself is read.
func TestSuccinctRolesAreNotRead(t *testing.T) {
	t.Parallel()

	repository := shape(t, builder.Options{})
	repository.Publish(wire.TargetsRole, published, []byte("published"))

	key := builder.NewKey(t, builder.Ed25519)
	repository.Delegations(wire.TargetsRole, map[string]any{
		"keys": map[string]any{key.ID: key.Listed},
		"succinct_roles": map[string]any{
			"keyids": []string{key.ID}, "threshold": 1, "bit_length": 1, "name_prefix": "bin",
		},
	})

	repository.wants(t, published, "published")

	dir := t.TempDir()

	for _, online := range []bool{true, false} {
		got, err := repository.read(t, "in a bin", dir, online)
		if !errors.Is(err, errors.ErrUnsupported) || refused(err) || got != nil {
			t.Errorf("a client %t: %q, %v, want ErrUnsupported and no refusal", online, got, err)
		}
	}
}

// TestWhatIsKeptOfARoleIsNotBelievedForBeingThere: every file kept for a
// name a role is delegated, replaced in turn by something else, is no
// refusal: with no client it is ErrOffline or the file all the same, and
// with one the file is read again. And a role whose metadata was never read
// is ErrOffline with no client.
func TestWhatIsKeptOfARoleIsNotBelievedForBeingThere(t *testing.T) {
	t.Parallel()

	repository := shape(t, builder.Options{})
	holder(repository)
	repository.Publish(wire.TargetsRole, published, []byte("published"))

	dir := t.TempDir()

	if _, err := repository.read(t, published, dir, true); err != nil {
		t.Fatal(err)
	}

	if got, err := repository.read(t, delegated, dir, false); !errors.Is(err, tuf.ErrOffline) || refused(err) {
		t.Fatalf("a role never read, no client: %q, %v, want ErrOffline and no refusal", got, err)
	}

	if _, err := repository.read(t, delegated, dir, true); err != nil {
		t.Fatal(err)
	}

	var kept []string

	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && entry.Type().IsRegular() {
			kept = append(kept, path)
		}

		return err
	})
	// A lock, a timestamp, a snapshot, the metadata of two roles, two files.
	if err != nil || len(kept) != 7 {
		t.Fatalf("%d files kept, %v", len(kept), err)
	}

	for _, path := range kept {
		for name, altered := range map[string][]byte{"emptied": {}, "no metadata": []byte("<html>"), "an object": []byte("{}")} {
			as, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			if err = os.WriteFile(path, altered, 0o600); err != nil {
				t.Fatal(err)
			}

			got, err := repository.read(t, delegated, dir, false)
			if refused(err) || err != nil && !errors.Is(err, tuf.ErrOffline) ||
				err == nil && string(got) != "the holder's" {
				t.Errorf("%s %s, no client: %q, %v, want the file or ErrOffline", filepath.Base(path), name, got, err)
			}

			got, err = repository.read(t, delegated, dir, true)
			if err != nil || string(got) != "the holder's" {
				t.Errorf("%s %s, a client: %q, %v, want the file", filepath.Base(path), name, got, err)
			}

			if err = os.WriteFile(path, as, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
}
