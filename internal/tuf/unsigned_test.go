package tuf_test

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	wire "go.farcloser.world/trust/internal/tuf"
	"go.farcloser.world/trust/internal/tuf/tuftest"
)

// patience is several times what the reads below take a slow machine that
// looks for races, and a small part of what they take a fast one when the
// time grows as the square of the length: minutes.
const patience = 30 * time.Second

// inTime fails the test when reading took longer than its length explains.
func inTime(t *testing.T, what string, read func()) {
	t.Helper()

	began := time.Now()

	read()

	if took := time.Since(began); took > patience {
		t.Errorf("%s: read in %s", what, took)
	}
}

// TestWhatNobodySignedIsReadInTheTimeItsLengthTakes: a root is held to the
// keys it lists itself, and targets are read before their signatures are
// checked, so whoever answers for a repository chooses both.
func TestWhatNobodySignedIsReadInTheTimeItsLengthTakes(t *testing.T) {
	t.Parallel()

	// Under the shortest ID, to be listed the most times.
	key := *tuftest.NewKey(t, tuftest.Ed25519)
	key.ID = "k"

	// A root twice the greatest length a repository may serve, all of it
	// its key listed again: each check of a signature is over all of it.
	signed := rootOf(1, &key)
	object(t, signed["roles"])[wire.RootRole] = with(
		tuftest.Role(&key), map[string]any{"keyids": slices.Repeat([]string{key.ID}, 250_000)},
	)

	root := tuftest.Sign(t, signed, &key)
	if len(root) < 1_000_000 {
		t.Fatalf("a root of %d bytes", len(root))
	}

	inTime(t, "a root that lists its key many times", func() {
		if _, err := wire.ReadRoot(root); err != nil {
			t.Error(err)
		}
	})

	// Targets of the greatest length, all of it roles delegated to.
	roles := make([]any, 300_000)
	for index := range roles {
		roles[index] = map[string]any{"name": strconv.Itoa(index)}
	}

	targets := tuftest.Sign(t, tuftest.Signed(wire.TargetsRole, 1, expires(), map[string]any{
		"targets": map[string]any{}, "delegations": map[string]any{"roles": roles},
	}))
	if len(targets) < 4_500_000 {
		t.Fatalf("targets of %d bytes", len(targets))
	}

	inTime(t, "targets that delegate to many roles", func() {
		if _, err := wire.ReadTargets(targets); err != nil {
			t.Error(err)
		}
	})
}

// TestAValueIsReadNoDeeperThanItMayBe: an object is copied into each that
// holds it, so the time a value takes grows with how deep it goes.
func TestAValueIsReadNoDeeperThanItMayBe(t *testing.T) {
	t.Parallel()

	for name, shape := range map[string]struct{ opens, inside, closes string }{
		"arrays":            {"[", "1", "]"},
		"arrays of nothing": {"[", "", "]"},
		"objects":           {`{"a":`, "1", "}"},
	} {
		deepest := strings.Repeat(shape.opens, 32) + shape.inside + strings.Repeat(shape.closes, 32)
		if _, err := wire.Canonical([]byte(deepest)); err != nil {
			t.Errorf("%s, thirty-two deep: %v", name, err)
		}

		deeper := shape.opens + deepest + shape.closes
		if got, err := wire.Canonical([]byte(deeper)); !errors.Is(err, wire.ErrMetadata) || got != nil {
			t.Errorf("%s, one deeper: %q, %v, want ErrMetadata and nothing", name, got, err)
		}
	}
}
