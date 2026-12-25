// Package tuftest is a TUF repository for a program's tests: it publishes
// under keys of its own, and gives out its root and what it serves, never
// its keys.
package tuftest

import (
	"net/http"
	"testing"
	"time"

	wire "go.farcloser.world/trust/internal/tuf"
	"go.farcloser.world/trust/internal/tuf/tuftest"
)

// Repository is a repository that publishes. It serves what it published as
// a TUF repository does, every version of it, and is safe for use by several
// goroutines.
type Repository struct{ repository *tuftest.Repository }

// New makes a repository that has published no file yet. What it signs
// expires at the time given, but for its roots, which last a year longer:
// a repository's root outlives what is signed under it.
func New(tb testing.TB, expires time.Time) *Repository {
	tb.Helper()

	return &Repository{repository: tuftest.New(tb, expires, tuftest.Options{})}
}

// Root is the repository's pin: the first root it published.
func (r *Repository) Root() []byte {
	return r.repository.Root()
}

// Publish makes content the file the repository publishes under name, in
// place of what it published there before.
func (r *Repository) Publish(name string, content []byte) {
	r.repository.Publish(wire.TargetsRole, name, content)
}

// Rotate has the repository publish a new root, with a new key for every
// role, the root's included: signed as the root before it requires, and as
// it requires itself. What was published is signed anew under the new keys.
func (r *Repository) Rotate() {
	r.repository.Rotate()
}

// ServeHTTP serves the repository: its metadata, and its files under
// targets/. A server made of it serves the repository at its root.
func (r *Repository) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	r.repository.ServeHTTP(writer, request)
}
