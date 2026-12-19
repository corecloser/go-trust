// Package tuftest is a TUF repository for a program's tests: it publishes
// under keys of its own, and gives out its root and what it serves, never
// its keys.
package tuftest

import (
	"crypto"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// roles are the roles of a repository, each with a key of its own.
func roles() [4]string {
	return [...]string{metadata.ROOT, metadata.TARGETS, metadata.SNAPSHOT, metadata.TIMESTAMP}
}

// Repository is a repository that publishes. It serves what it published as
// a TUF repository does, every version of it, and is safe for use by several
// goroutines.
type Repository struct {
	tb      testing.TB
	expires time.Time

	lock      sync.Mutex
	keys      map[string]ed25519.PrivateKey
	root      *metadata.Metadata[metadata.RootType]
	targets   *metadata.Metadata[metadata.TargetsType]
	snapshot  *metadata.Metadata[metadata.SnapshotType]
	timestamp *metadata.Metadata[metadata.TimestampType]
	first     []byte
	served    map[string][]byte
}

// New makes a repository that has published no file yet. What it signs
// expires at the time given, but for its roots, which last a year longer:
// a repository's root outlives what is signed under it.
func New(tb testing.TB, expires time.Time) *Repository {
	tb.Helper()

	repository := &Repository{
		tb: tb, expires: expires,
		keys:      map[string]ed25519.PrivateKey{},
		root:      metadata.Root(expires.AddDate(1, 0, 0)),
		targets:   metadata.Targets(expires),
		snapshot:  metadata.Snapshot(expires),
		timestamp: metadata.Timestamp(expires),
		served:    map[string][]byte{},
	}

	repository.root.Signed.ConsistentSnapshot = true

	for _, role := range roles() {
		repository.newKey(role)
	}

	repository.publishRoot(nil)
	repository.first = repository.served[fmt.Sprintf("%d.root.json", repository.root.Signed.Version)]
	repository.issue()

	return repository
}

// Root is the repository's pin: the first root it published.
func (r *Repository) Root() []byte {
	return append([]byte(nil), r.first...)
}

// Publish makes content the file the repository publishes under name, in
// place of what it published there before.
func (r *Repository) Publish(name string, content []byte) {
	r.tb.Helper()
	r.lock.Lock()
	defer r.lock.Unlock()

	file, err := metadata.TargetFile().FromBytes(name, content, "sha256")
	if err != nil {
		r.tb.Fatal(err)
	}

	r.targets.Signed.Targets[name] = file
	r.targets.Signed.Version++

	directory, base := "", name
	if at := strings.LastIndex(name, "/"); at >= 0 {
		directory, base = name[:at+1], name[at+1:]
	}

	r.served["targets/"+directory+hex.EncodeToString(file.Hashes["sha256"])+"."+base] = content

	r.issue()
}

// Rotate has the repository publish a new root, with a new key for every
// role, the root's included: signed as the root before it requires, and as
// it requires itself. What was published is signed anew under the new keys.
func (r *Repository) Rotate() {
	r.tb.Helper()
	r.lock.Lock()
	defer r.lock.Unlock()

	before := r.keys[metadata.ROOT]

	for _, role := range roles() {
		public, err := metadata.KeyFromPublicKey(r.keys[role].Public())
		if err != nil {
			r.tb.Fatal(err)
		}

		id, err := public.ID()
		if err != nil {
			r.tb.Fatal(err)
		}

		if err = r.root.Signed.RevokeKey(id, role); err != nil {
			r.tb.Fatal(err)
		}

		r.newKey(role)
	}

	r.root.Signed.Version++
	r.publishRoot(before)

	r.targets.Signed.Version++
	r.issue()
}

// ServeHTTP serves the repository: its metadata, and its files under
// targets/. A server made of it serves the repository at its root.
func (r *Repository) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	r.lock.Lock()
	content, published := r.served[strings.TrimPrefix(request.URL.Path, "/")]
	r.lock.Unlock()

	if !published || request.Method != http.MethodGet {
		http.NotFound(writer, request)

		return
	}

	_, _ = writer.Write(content)
}

func (r *Repository) newKey(role string) {
	r.tb.Helper()

	_, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		r.tb.Fatal(err)
	}

	public, err := metadata.KeyFromPublicKey(private.Public())
	if err != nil {
		r.tb.Fatal(err)
	}

	if err = r.root.Signed.AddKey(public, role); err != nil {
		r.tb.Fatal(err)
	}

	r.keys[role] = private
}

// publishRoot signs the root and serves it under its version: with its own
// key, and with the key of the root before it when there is one.
func (r *Repository) publishRoot(before ed25519.PrivateKey) {
	r.tb.Helper()

	r.root.ClearSignatures()

	if before != nil {
		r.sign(before, func(signer signature.Signer) error {
			_, err := r.root.Sign(signer)

			return err //nolint:wrapcheck // for the test to read as it is
		})
	}

	r.sign(r.keys[metadata.ROOT], func(signer signature.Signer) error {
		_, err := r.root.Sign(signer)

		return err //nolint:wrapcheck // for the test to read as it is
	})

	r.serve(fmt.Sprintf("%d.root.json", r.root.Signed.Version), r.root.ToBytes)
}

// issue signs the targets as they are, and a snapshot and a timestamp
// that name them, each one version further.
func (r *Repository) issue() {
	r.tb.Helper()

	r.targets.ClearSignatures()
	r.sign(r.keys[metadata.TARGETS], func(signer signature.Signer) error {
		_, err := r.targets.Sign(signer)

		return err //nolint:wrapcheck // for the test to read as it is
	})
	r.serve(fmt.Sprintf("%d.targets.json", r.targets.Signed.Version), r.targets.ToBytes)

	r.snapshot.Signed.Meta["targets.json"] = metadata.MetaFile(r.targets.Signed.Version)
	r.snapshot.Signed.Version++
	r.snapshot.ClearSignatures()
	r.sign(r.keys[metadata.SNAPSHOT], func(signer signature.Signer) error {
		_, err := r.snapshot.Sign(signer)

		return err //nolint:wrapcheck // for the test to read as it is
	})
	r.serve(fmt.Sprintf("%d.snapshot.json", r.snapshot.Signed.Version), r.snapshot.ToBytes)

	r.timestamp.Signed.Meta["snapshot.json"] = metadata.MetaFile(r.snapshot.Signed.Version)
	r.timestamp.Signed.Version++
	r.timestamp.ClearSignatures()
	r.sign(r.keys[metadata.TIMESTAMP], func(signer signature.Signer) error {
		_, err := r.timestamp.Sign(signer)

		return err //nolint:wrapcheck // for the test to read as it is
	})
	r.serve("timestamp.json", r.timestamp.ToBytes)
}

func (r *Repository) sign(key ed25519.PrivateKey, with func(signature.Signer) error) {
	r.tb.Helper()

	signer, err := signature.LoadSigner(key, crypto.Hash(0))
	if err != nil {
		r.tb.Fatal(err)
	}

	if err = with(signer); err != nil {
		r.tb.Fatal(err)
	}
}

func (r *Repository) serve(name string, encoded func(pretty bool) ([]byte, error)) {
	r.tb.Helper()

	content, err := encoded(false)
	if err != nil {
		r.tb.Fatal(err)
	}

	r.served[name] = content
}
