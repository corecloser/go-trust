// Package tuf reads a file from a TUF repository a program pins by its root
// of trust.
//
// The pin is the repository's root metadata, a root.json the program was
// built with, and where the repository publishes. A file read is the one the
// repository's current metadata names, by length and hash, under signatures
// that lead back to the pin through every root published since.
//
//	repository, err := tuf.ParseRepository(root, "https://tuf.example.org")
//	// ...
//	content, err := repository.Target(ctx, "trusted_root.json", tuf.Source{
//		Dir: kept, Client: client,
//	}, time.Now())
package tuf

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"go.farcloser.world/filesystem/flock"
	"go.farcloser.world/xos"

	"go.farcloser.world/trust/internal/refusal"
	wire "go.farcloser.world/trust/internal/tuf"
)

// ErrOffline is a file that was not read because nothing may be fetched, and
// what is kept does not answer: it does not hold the file, it has expired, or
// it is not what was kept. It is no verdict on the repository.
var ErrOffline = errors.New("tuf: offline, and what is kept does not answer")

// ErrUnread is a file that could not be read from the repository: a request
// that failed, an answer that is neither the file nor its absence, a body cut
// short, or a file the repository does not have, the root after its last
// aside. The failure is under it, a context's included. It is no verdict on
// the repository, and never the error of what Dir could not do.
var ErrUnread = errors.New("tuf: the repository could not be read")

var (
	errNoRepository = errors.New("tuf: no repository is pinned")
	errNoTime       = errors.New("tuf: no time is given to hold the metadata to")
	errNoDir        = errors.New("tuf: no directory to keep what the repository published")
	errAddress      = errors.New("tuf: a repository is at an https URL, with a host and nothing after its path")
)

const (
	directoryMode = 0o700
	fileMode      = 0o600

	lockName      = "lock"
	metadataName  = "metadata"
	targetsName   = "targets"
	rootsName     = "roots"
	rootsPattern  = "%d.root.json"
	timestampName = "timestamp.json"
	snapshotName  = "snapshot.json"
	targetsFile   = "targets.json"
)

// Repository is what a program pins: a TUF repository, by its root of trust
// and by where it publishes. The zero value is no repository, and has
// published nothing.
type Repository struct {
	root []byte
	base string
}

// ParseRepository reads a pin: root, the repository's root metadata as the
// program was built with it, and address, the https URL its metadata is
// under, its files being under targets/ there. It refuses what is no root
// and what is no such URL. It reads nothing else, so a pin is checked where
// it is written, before anything is fetched.
func ParseRepository(root []byte, address string) (Repository, error) {
	if _, err := wire.ReadRoot(root); err != nil {
		return Repository{}, fmt.Errorf("tuf: the root pinned is no root: %w", err)
	}

	parsed, err := url.Parse(address)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil ||
		parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return Repository{}, fmt.Errorf("%w: %q", errAddress, address)
	}

	return Repository{root: append([]byte(nil), root...), base: parsed.JoinPath("/").String()}, nil
}

// Source is where a repository's files are read from.
type Source struct {
	// Dir keeps what the repository published between two calls: its
	// metadata, its roots and the files read. It is one repository's, and
	// made when it is not there. Nothing in it is believed for being
	// there: every call verifies what it holds from the pin, and what
	// does not verify is as if it were not kept.
	//
	// What Dir keeps is also what the repository is held to: metadata
	// older than the one kept, under the keys of the newest root kept,
	// is refused.
	Dir string
	// Client reads the repository. With none nothing is fetched: what Dir
	// keeps answers, for as long as it has not expired, and [ErrOffline]
	// is every call it does not answer.
	Client *http.Client
}

// Target returns the file the repository publishes under name, at the time
// given, when: what the repository's metadata is held to, which expires.
//
// The file returned is the one the metadata names, whole. An error that is
// [trust.ErrRefused] is the repository's doing: metadata that is not signed
// as the pin and the roots since require, that has expired, that goes back
// on what Dir keeps, a file that is not the one named, or a name the
// repository does not publish. Any other error is no verdict: the
// repository could not be read, which is [ErrUnread], or Dir could not be
// used, which is not. With no client the
// repository does nothing, and what Dir keeps either answers or is
// [ErrOffline], a name the metadata it keeps does not publish aside.
//
// A name the repository's own targets do not publish is looked for under the
// roles they delegate it to, by its path or by its hash, each role before
// those it delegates to. The keys that sign are Ed25519, ECDSA on P-256 and
// P-384, RSA with PSS and SHA-256, and ML-DSA-44, 65 and 87 (TAP 21): a key
// of another kind signs nothing. A timestamp is read up to 16,384 bytes, and
// an ML-DSA signature is 2,420 to 4,627 bytes, written as twice as many
// characters: a timestamp role that requires two ML-DSA-87 keys, three
// ML-DSA-65 or four ML-DSA-44 is longer than that, and refused.
// Succinct roles are not read: a name looked for under them is
// [errors.ErrUnsupported], and no verdict.
//
// Calls that share a Dir, in one process or several, go one at a time, and
// one that waits for its turn waits no longer than its context.
//
// [trust.ErrRefused]: https://pkg.go.dev/go.farcloser.world/trust#ErrRefused
func (r Repository) Target(ctx context.Context, name string, from Source, when time.Time) ([]byte, error) {
	switch {
	case r.root == nil:
		return nil, refusal.Of(errNoRepository)
	// Metadata held to no time has not expired, whenever it was signed.
	case when.IsZero():
		return nil, refusal.Of(errNoTime)
	case from.Dir == "":
		return nil, errNoDir
	}

	held, err := lock(ctx, from.Dir)
	if err != nil {
		return nil, fmt.Errorf("tuf: %s: %w", from.Dir, err)
	}

	content, err := r.read(ctx, name, from, when)

	// The file read is no less the repository's for a lock that would not
	// be given back: the lock is gone with its file descriptor at the latest.
	_ = held.Unlock()

	if err != nil {
		return nil, r.verdict(err)
	}

	return content, nil
}

func (r Repository) read(ctx context.Context, name string, from Source, when time.Time) ([]byte, error) {
	// The reading starts from the pin on every call, never from a root Dir
	// keeps: the roots published since are verified again, one from the
	// other, so that nothing on disk is trusted for being there.
	reading := update{client: from.Client, base: r.base, dir: from.Dir, when: when.UTC()}

	content, err := reading.target(ctx, r.root, name)

	_, unread := errors.AsType[*unreadError](err)

	// With no client the repository said nothing: what does not hold is what
	// Dir keeps, but for a name that what it keeps does not publish.
	if err != nil && from.Client == nil && !unread && !errors.Is(err, errUnpublished) {
		return nil, &unreadError{reason: fmt.Errorf("%w: %w", ErrOffline, err)}
	}

	return content, err
}

// verdict words an error of a reading, and makes a refusal of what is the
// repository's doing.
func (r Repository) verdict(err error) error {
	worded := fmt.Errorf("tuf: %s: %w", r.base, err)

	if _, unread := errors.AsType[*unreadError](err); unread {
		return worded
	}

	return refusal.Of(worded)
}

// lock holds dir against every other call, and waits for it no longer than
// the context.
func lock(ctx context.Context, dir string) (*flock.Lock, error) {
	if err := os.MkdirAll(dir, directoryMode); err != nil {
		return nil, err //nolint:wrapcheck // worded by Target
	}

	path := filepath.Join(dir, lockName)

	file, err := xos.OpenFile(path, os.O_RDONLY|os.O_CREATE, fileMode)
	if err != nil {
		return nil, err //nolint:wrapcheck // worded by Target
	}

	if err = file.Close(); err != nil {
		return nil, err //nolint:wrapcheck // worded by Target
	}

	return flock.Exclusive(ctx, path) //nolint:wrapcheck // worded by Target
}
