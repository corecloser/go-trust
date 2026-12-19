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
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/config"
	"github.com/theupdateframework/go-tuf/v2/metadata/trustedmetadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/updater"
	"go.farcloser.world/filesystem/flock"
	"go.farcloser.world/xos"

	"go.farcloser.world/trust/internal/refusal"
)

// ErrOffline is a file that was not read because nothing may be fetched, and
// what is kept does not answer: it does not hold the file, it has expired, or
// it is not what was kept. It is no verdict on the repository.
var ErrOffline = errors.New("tuf: offline, and what is kept does not answer")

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

	// lockWait is how long a call sleeps between two tries at a directory
	// another call holds.
	lockWait = 20 * time.Millisecond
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
	if _, err := trustedmetadata.New(root); err != nil {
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
// repository could not be read, or Dir could not be used. With no client the
// repository does nothing, and what Dir keeps either answers or is
// [ErrOffline], a name the metadata it keeps does not publish aside.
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
	through, err := open(ctx, r, from)
	if err != nil {
		return nil, err
	}

	settings, err := config.New(r.base, r.root)
	if err != nil {
		return nil, fmt.Errorf("tuf: %w", err)
	}

	settings.LocalMetadataDir = filepath.Join(from.Dir, metadataName)
	settings.LocalTargetsDir = filepath.Join(from.Dir, targetsName)
	settings.Fetcher = through

	// The update starts from the pin on every call, never from a root Dir
	// keeps: the roots published since are read again, through the door, so
	// that nothing on disk is trusted for being there.
	update, err := updater.New(settings)
	if err != nil {
		return nil, fmt.Errorf("tuf: %w", err)
	}

	update.UnsafeSetRefTime(when.UTC())

	if err = update.Refresh(); err != nil {
		// With no client the repository said nothing: what does not hold
		// is what Dir keeps.
		if from.Client == nil && !errors.Is(err, ErrOffline) {
			return nil, &unreadError{reason: fmt.Errorf("%w: %w", ErrOffline, err)}
		}

		return nil, err //nolint:wrapcheck // worded by verdict, which tells whose error it is
	}

	file, err := update.GetTargetInfo(name)
	if err != nil {
		return nil, err //nolint:wrapcheck // worded by verdict
	}

	kept, content, err := update.FindCachedTarget(file, "")
	if err != nil {
		return nil, err //nolint:wrapcheck // worded by verdict
	}

	if kept != "" {
		return content, nil
	}

	_, content, err = update.DownloadTarget(file, "", "")
	if err != nil {
		return nil, err //nolint:wrapcheck // worded by verdict
	}

	return content, nil
}

// verdict words an error of an update, and makes a refusal of what is the
// repository's doing.
func (r Repository) verdict(err error) error {
	var (
		unread *unreadError
		path   *fs.PathError
		link   *os.LinkError
	)

	worded := fmt.Errorf("tuf: %s: %w", r.base, err)

	switch {
	// Longer than its metadata says is a download error to the updater, and
	// the repository's doing all the same.
	case errors.Is(err, &metadata.ErrDownloadLengthMismatch{}):
		return refusal.Of(worded)
	// The updater has no type for a name the repository does not publish,
	// nor for metadata that is no metadata: what is left once the errors of
	// the door and of the disk are told apart is the repository's doing.
	case errors.As(err, &unread), errors.As(err, &path), errors.As(err, &link),
		errors.Is(err, &metadata.ErrDownload{}):
		return worded
	default:
		return refusal.Of(worded)
	}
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

	for {
		held, err := flock.TryExclusive(path)
		if !errors.Is(err, flock.ErrLockWouldBlock) {
			return held, err //nolint:wrapcheck // worded by Target
		}

		select {
		case <-ctx.Done():
			return nil, ctx.Err() //nolint:wrapcheck // the context's own, for the caller to tell
		case <-time.After(lockWait):
		}
	}
}
