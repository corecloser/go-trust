package tuf

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"go.farcloser.world/filesystem"
	"go.farcloser.world/xos"

	wire "go.farcloser.world/trust/internal/tuf"
)

const (
	// maxRoots is how many roots past the pin are followed, and maxRoles how
	// many roles are asked for one name.
	maxRoots = 256
	maxRoles = 32

	// How long metadata may be when nothing above it says.
	rootLimit      = 512_000
	timestampLimit = 16_384
	snapshotLimit  = 2_000_000
	targetsLimit   = 5_000_000
)

var (
	errMissing     = errors.New("the repository does not have it")
	errUnpublished = errors.New("the repository does not publish it")
	errExpired     = errors.New("it has expired")
	errLong        = errors.New("it is longer than it may be")
)

// unreadError is an error that is no verdict on the repository: it could not
// be read, or its directory could not be used.
type unreadError struct{ reason error }

func (u *unreadError) Error() string { return u.reason.Error() }

func (u *unreadError) Unwrap() error { return u.reason }

// unread is the error of a file the repository could not be read for.
func unread(cause error) error {
	return &unreadError{reason: fmt.Errorf("%w: %w", ErrUnread, cause)}
}

// update is one reading of a repository: through the caller's client, or,
// with none, from what a directory keeps.
//
// Every error of it that is no [unreadError] is the repository's doing.
type update struct {
	client *http.Client
	base   string
	dir    string
	when   time.Time
}

// target reads the file the repository publishes under a name, from its pin.
func (u *update) target(ctx context.Context, pinned []byte, name string) ([]byte, error) {
	root, err := u.root(ctx, pinned)
	if err != nil {
		return nil, err
	}

	// The roots before the last may have expired: they are held to what they
	// signed, the root after them.
	if root.Expired(u.when) {
		return nil, fmt.Errorf("the root %d: %w", root.Version, errExpired)
	}

	timestamp, err := u.timestamp(ctx, root)
	if err != nil {
		return nil, err
	}

	snapshot, err := u.snapshot(ctx, root, timestamp)
	if err != nil {
		return nil, err
	}

	file, err := u.find(ctx, root, snapshot, name)
	if err != nil {
		return nil, err
	}

	return u.content(ctx, root.Consistent, name, file)
}

// root follows the roots the repository published since the pin, to the
// last.
func (u *update) root(ctx context.Context, pinned []byte) (*wire.Root, error) {
	root, err := wire.ReadRoot(pinned)
	if err != nil {
		return nil, fmt.Errorf("the root pinned: %w", err)
	}

	for range maxRoots {
		next, err := u.next(ctx, root)
		if err != nil {
			return nil, err
		}

		if next == root {
			break
		}

		root = next
	}

	return root, nil
}

// next reads the root after one, and is that one when there is none after
// it. A root the directory keeps is read before the repository is asked for
// it. That is what holds the repository to what it published: once a root
// was read, the repository as it was before that root is one whose
// signatures no longer hold. And it is what a reading with no client stands
// on.
func (u *update) next(ctx context.Context, root *wire.Root) (*wire.Root, error) {
	name := fmt.Sprintf(rootsPattern, root.Version+1)

	if content, kept := u.kept(rootsName, name); kept {
		if next, err := root.Next(content); err == nil {
			return next, nil
		}
	}

	if u.client == nil {
		return root, nil
	}

	content, err := u.fetch(ctx, name, rootLimit)
	if errors.Is(err, errMissing) {
		return root, nil
	}

	if err != nil {
		return nil, err
	}

	next, err := root.Next(content)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}

	// A root is kept as soon as it verifies, whatever becomes of the
	// reading: the timestamp kept next is signed under it.
	if err = u.keep(content, rootsName, name); err != nil {
		return nil, err
	}

	return next, nil
}

// timestamp reads the timestamp that is current: the one the repository
// serves, when it is newer than the one kept, and the one kept otherwise.
func (u *update) timestamp(ctx context.Context, root *wire.Root) (*wire.Timestamp, error) {
	// One that has expired still says what the next may not go back on.
	current := u.keptTimestamp(root)

	if u.client != nil {
		content, served, err := u.servedTimestamp(ctx, root, current)
		if err != nil {
			return nil, err
		}

		if current == nil || served.Version > current.Version {
			if err = u.keep(content, metadataName, timestampName); err != nil {
				return nil, err
			}

			current = served
		}
	}

	switch {
	case current == nil:
		return nil, u.offline(timestampName)
	case current.Expired(u.when):
		return nil, fmt.Errorf("%s: %w", timestampName, errExpired)
	default:
		return current, nil
	}
}

// keptTimestamp is the timestamp the directory keeps, when it is signed as
// the root requires.
func (u *update) keptTimestamp(root *wire.Root) *wire.Timestamp {
	content, kept := u.kept(metadataName, timestampName)
	if !kept {
		return nil
	}

	read, err := wire.ReadTimestamp(content)
	if err != nil || root.Verify(wire.TimestampRole, &read.Signed) != nil {
		return nil
	}

	return read
}

// servedTimestamp reads the timestamp the repository serves, which may not
// go back on the one read before it.
func (u *update) servedTimestamp(
	ctx context.Context,
	root *wire.Root,
	before *wire.Timestamp,
) ([]byte, *wire.Timestamp, error) {
	content, err := u.fetch(ctx, timestampName, timestampLimit)
	if err != nil {
		return nil, nil, err
	}

	served, err := wire.ReadTimestamp(content)
	if err == nil {
		err = root.Verify(wire.TimestampRole, &served.Signed)
	}

	if err == nil && before != nil {
		err = served.After(before)
	}

	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", timestampName, err)
	}

	return content, served, nil
}

// snapshot reads the snapshot the timestamp names: the one kept when it is
// that one, and the repository's otherwise.
func (u *update) snapshot(ctx context.Context, root *wire.Root, timestamp *wire.Timestamp) (*wire.Snapshot, error) {
	named := timestamp.Snapshot

	// One that is not the one named still says what the next may not go
	// back on.
	held, before := u.keptSnapshot(root)
	if before != nil && u.current(named, held, before) == nil {
		return before, nil
	}

	limit := int64(snapshotLimit)
	if named.Length > 0 {
		limit = named.Length
	}

	name := u.versioned(root, named.Version, snapshotName)

	content, err := u.fetch(ctx, name, limit)
	if err != nil {
		return nil, err
	}

	served, err := wire.ReadSnapshot(content)
	if err == nil {
		err = root.Verify(wire.SnapshotRole, &served.Signed)
	}

	if err == nil && before != nil {
		err = served.After(before)
	}

	if err == nil {
		err = u.current(named, content, served)
	}

	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}

	if err = u.keep(content, metadataName, snapshotName); err != nil {
		return nil, err
	}

	return served, nil
}

// keptSnapshot is the snapshot the directory keeps, and its file, when it is
// signed as the root requires.
func (u *update) keptSnapshot(root *wire.Root) ([]byte, *wire.Snapshot) {
	content, kept := u.kept(metadataName, snapshotName)
	if !kept {
		return nil, nil
	}

	read, err := wire.ReadSnapshot(content)
	if err != nil || root.Verify(wire.SnapshotRole, &read.Signed) != nil {
		return nil, nil
	}

	return content, read
}

// current reports whether a snapshot is the one a timestamp names, and has
// not expired.
func (u *update) current(named wire.File, content []byte, read *wire.Snapshot) error {
	switch err := named.Check(content); {
	case err != nil:
		return err
	case read.Version != named.Version:
		return fmt.Errorf("%w: the snapshot %d, where %d is named", wire.ErrOrder, read.Version, named.Version)
	case read.Expired(u.when):
		return errExpired
	default:
		return nil
	}
}

// visit is a role to ask for a name.
type visit struct {
	role string
	// verify reports whether metadata is signed as the role that delegates
	// to this one requires.
	verify func(*wire.Signed) error
}

// find reads what the repository's targets, and the roles they delegate the
// name to, publish under it: the first to publish it, each role asked
// before those it delegates to, and those in the order it lists them.
func (u *update) find(ctx context.Context, root *wire.Root, snapshot *wire.Snapshot, name string) (wire.Target, error) {
	ask := []visit{{
		role:   wire.TargetsRole,
		verify: func(signed *wire.Signed) error { return root.Verify(wire.TargetsRole, signed) },
	}}

	asked := map[string]bool{}

	for len(ask) > 0 && len(asked) < maxRoles {
		next := ask[len(ask)-1]
		ask = ask[:len(ask)-1]

		// A role is asked once, by the first role to delegate the name to
		// it: roles that delegate to one another would be asked without end.
		if asked[next.role] {
			continue
		}

		asked[next.role] = true

		targets, err := u.targets(ctx, root, snapshot, next)
		if err != nil {
			return wire.Target{}, err
		}

		if file, published := targets.Files[name]; published {
			return file, nil
		}

		delegates, err := targets.Delegates(name)
		if err != nil {
			return wire.Target{}, &unreadError{reason: fmt.Errorf("%s: %w", next.role, err)}
		}

		// A role that ends the search ends it for the roles still to ask.
		if len(delegates) > 0 && delegates[len(delegates)-1].Terminating {
			ask = nil
		}

		for _, delegate := range slices.Backward(delegates) {
			ask = append(ask, visit{
				role:   delegate.Name,
				verify: func(signed *wire.Signed) error { return targets.Verify(delegate.Name, signed) },
			})
		}
	}

	return wire.Target{}, fmt.Errorf("%w: %q", errUnpublished, name)
}

// targets reads the targets metadata of a role, as the snapshot names it:
// the one kept when it is that one, and the repository's otherwise.
func (u *update) targets(
	ctx context.Context,
	root *wire.Root,
	snapshot *wire.Snapshot,
	asked visit,
) (*wire.Targets, error) {
	named, has := snapshot.File(asked.role)
	if !has {
		return nil, fmt.Errorf("%w: the snapshot names no metadata for the role %s", wire.ErrMetadata, asked.role)
	}

	read := func(content []byte) (*wire.Targets, error) {
		if err := named.Check(content); err != nil {
			return nil, err
		}

		targets, err := wire.ReadTargets(content)
		if err != nil {
			return nil, err
		}

		switch err = asked.verify(&targets.Signed); {
		case err != nil:
			return nil, err
		case targets.Version != named.Version:
			return nil, fmt.Errorf(
				"%w: the version %d, where %d is named",
				wire.ErrOrder,
				targets.Version,
				named.Version,
			)
		case targets.Expired(u.when):
			return nil, errExpired
		default:
			return targets, nil
		}
	}

	// The repository's own targets are kept under their name, and a role
	// they delegate to under one that no role's name can be mistaken for.
	under := targetsFile
	if asked.role != wire.TargetsRole {
		under = keptAs(asked.role) + ".json"
	}

	if content, kept := u.kept(metadataName, under); kept {
		if targets, err := read(content); err == nil {
			return targets, nil
		}
	}

	limit := int64(targetsLimit)
	if named.Length > 0 {
		limit = named.Length
	}

	name := u.versioned(root, named.Version, url.PathEscape(asked.role)+".json")

	content, err := u.fetch(ctx, name, limit)
	if err != nil {
		return nil, err
	}

	targets, err := read(content)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}

	if err = u.keep(content, metadataName, under); err != nil {
		return nil, err
	}

	return targets, nil
}

// content reads a file the targets name: the one kept when it is that one,
// and the repository's otherwise.
func (u *update) content(ctx context.Context, consistent bool, name string, file wire.Target) ([]byte, error) {
	under := keptAs(name)

	if content, kept := u.kept(targetsName, under); kept && file.Check(content) == nil {
		return content, nil
	}

	parts := strings.Split(name, "/")
	for index, part := range parts {
		parts[index] = url.PathEscape(part)
	}

	if hash := file.Hash(); consistent && hash != "" {
		parts[len(parts)-1] = hash + "." + parts[len(parts)-1]
	}

	served := targetsName + "/" + strings.Join(parts, "/")

	content, err := u.fetch(ctx, served, file.Length)
	if err != nil {
		return nil, err
	}

	if err = file.Check(content); err != nil {
		return nil, fmt.Errorf("%s: %w", served, err)
	}

	if err = u.keep(content, targetsName, under); err != nil {
		return nil, err
	}

	return content, nil
}

// versioned is the name the repository serves metadata under: with its
// version before it when the repository's snapshots are consistent.
func (*update) versioned(root *wire.Root, version int64, name string) string {
	if root.Consistent {
		return fmt.Sprintf("%d.%s", version, name)
	}

	return name
}

// keptAs is the name a file is kept under: one any system takes, whatever
// the repository names the file.
func keptAs(name string) string {
	sum := sha256.Sum256([]byte(name))

	return hex.EncodeToString(sum[:])
}

// kept reads a file the directory keeps. One that cannot be read is as if
// it were not kept.
func (u *update) kept(under, name string) ([]byte, bool) {
	content, err := xos.ReadFile(filepath.Join(u.dir, under, name))

	return content, err == nil
}

// keep has the directory keep a file, in place of the one it kept there.
func (u *update) keep(content []byte, under, name string) error {
	err := os.MkdirAll(filepath.Join(u.dir, under), directoryMode)
	if err == nil {
		err = filesystem.WriteFile(filepath.Join(u.dir, under, name), content, fileMode)
	}

	if err != nil {
		return &unreadError{reason: err}
	}

	return nil
}

// offline is the error for a file that was needed and that nothing may
// fetch.
func (u *update) offline(name string) error {
	return &unreadError{reason: fmt.Errorf("%w: %s%s was needed", ErrOffline, u.base, name)}
}

// fetch reads a file of the repository, of limit bytes at most. A file the
// repository does not have is [errMissing]; one that is longer is the
// repository's doing, and every other failure is none: [ErrUnread], as a
// file it does not have is too.
func (u *update) fetch(ctx context.Context, name string, limit int64) ([]byte, error) {
	if u.client == nil {
		return nil, u.offline(name)
	}

	address := u.base + name

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, http.NoBody)
	if err != nil {
		return nil, &unreadError{reason: err}
	}

	response, err := u.client.Do(request)
	if err != nil {
		return nil, unread(err)
	}

	defer func() { _ = response.Body.Close() }()

	switch {
	case response.StatusCode == http.StatusNotFound:
		return nil, unread(fmt.Errorf("%w: %s", errMissing, address))
	case response.StatusCode != http.StatusOK:
		return nil, &unreadError{reason: fmt.Errorf("%w: %s answers %s", ErrUnread, address, response.Status)}
	}

	// One byte more than the file may be tells a longer one from it.
	content, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, unread(err)
	}

	if int64(len(content)) > limit {
		return nil, fmt.Errorf("%s: %w: %d bytes", name, errLong, limit)
	}

	return content, nil
}
