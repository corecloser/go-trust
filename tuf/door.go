package tuf

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/trustedmetadata"
	"go.farcloser.world/filesystem"
	"go.farcloser.world/xos"
)

// maxRoots is how many roots past the pin are read from a directory: as many
// as the updater follows.
const maxRoots = 256

var errUnread = errors.New("the repository could not be read")

// unreadError is a file the door could not read, which says nothing of the
// repository.
type unreadError struct{ reason error }

func (u *unreadError) Error() string { return u.reason.Error() }

func (u *unreadError) Unwrap() error { return u.reason }

// door is how an update reads its repository: through the caller's client,
// or, with none, from what a directory keeps.
//
// The door keeps every root the repository published since the pin, and
// serves a root it keeps before it asks for it. That is what holds the
// repository to what it published: an update that was shown a root is not
// one that can be shown its repository as it was before that root. And it is
// what an update with no client stands on: the same update, signature for
// signature, served the roots kept and the timestamp the updater kept, which
// finds the rest where the updater looks first.
type door struct {
	//nolint:containedctx // the updater's interface takes none, and a door outlives no call.
	ctx    context.Context
	client *http.Client
	base   string
	// roots is where the roots are kept, and timestamp the file the updater
	// keeps the timestamp in.
	roots, timestamp string
	// chain is the pin and every root verified from it, and known those
	// roots as they were served, by the name of their file.
	chain *trustedmetadata.TrustedMetadata
	known map[string][]byte
}

// open makes the door of a call, with the roots its directory keeps: those
// that verify from the pin, one after the other. A root that does not, and
// every root after it, is as if it were not kept.
func open(ctx context.Context, pinned Repository, from Source) (*door, error) {
	chain, err := trustedmetadata.New(pinned.root)
	if err != nil {
		return nil, fmt.Errorf("tuf: %w", err)
	}

	through := &door{
		ctx: ctx, client: from.Client, base: pinned.base,
		roots:     filepath.Join(from.Dir, rootsName),
		timestamp: filepath.Join(from.Dir, metadataName, timestampName),
		chain:     chain,
		known:     map[string][]byte{},
	}

	for range maxRoots {
		name := through.next()

		content, verified := through.verified(name)
		if !verified {
			break
		}

		through.known[name] = content
	}

	return through, nil
}

// DownloadFile reads a file of the repository, of limit bytes at most. The
// updater tells a file the repository does not have, which ends its search
// for a newer root, from a failure, by the type of the error.
func (d *door) DownloadFile(address string, limit int64, _ time.Duration) ([]byte, error) {
	name, root := d.root(address)

	if content, kept := d.known[name]; root && kept {
		return content, nil
	}

	if d.client == nil {
		return d.kept(address, root)
	}

	content, err := d.get(address, limit)
	if err != nil || !root || name != d.next() {
		return content, err
	}

	// A root is kept as soon as it verifies, whatever becomes of the update:
	// the timestamp the updater keeps next is signed under it.
	if _, err = d.chain.UpdateRoot(content); err != nil {
		// The updater refuses it in its turn, and words why.
		return content, nil //nolint:nilerr // not the door's to refuse
	}

	if err = os.MkdirAll(d.roots, directoryMode); err == nil {
		err = filesystem.WriteFile(filepath.Join(d.roots, name), content, fileMode)
	}

	if err != nil {
		return nil, &unreadError{reason: err}
	}

	d.known[name] = content

	return content, nil
}

// next is the name of the file of the root after the last one verified.
func (d *door) next() string {
	return fmt.Sprintf(rootsPattern, d.chain.Root.Signed.Version+1)
}

// verified reads the root the directory keeps under a name, and reports
// whether there is one and it is the root after the last one verified.
func (d *door) verified(name string) ([]byte, bool) {
	content, err := xos.ReadFile(filepath.Join(d.roots, name))
	if err != nil {
		return nil, false
	}

	_, err = d.chain.UpdateRoot(content)

	return content, err == nil
}

// get reads a file through the client.
func (d *door) get(address string, limit int64) ([]byte, error) {
	request, err := http.NewRequestWithContext(d.ctx, http.MethodGet, address, http.NoBody)
	if err != nil {
		return nil, &unreadError{reason: err}
	}

	response, err := d.client.Do(request)
	if err != nil {
		return nil, &unreadError{reason: err}
	}

	defer func() { _ = response.Body.Close() }()

	switch {
	case response.StatusCode == http.StatusNotFound:
		return nil, &metadata.ErrDownloadHTTP{StatusCode: response.StatusCode, URL: address}
	case response.StatusCode != http.StatusOK:
		return nil, &unreadError{reason: fmt.Errorf("%w: %s answers %s", errUnread, address, response.Status)}
	}

	content, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, &unreadError{reason: err}
	}

	if int64(len(content)) > limit {
		return nil, &metadata.ErrDownloadLengthMismatch{
			Msg: fmt.Sprintf("%s is longer than the %d bytes it may be", address, limit),
		}
	}

	return content, nil
}

// root reports whether an address is a root's, and its file's name.
func (d *door) root(address string) (string, bool) {
	name, under := strings.CutPrefix(address, d.base)

	var version int

	if _, err := fmt.Sscanf(name, rootsPattern, &version); !under || err != nil ||
		name != fmt.Sprintf(rootsPattern, version) {
		return "", false
	}

	return name, true
}

// kept answers with no client: there is no root after the ones kept, the
// timestamp is the one the updater kept, and nothing else is to be had.
func (d *door) kept(address string, root bool) ([]byte, error) {
	switch {
	case root:
		return nil, &metadata.ErrDownloadHTTP{StatusCode: http.StatusNotFound, URL: address}
	case address != d.base+timestampName:
		return nil, &unreadError{reason: fmt.Errorf("%w: %s was needed", ErrOffline, address)}
	}

	content, err := xos.ReadFile(d.timestamp)

	switch {
	case err == nil:
		return content, nil
	case errors.Is(err, fs.ErrNotExist):
		return nil, &unreadError{reason: fmt.Errorf("%w: %s was needed", ErrOffline, address)}
	default:
		return nil, &unreadError{reason: err}
	}
}
