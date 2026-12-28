package tuf_test

import (
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	wire "go.farcloser.world/trust/internal/tuf"
	builder "go.farcloser.world/trust/internal/tuf/tuftest"
	"go.farcloser.world/trust/tuf"
)

// TestTheMetadataOfEachRoleExpiresOnItsOwn: whatever the rest of the
// repository lasts, one role's metadata that expired a second before the
// time given refuses the file, and one that expires at that time does not.
func TestTheMetadataOfEachRoleExpiresOnItsOwn(t *testing.T) {
	t.Parallel()

	for _, role := range []string{wire.RootRole, wire.TimestampRole, wire.SnapshotRole, wire.TargetsRole, "holder"} {
		for _, expired := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, expired %t", role, expired), func(t *testing.T) {
				t.Parallel()

				at := noon()
				if expired {
					at = at.Add(-time.Second)
				}

				repository := shape(t, builder.Options{Expires: map[string]time.Time{role: at}})
				holder(repository)

				if expired {
					repository.refuses(t, delegated)
				} else {
					repository.wants(t, delegated, "the holder's")
				}
			})
		}
	}
}

// TestARootThatHasExpiredLeadsToTheNext: it is held to what it signed, the
// root after it, and only the last root to the time given.
func TestARootThatHasExpiredLeadsToTheNext(t *testing.T) {
	t.Parallel()

	repository := shape(t, builder.Options{Expires: map[string]time.Time{wire.RootRole: noon().Add(-time.Second)}})
	repository.Publish(wire.TargetsRole, published, []byte("published"))
	repository.refuses(t, published)

	// The second has expired as the first has.
	repository.Rotate()
	repository.refuses(t, published)

	repository.Expire(wire.RootRole, rootExpires())
	repository.Rotate()
	repository.wants(t, published, "published")
}

// twins are two repositories that did the same, each under keys of its own.
func twins(t *testing.T, options builder.Options) (repository, another *shaped) {
	t.Helper()

	repository, another = shape(t, options), shape(t, options)

	for _, each := range []*shaped{repository, another} {
		holder(each)
		each.Publish(wire.TargetsRole, published, []byte("published"))
		each.Rotate()
	}

	return repository, another
}

// TestWhatAnotherSignedIsRefused: the metadata of a repository that did the
// same, and so says the same at the same versions under other keys, served
// in the place of each file of the repository in turn, and of all of them.
func TestWhatAnotherSignedIsRefused(t *testing.T) {
	t.Parallel()

	for _, file := range []string{"2.root.json", "timestamp.json", "snapshot.json", "targets.json", "holder.json", ""} {
		t.Run(file, func(t *testing.T) {
			t.Parallel()

			repository, another := twins(t, builder.Options{Plain: true})

			another.wants(t, published, "published")
			another.wants(t, delegated, "the holder's")

			answer := http.HandlerFunc(another.ServeHTTP)
			if file != "" {
				content := another.served(t, "/"+file)
				answer = func(writer http.ResponseWriter, request *http.Request) {
					if strings.HasSuffix(request.URL.Path, "/"+file) {
						_, _ = writer.Write(content)

						return
					}

					repository.ServeHTTP(writer, request)
				}
			}

			repository.answer.Store(&answer)

			repository.refuses(t, delegated)

			// A name the repository's own targets publish is not read through
			// the role they delegate to.
			if file == "holder.json" {
				repository.wants(t, published, "published")
			} else {
				repository.refuses(t, published)
			}
		})
	}
}

// kept is the files a directory keeps, by their path under it, but for its
// lock.
func kept(t *testing.T, dir string) map[string][]byte {
	t.Helper()

	files := map[string][]byte{}

	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() || entry.Name() == "lock" {
			return err
		}

		under, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}

		files[under], err = os.ReadFile(path)

		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	return files
}

// TestWhatIsKeptOfAnotherRepositoryIsNotBelieved: every file the directory
// keeps, replaced in turn by the one another repository has kept there, is
// no refusal. With no client it is ErrOffline or the file all the same, and
// with one the file is read again. The other repository did the same under
// other keys, or says otherwise at the same versions, or is further along.
func TestWhatIsKeptOfAnotherRepositoryIsNotBelieved(t *testing.T) {
	t.Parallel()

	names := map[string]string{published: "published", delegated: "the holder's"}

	others := map[string]func(another *shaped){
		"did the same": func(*shaped) {},
		"says otherwise at the same versions": func(another *shaped) {
			*another = *shape(t, builder.Options{})
			another.Delegate(wire.TargetsRole, "holder", false, pattern)
			another.Publish(wire.TargetsRole, published, []byte("otherwise"))
			another.Publish(wire.TargetsRole, delegated, []byte("otherwise"))
			another.Rotate()
		},
		"is further along": func(another *shaped) {
			another.Publish(wire.TargetsRole, published, []byte("further"))
			another.Publish("holder", delegated, []byte("further"))
			another.Rotate()
		},
	}

	for name, change := range others {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			repository, another := twins(t, builder.Options{})
			change(another)

			dir, theirs := t.TempDir(), t.TempDir()

			for name := range names {
				if _, err := repository.read(t, name, dir, true); err != nil {
					t.Fatal(err)
				}

				if _, err := another.read(t, name, theirs, true); err != nil {
					t.Fatal(err)
				}
			}

			ours, replaced := kept(t, dir), 0

			for under, other := range kept(t, theirs) {
				as, both := ours[under]
				if !both {
					continue
				}

				replaced++

				if err := os.WriteFile(filepath.Join(dir, under), other, 0o600); err != nil {
					t.Fatal(err)
				}

				for name, content := range names {
					got, err := repository.read(t, name, dir, false)
					if refused(err) || err != nil && !errors.Is(err, tuf.ErrOffline) ||
						err == nil && string(got) != content {
						t.Errorf("%s, %q, no client: %q, %v, want the file or ErrOffline", under, name, got, err)
					}
				}

				for name, content := range names {
					if got, err := repository.read(t, name, dir, true); err != nil || string(got) != content {
						t.Errorf("%s, %q, a client: %q, %v, want the file", under, name, got, err)
					}
				}

				if err := os.WriteFile(filepath.Join(dir, under), as, 0o600); err != nil {
					t.Fatal(err)
				}
			}

			// A root, a timestamp, a snapshot, the repository's targets and
			// its two files at the least: the roles of the two differ in one.
			if replaced < 6 {
				t.Errorf("%d files replaced", replaced)
			}
		})
	}
}

// TestAFileThatIsNotKeptIsNotReadWithNoClient: an empty one no more than
// another, though the metadata kept says all there is to it.
func TestAFileThatIsNotKeptIsNotReadWithNoClient(t *testing.T) {
	t.Parallel()

	repository := shape(t, builder.Options{})
	repository.Publish(wire.TargetsRole, published, []byte("published"))
	repository.Publish(wire.TargetsRole, "empty", nil)

	dir := t.TempDir()

	if _, err := repository.read(t, published, dir, true); err != nil {
		t.Fatal(err)
	}

	if got, err := repository.read(
		t,
		"empty",
		dir,
		false,
	); !errors.Is(err, tuf.ErrOffline) || refused(err) ||
		got != nil {
		t.Errorf("%q, %v, want ErrOffline and no refusal", got, err)
	}

	if got, err := repository.read(t, "empty", dir, true); err != nil || got == nil || len(got) != 0 {
		t.Errorf("a client: %q, %v, want a file that is empty", got, err)
	}
}

// TestARootThatCannotBeReadIsNoVerdict: whether the repository published a
// root since is not known, and nothing is read under the roots before it.
func TestARootThatCannotBeReadIsNoVerdict(t *testing.T) {
	t.Parallel()

	repository := shape(t, builder.Options{})
	repository.Publish(wire.TargetsRole, published, []byte("published"))

	answer := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, "/2.root.json") {
			writer.WriteHeader(http.StatusBadGateway)

			return
		}

		repository.ServeHTTP(writer, request)
	})
	repository.answer.Store(&answer)

	got, err := repository.read(t, published, t.TempDir(), true)
	if err == nil || refused(err) || got != nil {
		t.Errorf("%q, %v, want an error that is no refusal and nothing", got, err)
	}
}
