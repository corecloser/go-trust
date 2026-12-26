package tuf_test

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	wire "go.farcloser.world/trust/internal/tuf"
	builder "go.farcloser.world/trust/internal/tuf/tuftest"
	"go.farcloser.world/trust/tuf"
)

// shaped is a repository of any shape behind a server: its keys of any
// kind, its roles delegating to others.
type shaped struct {
	*builder.Repository

	address string
	client  *http.Client
	asked   atomic.Int64
	// answer, when set, answers a request in the repository's place.
	answer atomic.Pointer[http.HandlerFunc]
}

func shape(t *testing.T, options builder.Options) *shaped {
	t.Helper()

	repository := &shaped{Repository: builder.New(t, expires(), options)}

	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		repository.asked.Add(1)

		if answer := repository.answer.Load(); answer != nil {
			(*answer)(writer, request)

			return
		}

		repository.ServeHTTP(writer, request)
	}))
	t.Cleanup(server.Close)

	repository.address, repository.client = server.URL, server.Client()

	return repository
}

// read reads a name at noon: with the repository's client, or with none.
func (s *shaped) read(t *testing.T, name, dir string, online bool) ([]byte, error) {
	t.Helper()

	pinned, err := tuf.ParseRepository(s.Root(), s.address)
	if err != nil {
		t.Fatal(err)
	}

	from := tuf.Source{Dir: dir}
	if online {
		from.Client = s.client
	}

	return pinned.Target(t.Context(), name, from, noon())
}

// wants reads a name into a directory that keeps nothing, then from what the
// directory keeps, with no request, and wants the content both times.
func (s *shaped) wants(t *testing.T, name, content string) {
	t.Helper()

	dir := t.TempDir()

	if got, err := s.read(t, name, dir, true); err != nil || string(got) != content {
		t.Errorf("%q: %q, %v, want %q", name, got, err, content)
	}

	asked := s.asked.Load()

	if got, err := s.read(t, name, dir, false); err != nil || string(got) != content {
		t.Errorf("%q, no client: %q, %v, want %q", name, got, err, content)
	}

	if now := s.asked.Load(); now != asked {
		t.Errorf("%q, no client: the server got %d requests", name, now-asked)
	}
}

// refuses reads a name into a directory that keeps nothing, and wants a
// refusal and no content.
func (s *shaped) refuses(t *testing.T, name string) {
	t.Helper()

	if got, err := s.read(t, name, t.TempDir(), true); !refused(err) || got != nil {
		t.Errorf("%q: %q, %v, want a refusal and nothing", name, got, err)
	}
}

// served is what the repository answers a request for a path with.
func (s *shaped) served(t *testing.T, path string) []byte {
	t.Helper()

	record := httptest.NewRecorder()
	s.ServeHTTP(record, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, http.NoBody))

	if record.Code != http.StatusOK {
		t.Fatalf("%s: %d", path, record.Code)
	}

	return record.Body.Bytes()
}

// instead answers the requests for a path with content, in the repository's
// place, and leaves the others to it.
func (s *shaped) instead(suffix string, content []byte) {
	handler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, suffix) {
			_, _ = writer.Write(content)

			return
		}

		s.ServeHTTP(writer, request)
	})

	s.answer.Store(&handler)
}

// TestARepositoryOfEveryShapeIsRead: whatever the kind of its keys, with and
// without consistent snapshots, its metadata named by version alone or by
// length and hash too. A name of its targets, one in a directory, one a URL
// does not take as it is and one a role is delegated: each is read, then
// read again once every key changed and something else is published there.
func TestARepositoryOfEveryShapeIsRead(t *testing.T) {
	t.Parallel()

	shapes := []builder.Options{{Plain: true}, {Sized: true}}
	for _, keys := range []builder.Kind{
		builder.Ed25519, builder.P256, builder.P384, builder.RSA,
		builder.MLDSA44, builder.MLDSA65, builder.MLDSA87,
	} {
		shapes = append(shapes, builder.Options{Keys: keys}, builder.Options{Keys: keys, Plain: true, Sized: true})
	}

	names := map[string]string{
		published:        wire.TargetsRole,
		"in/a/directory": wire.TargetsRole,
		"a name/no URL takes as it is: 100% ?#&+é.json": wire.TargetsRole,
		"delegated/file": "a role",
	}

	for _, options := range shapes {
		t.Run(fmt.Sprintf("%+v", options), func(t *testing.T) {
			t.Parallel()

			repository := shape(t, options)
			repository.Delegate(wire.TargetsRole, "a role", false, "delegated/*")

			dir := t.TempDir()

			for _, round := range []string{"under the first keys", "under the next"} {
				for name, role := range names {
					repository.Publish(role, name, []byte(name+" "+round))
				}

				for name := range names {
					if got, err := repository.read(t, name, dir, true); err != nil || string(got) != name+" "+round {
						t.Errorf("%q %s: %q, %v", name, round, got, err)
					}

					if got, err := repository.read(t, name, dir, false); err != nil || string(got) != name+" "+round {
						t.Errorf("%q %s, no client: %q, %v", name, round, got, err)
					}
				}

				repository.Rotate()
			}
		})
	}
}

// reordered is a metadata file with its two members the other way round:
// the same metadata under the same signatures, as long, and another file.
func reordered(t *testing.T, document []byte) []byte {
	t.Helper()

	var members map[string]jsontext.Value

	if err := json.Unmarshal(document, &members); err != nil {
		t.Fatal(err)
	}

	other := fmt.Sprintf(`{"signed":%s,"signatures":%s}`, members["signed"], members["signatures"])
	if len(other) != len(document) || other == string(document) {
		t.Fatalf("%d bytes reordered from %d", len(other), len(document))
	}

	return []byte(other)
}

// TestMetadataNamedByLengthAndHashIsHeldToThem: the same metadata, signed
// the same, in a file that is another or a longer one, is refused where the
// metadata above it names it by length and hash, and read where it names it
// by version alone.
func TestMetadataNamedByLengthAndHashIsHeldToThem(t *testing.T) {
	t.Parallel()

	for _, sized := range []bool{true, false} {
		for _, file := range []string{"snapshot.json", "targets.json", "holder.json"} {
			t.Run(fmt.Sprintf("%s, named by length and hash %t", file, sized), func(t *testing.T) {
				t.Parallel()

				repository := shape(t, builder.Options{Plain: true, Sized: sized})
				repository.Delegate(wire.TargetsRole, "holder", false, "delegated/*")
				repository.Publish("holder", "delegated/file", []byte("the holder's"))

				document := repository.served(t, "/"+file)

				for name, other := range map[string][]byte{
					"another file": reordered(t, document),
					"a longer one": append(slices.Clip(document), ' '),
				} {
					repository.instead(file, other)

					got, err := repository.read(t, "delegated/file", t.TempDir(), true)

					switch {
					case sized && (!refused(err) || got != nil):
						t.Errorf("%s: %q, %v, want a refusal and nothing", name, got, err)
					case !sized && (err != nil || string(got) != "the holder's"):
						t.Errorf("%s: %q, %v, want the file", name, got, err)
					}
				}
			})
		}
	}
}

// TestMetadataIsNoLongerThanItMayBe: where nothing above it names its
// length, each kind of metadata is read up to a length of its own, and
// refused one byte further.
func TestMetadataIsNoLongerThanItMayBe(t *testing.T) {
	t.Parallel()

	for file, limit := range map[string]int{
		"2.root.json": 512_000, "timestamp.json": 16_384, "snapshot.json": 2_000_000,
		"targets.json": 5_000_000, "holder.json": 5_000_000,
	} {
		t.Run(file, func(t *testing.T) {
			t.Parallel()

			repository := shape(t, builder.Options{Plain: true})
			repository.Delegate(wire.TargetsRole, "holder", false, "delegated/*")
			repository.Publish("holder", "delegated/file", []byte("the holder's"))
			repository.Rotate()

			document := repository.served(t, "/"+file)
			padded := func(length int) []byte {
				return append(bytes.Clone(document), bytes.Repeat([]byte(" "), length-len(document))...)
			}

			repository.instead(file, padded(limit))
			repository.wants(t, "delegated/file", "the holder's")

			repository.instead(file, padded(limit+1))
			repository.refuses(t, "delegated/file")
		})
	}
}

// TestASnapshotThatDropsARoleIsRefused: once a snapshot that names a role's
// metadata was kept, one that no longer does goes back on it. A reader that
// kept nothing cannot tell.
func TestASnapshotThatDropsARoleIsRefused(t *testing.T) {
	t.Parallel()

	repository := shape(t, builder.Options{})
	repository.Publish(wire.TargetsRole, published, []byte("published"))
	repository.Delegate(wire.TargetsRole, "holder", false, "delegated/*")

	dir := t.TempDir()

	if got, err := repository.read(t, published, dir, true); err != nil || string(got) != "published" {
		t.Fatalf("%q, %v", got, err)
	}

	repository.Drop("holder")

	if got, err := repository.read(t, published, dir, true); !refused(err) || got != nil {
		t.Errorf("a snapshot that no longer names a role: %q, %v, want a refusal and nothing", got, err)
	}

	repository.wants(t, published, "published")
}
