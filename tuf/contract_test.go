package tuf_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.farcloser.world/trust"
	"go.farcloser.world/trust/tuf"
	"go.farcloser.world/trust/tuf/tuftest"
)

const published = "trusted_root.json"

// The repositories of these tests sign what expires at the end of a day, and
// are read at its noon.
func noon() time.Time { return time.Date(2001, time.January, 1, 12, 0, 0, 0, time.UTC) }

func expires() time.Time { return noon().Add(12 * time.Hour) }

// A repository's roots last a year longer than the rest.
func rootExpires() time.Time { return expires().AddDate(1, 0, 0) }

// served is a repository behind a server, and the requests the server got.
type served struct {
	*tuftest.Repository

	address string
	client  *http.Client
	asked   atomic.Int64
	// answer, when set, answers a request in the repository's place.
	answer atomic.Pointer[http.HandlerFunc]
}

func serve(t *testing.T) *served {
	t.Helper()

	repository := &served{Repository: tuftest.New(t, expires())}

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

// instead answers the requests for a path in the repository's place, and
// leaves the others to it.
func (s *served) instead(suffix string, answer http.HandlerFunc) {
	handler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, suffix) {
			answer(writer, request)

			return
		}

		s.ServeHTTP(writer, request)
	})

	s.answer.Store(&handler)
}

func (s *served) pinned(t *testing.T) tuf.Repository {
	t.Helper()

	repository, err := tuf.ParseRepository(s.Root(), s.address)
	if err != nil {
		t.Fatal(err)
	}

	return repository
}

func (s *served) online(dir string) tuf.Source {
	return tuf.Source{Dir: dir, Client: s.client}
}

func refused(err error) bool { return errors.Is(err, trust.ErrRefused) }

// TestTheFilePublishedIsTheOneReturned: whole, and the one published last
// once another is published under its name.
func TestTheFilePublishedIsTheOneReturned(t *testing.T) {
	t.Parallel()

	repository := serve(t)
	pinned, from := repository.pinned(t), repository.online(t.TempDir())

	for _, content := range [][]byte{[]byte("the first"), {}, bytes.Repeat([]byte{0, 0xff}, 1<<16)} {
		repository.Publish(published, content)
		repository.Publish("in/a/directory", append([]byte("beside "), content...))

		got, err := pinned.Target(t.Context(), published, from, noon())
		if err != nil || !bytes.Equal(got, content) {
			t.Fatalf("%d bytes published: %d returned, %v", len(content), len(got), err)
		}

		got, err = pinned.Target(t.Context(), "in/a/directory", from, noon())
		if err != nil || !bytes.Equal(got, append([]byte("beside "), content...)) {
			t.Fatalf("in a directory, %d bytes published: %d returned, %v", len(content), len(got), err)
		}
	}
}

// TestWithNoClientWhatIsKeptAnswers: with no request, whatever the
// repository publishes meanwhile; and what was never read is ErrOffline, no
// refusal.
func TestWithNoClientWhatIsKeptAnswers(t *testing.T) {
	t.Parallel()

	repository := serve(t)
	repository.Publish(published, []byte("kept"))
	repository.Publish("never read", []byte("not kept"))

	pinned, dir := repository.pinned(t), t.TempDir()

	_, err := pinned.Target(t.Context(), published, tuf.Source{Dir: dir}, noon())
	if !errors.Is(err, tuf.ErrOffline) || refused(err) {
		t.Fatalf("nothing kept, and no client: %v, want ErrOffline and no refusal", err)
	}

	if _, err = pinned.Target(t.Context(), published, repository.online(dir), noon()); err != nil {
		t.Fatal(err)
	}

	repository.Publish(published, []byte("published since"))

	asked := repository.asked.Load()

	got, err := pinned.Target(t.Context(), published, tuf.Source{Dir: dir}, noon())
	if err != nil || string(got) != "kept" {
		t.Errorf("no client: %q, %v, want what was kept", got, err)
	}

	_, err = pinned.Target(t.Context(), "never read", tuf.Source{Dir: dir}, noon())
	if !errors.Is(err, tuf.ErrOffline) || refused(err) {
		t.Errorf("a file never read, and no client: %v, want ErrOffline and no refusal", err)
	}

	if now := repository.asked.Load(); now != asked {
		t.Errorf("no client, and the server got %d requests", now-asked)
	}

	// The repository did nothing: what is kept is too old to answer.
	for _, when := range []time.Time{expires().Add(time.Second), rootExpires().Add(time.Second)} {
		_, err = pinned.Target(t.Context(), published, tuf.Source{Dir: dir}, when)
		if !errors.Is(err, tuf.ErrOffline) || refused(err) {
			t.Errorf("no client, at %s: %v, want ErrOffline and no refusal", when, err)
		}
	}

	_, err = pinned.Target(t.Context(), "not published", tuf.Source{Dir: dir}, noon())
	if !refused(err) {
		t.Errorf("no client, and a name what is kept does not publish: %v, want a refusal", err)
	}
}

// TestARootPublishedSinceThePinIsFollowed: every key of the repository
// changed twice since the pin, and the pin still leads to what it publishes,
// with a client and, once read, with none.
func TestARootPublishedSinceThePinIsFollowed(t *testing.T) {
	t.Parallel()

	repository := serve(t)
	pinned, dir := repository.pinned(t), t.TempDir()

	repository.Publish(published, []byte("under the first keys"))

	if _, err := pinned.Target(t.Context(), published, repository.online(dir), noon()); err != nil {
		t.Fatal(err)
	}

	repository.Rotate()
	repository.Rotate()
	repository.Publish(published, []byte("under the third keys"))

	for _, from := range []tuf.Source{repository.online(dir), {Dir: dir}, repository.online(t.TempDir())} {
		got, err := pinned.Target(t.Context(), published, from, noon())
		if err != nil || string(got) != "under the third keys" {
			t.Errorf("client %t: %q, %v", from.Client != nil, got, err)
		}
	}
}

// TestWhatTheRepositoryDoesIsARefusal: each is the repository's doing, and
// none returns a file.
func TestWhatTheRepositoryDoesIsARefusal(t *testing.T) {
	t.Parallel()

	another := tuftest.New(t, expires())
	another.Publish(published, []byte("another's"))

	for name, misbehave := range map[string]func(t *testing.T, repository *served) (string, time.Time){
		"a file that is not the one named": func(_ *testing.T, repository *served) (string, time.Time) {
			repository.instead(published, func(writer http.ResponseWriter, _ *http.Request) {
				_, _ = writer.Write([]byte("not it"))
			})

			return published, noon()
		},
		"a file longer than the one named": func(_ *testing.T, repository *served) (string, time.Time) {
			repository.instead(published, func(writer http.ResponseWriter, _ *http.Request) {
				_, _ = writer.Write(bytes.Repeat([]byte("it"), 1<<10))
			})

			return published, noon()
		},
		"a name it does not publish": func(*testing.T, *served) (string, time.Time) {
			return "not published", noon()
		},
		"metadata that has expired": func(*testing.T, *served) (string, time.Time) {
			return published, expires().Add(time.Second)
		},
		"a root that has expired": func(*testing.T, *served) (string, time.Time) {
			return published, rootExpires().Add(time.Second)
		},
		"no time to hold it to": func(*testing.T, *served) (string, time.Time) {
			return published, time.Time{}
		},
		"a timestamp another signed": func(_ *testing.T, repository *served) (string, time.Time) {
			repository.instead("timestamp.json", another.ServeHTTP)

			return published, noon()
		},
		"a timestamp that is no metadata": func(_ *testing.T, repository *served) (string, time.Time) {
			repository.instead("timestamp.json", func(writer http.ResponseWriter, _ *http.Request) {
				_, _ = writer.Write([]byte("<html>"))
			})

			return published, noon()
		},
		"a timestamp with no end": func(_ *testing.T, repository *served) (string, time.Time) {
			repository.instead("timestamp.json", func(writer http.ResponseWriter, request *http.Request) {
				for request.Context().Err() == nil {
					if _, err := writer.Write(bytes.Repeat([]byte(" "), 1<<16)); err != nil {
						return
					}
				}
			})

			return published, noon()
		},
		"a root another signed": func(_ *testing.T, repository *served) (string, time.Time) {
			another.Rotate()
			repository.instead("2.root.json", another.ServeHTTP)

			return published, noon()
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			repository := serve(t)
			repository.Publish(published, []byte("what was published"))

			asked, at := misbehave(t, repository)

			got, err := repository.pinned(t).Target(t.Context(), asked, repository.online(t.TempDir()), at)
			if !refused(err) || got != nil {
				t.Errorf("%d bytes returned, %v: want a refusal and nothing", len(got), err)
			}
		})
	}
}

// TestARepositoryThatGoesBackIsRefused: what it served before, signed as it
// was, is refused once something newer was kept.
func TestARepositoryThatGoesBackIsRefused(t *testing.T) {
	t.Parallel()

	repository := serve(t)
	repository.Publish(published, []byte("the older"))

	var (
		lock  sync.Mutex
		older []byte
	)

	record := httptest.NewRecorder()
	repository.ServeHTTP(
		record,
		httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/timestamp.json", http.NoBody),
	)
	older = record.Body.Bytes()

	repository.Publish(published, []byte("the newer"))

	pinned, from := repository.pinned(t), repository.online(t.TempDir())

	if got, err := pinned.Target(t.Context(), published, from, noon()); err != nil || string(got) != "the newer" {
		t.Fatalf("%q, %v", got, err)
	}

	repository.instead("timestamp.json", func(writer http.ResponseWriter, _ *http.Request) {
		lock.Lock()
		defer lock.Unlock()

		_, _ = writer.Write(older)
	})

	if got, err := pinned.Target(t.Context(), published, from, noon()); !refused(err) || got != nil {
		t.Errorf("an older timestamp: %q, %v, want a refusal", got, err)
	}

	// A reader that kept nothing cannot tell: the older is all it was shown.
	got, err := pinned.Target(t.Context(), published, repository.online(t.TempDir()), noon())
	if err != nil || string(got) != "the older" {
		t.Errorf("an older timestamp, nothing kept: %q, %v", got, err)
	}
}

// TestARepositoryThatCannotBeReadIsNoRefusal: nothing is known of what it
// publishes, and the error says so by being no refusal, and ErrUnread when
// it is the repository that was not read.
func TestARepositoryThatCannotBeReadIsNoRefusal(t *testing.T) {
	t.Parallel()

	t.Run("a server that fails", func(t *testing.T) {
		t.Parallel()

		repository := serve(t)
		repository.Publish(published, []byte("what was published"))
		repository.instead("timestamp.json", func(writer http.ResponseWriter, _ *http.Request) {
			writer.WriteHeader(http.StatusBadGateway)
		})

		_, err := repository.pinned(t).Target(t.Context(), published, repository.online(t.TempDir()), noon())
		if !errors.Is(err, tuf.ErrUnread) || refused(err) || !strings.Contains(err.Error(), "502") {
			t.Errorf("%v: want ErrUnread, no refusal, and 502 said", err)
		}
	})

	t.Run("a file the server does not have", func(t *testing.T) {
		t.Parallel()

		repository := serve(t)
		repository.Publish(published, []byte("what was published"))
		repository.instead(published, http.NotFound)

		_, err := repository.pinned(t).Target(t.Context(), published, repository.online(t.TempDir()), noon())
		if !errors.Is(err, tuf.ErrUnread) || refused(err) {
			t.Errorf("%v: want ErrUnread, and no refusal", err)
		}
	})

	t.Run("a server that hangs up", func(t *testing.T) {
		t.Parallel()

		repository := serve(t)
		repository.Publish(published, []byte("what was published"))
		repository.instead("timestamp.json", func(http.ResponseWriter, *http.Request) {
			panic(http.ErrAbortHandler)
		})

		_, err := repository.pinned(t).Target(t.Context(), published, repository.online(t.TempDir()), noon())
		if !errors.Is(err, tuf.ErrUnread) || refused(err) {
			t.Errorf("%v: want ErrUnread, and no refusal", err)
		}
	})

	t.Run("a file cut short", func(t *testing.T) {
		t.Parallel()

		repository := serve(t)
		repository.Publish(published, []byte("what was published"))
		repository.instead("timestamp.json", func(writer http.ResponseWriter, _ *http.Request) {
			writer.Header().Set("Content-Length", "1000")
			_, _ = writer.Write([]byte(`{"signed":`))
			// What is written reaches the reader before the connection goes.
			_ = http.NewResponseController(writer).Flush()

			panic(http.ErrAbortHandler)
		})

		_, err := repository.pinned(t).Target(t.Context(), published, repository.online(t.TempDir()), noon())
		if !errors.Is(err, tuf.ErrUnread) || !errors.Is(err, io.ErrUnexpectedEOF) || refused(err) {
			t.Errorf("%v: want ErrUnread over an unexpected end, and no refusal", err)
		}
	})

	t.Run("a call cancelled as the server answers", func(t *testing.T) {
		t.Parallel()

		repository := serve(t)
		repository.Publish(published, []byte("what was published"))

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		repository.instead("timestamp.json", func(_ http.ResponseWriter, request *http.Request) {
			cancel()
			<-request.Context().Done()
		})

		_, err := repository.pinned(t).Target(ctx, published, repository.online(t.TempDir()), noon())
		if !errors.Is(err, tuf.ErrUnread) || !errors.Is(err, context.Canceled) || refused(err) {
			t.Errorf("%v: want ErrUnread over the context's error, and no refusal", err)
		}
	})

	t.Run("a call that was cancelled", func(t *testing.T) {
		t.Parallel()

		repository := serve(t)
		repository.Publish(published, []byte("what was published"))

		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		_, err := repository.pinned(t).Target(ctx, published, repository.online(t.TempDir()), noon())
		if !errors.Is(err, context.Canceled) || refused(err) {
			t.Errorf("%v: want the context's error, and no refusal", err)
		}
	})

	t.Run("no directory", func(t *testing.T) {
		t.Parallel()

		repository := serve(t)

		_, err := repository.pinned(t).Target(t.Context(), published, tuf.Source{Client: repository.client}, noon())
		if err == nil || refused(err) || repository.asked.Load() != 0 {
			t.Errorf("%v, %d requests: want an error that is no refusal, and no request",
				err, repository.asked.Load())
		}
	})
}

// TestWhatIsNotTheRepositoryUnreadIsNotErrUnread: a directory that cannot be
// used, nothing to read the repository with, and what the repository did
// itself, are each another error.
func TestWhatIsNotTheRepositoryUnreadIsNotErrUnread(t *testing.T) {
	t.Parallel()

	t.Run("a directory that is a file", func(t *testing.T) {
		t.Parallel()

		repository := serve(t)
		repository.Publish(published, []byte("what was published"))

		file := filepath.Join(t.TempDir(), "a file")
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}

		_, err := repository.pinned(t).Target(t.Context(), published, repository.online(file), noon())
		if err == nil || errors.Is(err, tuf.ErrUnread) || refused(err) || repository.asked.Load() != 0 {
			t.Errorf("%v, %d requests: want an error that is neither ErrUnread nor a refusal, and no request",
				err, repository.asked.Load())
		}
	})

	t.Run("a directory that cannot keep what was read", func(t *testing.T) {
		t.Parallel()

		repository := serve(t)
		repository.Publish(published, []byte("what was published"))

		pinned, dir := repository.pinned(t), t.TempDir()

		if _, err := pinned.Target(t.Context(), published, repository.online(dir), noon()); err != nil {
			t.Fatal(err)
		}

		// A file where each directory was: nothing is kept under it any more.
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}

		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}

			path := filepath.Join(dir, entry.Name())
			if err = os.RemoveAll(path); err == nil {
				err = os.WriteFile(path, nil, 0o600)
			}

			if err != nil {
				t.Fatal(err)
			}
		}

		asked := repository.asked.Load()

		_, err = pinned.Target(t.Context(), published, repository.online(dir), noon())
		if err == nil || errors.Is(err, tuf.ErrUnread) || refused(err) || repository.asked.Load() == asked {
			t.Errorf(
				"%v, %d requests: want an error that is neither ErrUnread nor a refusal, once the repository answered",
				err,
				repository.asked.Load()-asked,
			)
		}
	})

	t.Run("no client", func(t *testing.T) {
		t.Parallel()

		repository := serve(t)

		_, err := repository.pinned(t).Target(t.Context(), published, tuf.Source{Dir: t.TempDir()}, noon())
		if !errors.Is(err, tuf.ErrOffline) || errors.Is(err, tuf.ErrUnread) {
			t.Errorf("%v: want ErrOffline, and not ErrUnread", err)
		}
	})

	t.Run("a refusal", func(t *testing.T) {
		t.Parallel()

		repository := serve(t)
		repository.Publish(published, []byte("what was published"))
		repository.instead("timestamp.json", func(writer http.ResponseWriter, _ *http.Request) {
			_, _ = writer.Write([]byte(`{"signed":{"_type":"timestamp"},"signatures":[]}`))
		})

		_, err := repository.pinned(t).Target(t.Context(), published, repository.online(t.TempDir()), noon())
		if !refused(err) || errors.Is(err, tuf.ErrUnread) {
			t.Errorf("%v: want a refusal, and not ErrUnread", err)
		}
	})
}

// TestAPinIsCheckedWhereItIsWritten: what is no root, and what is no https
// URL, is refused before anything is fetched.
func TestAPinIsCheckedWhereItIsWritten(t *testing.T) {
	t.Parallel()

	root := tuftest.New(t, expires()).Root()

	for name, pin := range map[string]struct {
		root    []byte
		address string
	}{
		"no root":            {nil, "https://tuf.example.org"},
		"a root that is not": {[]byte(`{"signed":{"_type":"root"}}`), "https://tuf.example.org"},
		"a root cut short":   {root[:len(root)/2], "https://tuf.example.org"},
		"a root altered":     {bytes.Replace(root, []byte(`"version":1`), []byte(`"version":2`), 1), "https://tuf.example.org"},
		"in clear":           {root, "http://tuf.example.org"},
		"no scheme":          {root, "tuf.example.org"},
		"no host":            {root, "https:///repository"},
		"a password":         {root, "https://user:password@tuf.example.org"},
		"a query":            {root, "https://tuf.example.org/?version=1"},
		"a fragment":         {root, "https://tuf.example.org/#root"},
		"no URL":             {root, "https://tuf.example.org/%zz"},
		"nothing":            {root, ""},
	} {
		if _, err := tuf.ParseRepository(pin.root, pin.address); err == nil {
			t.Errorf("%s: read as a pin", name)
		}
	}

	for _, address := range []string{"https://tuf.example.org", "https://tuf.example.org/", "https://tuf.example.org:8443/a/b"} {
		if _, err := tuf.ParseRepository(root, address); err != nil {
			t.Errorf("%s: %v", address, err)
		}
	}
}

// TestNoRepositoryHasPublishedNothing: the zero value is refused, and asks
// nothing of anyone.
func TestNoRepositoryHasPublishedNothing(t *testing.T) {
	t.Parallel()

	got, err := tuf.Repository{}.Target(t.Context(), published, tuf.Source{Dir: t.TempDir()}, noon())
	if !refused(err) || got != nil {
		t.Errorf("%q, %v: want a refusal", got, err)
	}
}

// TestARepositoryUnderAPathIsReadThere: its metadata and its files are
// under the path the pin gives, with or without the slash that ends it.
func TestARepositoryUnderAPathIsReadThere(t *testing.T) {
	t.Parallel()

	repository := tuftest.New(t, expires())
	repository.Publish(published, []byte("under a path"))

	mux := http.NewServeMux()
	mux.Handle("/a/repository/", http.StripPrefix("/a/repository", repository))

	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)

	for _, address := range []string{server.URL + "/a/repository", server.URL + "/a/repository/"} {
		pinned, err := tuf.ParseRepository(repository.Root(), address)
		if err != nil {
			t.Fatal(err)
		}

		got, err := pinned.Target(t.Context(), published, tuf.Source{Dir: t.TempDir(), Client: server.Client()}, noon())
		if err != nil || string(got) != "under a path" {
			t.Errorf("%s: %q, %v", address, got, err)
		}
	}
}

// TestCallsThatShareADirectoryGoOneAtATime: each returns the file, and the
// directory answers with no client afterwards.
func TestCallsThatShareADirectoryGoOneAtATime(t *testing.T) {
	t.Parallel()

	repository := serve(t)
	repository.Publish(published, []byte("read by several"))

	pinned, dir := repository.pinned(t), t.TempDir()

	var readers sync.WaitGroup

	for range 8 {
		readers.Go(func() {
			got, err := pinned.Target(t.Context(), published, repository.online(dir), noon())
			if err != nil || string(got) != "read by several" {
				t.Errorf("%q, %v", got, err)
			}
		})
	}

	readers.Wait()

	if got, err := pinned.Target(t.Context(), published, tuf.Source{Dir: dir}, noon()); err != nil ||
		string(got) != "read by several" {
		t.Errorf("no client, after several: %q, %v", got, err)
	}
}

// replay answers every request as the repository answered it the first
// time, and has nothing else.
func (s *served) replay() (again func()) {
	var (
		lock     sync.Mutex
		answered = map[string][]byte{}
	)

	record := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		recorder := httptest.NewRecorder()
		s.ServeHTTP(recorder, request)

		if recorder.Code == http.StatusOK {
			lock.Lock()
			answered[request.URL.Path] = recorder.Body.Bytes()
			lock.Unlock()
		}

		writer.WriteHeader(recorder.Code)
		_, _ = writer.Write(recorder.Body.Bytes())
	})

	s.answer.Store(&record)

	return func() {
		replayed := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			lock.Lock()
			content, had := answered[request.URL.Path]
			lock.Unlock()

			if !had {
				http.NotFound(writer, request)

				return
			}

			_, _ = writer.Write(content)
		})

		s.answer.Store(&replayed)
	}
}

// TestARepositoryThatGoesBackBehindARootIsRefused: once a root was read,
// the repository as it was before that root is refused, every signature of
// it good under the pin; and what was kept still answers.
func TestARepositoryThatGoesBackBehindARootIsRefused(t *testing.T) {
	t.Parallel()

	repository := serve(t)
	pinned, dir := repository.pinned(t), t.TempDir()

	repository.Publish(published, []byte("the older"))

	again := repository.replay()

	if got, err := pinned.Target(t.Context(), published, repository.online(dir), noon()); err != nil ||
		string(got) != "the older" {
		t.Fatalf("%q, %v", got, err)
	}

	repository.answer.Store(nil)
	repository.Rotate()
	repository.Publish(published, []byte("the newer"))

	if got, err := pinned.Target(t.Context(), published, repository.online(dir), noon()); err != nil ||
		string(got) != "the newer" {
		t.Fatalf("%q, %v", got, err)
	}

	again()

	if got, err := pinned.Target(t.Context(), published, repository.online(dir), noon()); !refused(err) || got != nil {
		t.Errorf("the repository as it was before its second root: %q, %v, want a refusal", got, err)
	}

	if got, err := pinned.Target(t.Context(), published, tuf.Source{Dir: dir}, noon()); err != nil ||
		string(got) != "the newer" {
		t.Errorf("no client, afterwards: %q, %v, want what was kept", got, err)
	}
}

// TestAnUpdateThatFailsLeavesNoRefusalBehind: read part of the way, once
// every key changed, the repository did nothing wrong, and the next call
// with no client says so; nor does it answer with what the new root
// replaced.
func TestAnUpdateThatFailsLeavesNoRefusalBehind(t *testing.T) {
	t.Parallel()

	for _, fails := range []string{"timestamp.json", "snapshot.json", "targets.json"} {
		t.Run(fails, func(t *testing.T) {
			t.Parallel()

			repository := serve(t)
			pinned, dir := repository.pinned(t), t.TempDir()

			repository.Publish(published, []byte("under the first keys"))

			if _, err := pinned.Target(t.Context(), published, repository.online(dir), noon()); err != nil {
				t.Fatal(err)
			}

			repository.Rotate()
			repository.Publish(published, []byte("under the second keys"))
			repository.instead(fails, func(writer http.ResponseWriter, _ *http.Request) {
				writer.WriteHeader(http.StatusBadGateway)
			})

			if _, err := pinned.Target(
				t.Context(),
				published,
				repository.online(dir),
				noon(),
			); err == nil ||
				refused(err) {
				t.Fatalf("a server that fails at %s: %v, want an error that is no refusal", fails, err)
			}

			got, err := pinned.Target(t.Context(), published, tuf.Source{Dir: dir}, noon())
			if !errors.Is(err, tuf.ErrOffline) || refused(err) || got != nil {
				t.Errorf("no client, afterwards: %q, %v, want ErrOffline and no refusal", got, err)
			}

			repository.answer.Store(nil)

			got, err = pinned.Target(t.Context(), published, repository.online(dir), noon())
			if err != nil || string(got) != "under the second keys" {
				t.Errorf("a client, once the server answers: %q, %v", got, err)
			}
		})
	}
}

// TestWhatIsKeptIsNotBelievedForBeingThere: every file of the directory,
// replaced in turn by something else, is no refusal: with no client it is
// ErrOffline or the file all the same, and with one the file is read again.
func TestWhatIsKeptIsNotBelievedForBeingThere(t *testing.T) {
	t.Parallel()

	repository := serve(t)
	repository.Publish(published, []byte("under the first keys"))

	pinned, dir := repository.pinned(t), t.TempDir()

	if _, err := pinned.Target(t.Context(), published, repository.online(dir), noon()); err != nil {
		t.Fatal(err)
	}

	repository.Rotate()
	repository.Publish(published, []byte("what was published"))

	if _, err := pinned.Target(t.Context(), published, repository.online(dir), noon()); err != nil {
		t.Fatal(err)
	}

	var kept []string

	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && entry.Type().IsRegular() {
			kept = append(kept, path)
		}

		return err
	})
	if err != nil || len(kept) < 5 {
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

			got, err := pinned.Target(t.Context(), published, tuf.Source{Dir: dir}, noon())
			if refused(err) || err != nil && !errors.Is(err, tuf.ErrOffline) ||
				err == nil && string(got) != "what was published" {
				t.Errorf("%s %s, no client: %q, %v, want the file or ErrOffline", filepath.Base(path), name, got, err)
			}

			got, err = pinned.Target(t.Context(), published, repository.online(dir), noon())
			if err != nil || string(got) != "what was published" {
				t.Errorf("%s %s, a client: %q, %v, want the file", filepath.Base(path), name, got, err)
			}

			if err = os.WriteFile(path, as, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// TestACallWaitsForADirectoryNoLongerThanItsContext: behind a call that
// holds the directory, one whose context ends returns the context's error.
func TestACallWaitsForADirectoryNoLongerThanItsContext(t *testing.T) {
	t.Parallel()

	repository := serve(t)
	repository.Publish(published, []byte("what was published"))

	pinned, dir := repository.pinned(t), t.TempDir()
	asked, release := make(chan struct{}), make(chan struct{})

	var once sync.Once

	repository.instead("timestamp.json", func(writer http.ResponseWriter, request *http.Request) {
		once.Do(func() { close(asked) })
		<-release
		repository.ServeHTTP(writer, request)
	})

	var holder sync.WaitGroup

	holder.Go(func() {
		if _, err := pinned.Target(t.Context(), published, repository.online(dir), noon()); err != nil {
			t.Errorf("the call that held the directory: %v", err)
		}
	})

	<-asked

	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()

	started := time.Now()

	_, err := pinned.Target(ctx, published, tuf.Source{Dir: dir}, noon())
	if !errors.Is(err, context.DeadlineExceeded) || refused(err) {
		t.Errorf("behind a call that holds the directory: %v, want the context's error", err)
	}

	if waited := time.Since(started); waited > 5*time.Second {
		t.Errorf("waited %s for a directory, with a deadline of 100ms", waited)
	}

	close(release)
	holder.Wait()
}
