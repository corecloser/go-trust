package conformance_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/secure-systems-lab/go-securesystemslib/cjson"
	sigstoretuf "github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/config"
	"github.com/theupdateframework/go-tuf/v2/metadata/fetcher"
	"github.com/theupdateframework/go-tuf/v2/metadata/updater"

	wire "go.farcloser.world/trust/internal/tuf"
	builder "go.farcloser.world/trust/internal/tuf/tuftest"
	"go.farcloser.world/trust/tuf"
)

// The repositories of these tests sign what expires at nightfall, and are
// read at midday.
func midday() time.Time { return time.Date(2001, time.January, 1, 12, 0, 0, 0, time.UTC) }

func nightfall() time.Time { return midday().Add(12 * time.Hour) }

// readHere reads a name of a repository with package tuf, from its pin.
func readHere(t *testing.T, server *httptest.Server, pin []byte, dir, name string) ([]byte, error) {
	t.Helper()

	pinned, err := tuf.ParseRepository(pin, server.URL)
	if err != nil {
		t.Fatal(err)
	}

	return pinned.Target(t.Context(), name, tuf.Source{Dir: dir, Client: server.Client()}, midday())
}

// readThere reads a name of a repository with go-tuf's updater, from its
// pin, into a directory that keeps nothing.
func readThere(t *testing.T, server *httptest.Server, pin []byte, name string) ([]byte, error) {
	t.Helper()

	return readThereInto(t, server, pin, t.TempDir(), name)
}

// readThereInto reads a name with go-tuf's updater, which keeps its metadata
// and its files in the directory.
func readThereInto(t *testing.T, server *httptest.Server, pin []byte, dir, name string) ([]byte, error) {
	t.Helper()

	settings, err := config.New(server.URL, pin)
	if err != nil {
		t.Fatal(err)
	}

	settings.LocalMetadataDir = filepath.Join(dir, "metadata")
	settings.LocalTargetsDir = filepath.Join(dir, "targets")
	settings.Fetcher = fetcher.NewDefaultFetcher().NewFetcherWithHTTPClient(server.Client())

	reader, err := updater.New(settings)
	if err != nil {
		return nil, err
	}

	reader.UnsafeSetRefTime(midday())

	if err = reader.Refresh(); err != nil {
		return nil, err
	}

	file, err := reader.GetTargetInfo(name)
	if err != nil {
		return nil, err
	}

	_, content, err := reader.DownloadTarget(file, "", "")

	return content, err
}

// agreed reads a name of a repository with package tuf and with go-tuf, and
// fails when one reads what the other does not. It returns what both read,
// and whether they read it.
func agreed(t *testing.T, server *httptest.Server, pin []byte, name string) ([]byte, bool) {
	t.Helper()

	here, err := readHere(t, server, pin, t.TempDir(), name)
	there, theirs := readThere(t, server, pin, name)

	if (err == nil) != (theirs == nil) || !bytes.Equal(here, there) {
		t.Errorf("%q: %d bytes and %v here, %d bytes and %v with go-tuf", name, len(here), err, len(there), theirs)
	}

	return here, err == nil && theirs == nil
}

// TestTheFormSignedIsTheOneGoTUFSigns: byte for byte, for what both take,
// and what one refuses the other refuses.
func TestTheFormSignedIsTheOneGoTUFSigns(t *testing.T) {
	t.Parallel()

	documents := []string{
		`{}`,
		`[]`,
		`null`,
		`true`,
		`false`,
		`""`,
		`"a"`,
		`0`,
		`-12`,
		`[[],{},[{}]]`,
		`9223372036854775807`,
		`-9223372036854775808`,
		` { "z" : [ 1 , { "y" : null , "x" : "\"\\\/\b\f\n\r\t\u0000\u001f\u007f\u2028<>&" } ] , "a" : true } `,
		`{"b":1,"a":2,"B":3,"":4,"aa":5,"é":6,"e\u0301":7,"\ud834\udd1e":8,"z":9,"\u0000":10,"a\"":11,"a\\":12}`,
		`"\u00e9 é \ud834\udd1e 𝄞"`,
		`{"signed":{"_type":"root","keys":{"k":{"keyval":{"public":"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"}}}}}`,
		// What neither takes: the form has integers alone.
		`1.5`,
		`1e3`,
		`1E3`,
		`-1.0`,
		`{"a":[1,2.5]}`,
	}

	for _, kind := range []builder.Kind{builder.Ed25519, builder.RSA} {
		repository := builder.New(t, nightfall(), builder.Options{Keys: kind, Sized: true})
		repository.Delegate(wire.TargetsRole, "a role", true, "delegated/*", "*.json")
		repository.Publish("a role", "delegated/file", []byte("published"))

		server := httptest.NewServer(repository)
		t.Cleanup(server.Close)

		for _, file := range []string{"1.root.json", "timestamp.json", "2.targets.json", "2.a role.json"} {
			response, err := server.Client().Get(server.URL + "/" + file) //nolint:noctx // a test's server
			if err != nil {
				t.Fatal(err)
			}

			var document struct {
				Signed json.RawMessage `json:"signed"`
			}

			err = json.NewDecoder(response.Body).Decode(&document)
			_ = response.Body.Close()

			if err != nil || response.StatusCode != http.StatusOK || len(document.Signed) == 0 {
				t.Fatalf("%s: %s, %v", file, response.Status, err)
			}

			documents = append(documents, string(document.Signed))
		}
	}

	for _, document := range documents {
		ours, err := wire.Canonical([]byte(document))
		theirs, theirErr := cjson.EncodeCanonical(json.RawMessage(document))

		if (err == nil) != (theirErr == nil) || !bytes.Equal(ours, theirs) {
			t.Errorf("%.60q:\n%q, %v here\n%q, %v with go-tuf", document, ours, err, theirs, theirErr)
		}
	}

	// What go-tuf takes and is refused here: a document that says a thing
	// twice, one that holds what is no text, a zero that two writers would
	// not write alike, and arrays one in another past thirty-two.
	deep := strings.Repeat("[", 33) + strings.Repeat("]", 33)

	for _, document := range []string{`{"a":1,"a":2}`, `{"a":{"b":1,"b":1}}`, "\"\xff\"", `"\ud800"`, `-0`, deep} {
		if ours, err := wire.Canonical([]byte(document)); err == nil {
			t.Errorf("%q: %q, want it refused", document, ours)
		}

		if _, err := cjson.EncodeCanonical(json.RawMessage(document)); err != nil {
			t.Errorf("%q: go-tuf refuses it too: %v", document, err)
		}
	}
}

// TestAnIntegerOfAnyLengthHasAFormSigned: its digits, where go-tuf has a
// form for those of sixty-four bits alone.
func TestAnIntegerOfAnyLengthHasAFormSigned(t *testing.T) {
	t.Parallel()

	for _, document := range []string{`9223372036854775808`, `-9223372036854775809`, `{"a":[123456789012345678901234567890]}`} {
		if ours, err := wire.Canonical([]byte(document)); err != nil || string(ours) != document {
			t.Errorf("%s: %q, %v", document, ours, err)
		}

		if theirs, err := cjson.EncodeCanonical(json.RawMessage(document)); err == nil {
			t.Errorf("%s: go-tuf takes it too: %q", document, theirs)
		}
	}
}

// TestARepositoryIsReadAsGoTUFReadsIt: of every kind of key, with and
// without consistent snapshots, its metadata named by version alone or by
// length and hash too: each name is read here as go-tuf's updater reads it,
// before and after every key of the repository changed.
func TestARepositoryIsReadAsGoTUFReadsIt(t *testing.T) {
	t.Parallel()

	shapes := []builder.Options{{Plain: true}, {Sized: true}}
	for _, keys := range kinds() {
		shapes = append(shapes, builder.Options{Keys: keys}, builder.Options{Keys: keys, Plain: true, Sized: true})
	}

	names := map[string]string{
		"trusted_root.json": wire.TargetsRole,
		"in/a/directory":    wire.TargetsRole,
		"delegated/file":    "a role",
	}

	for _, options := range shapes {
		t.Run(fmt.Sprintf("%+v", options), func(t *testing.T) {
			t.Parallel()

			repository := builder.New(t, nightfall(), options)
			repository.Delegate(wire.TargetsRole, "a role", false, "delegated/*")

			server := httptest.NewTLSServer(repository)
			t.Cleanup(server.Close)

			for _, round := range []string{"under the first keys", "under the next"} {
				for name, role := range names {
					repository.Publish(role, name, []byte(name+" "+round))
				}

				for name := range names {
					if read, both := agreed(
						t,
						server,
						repository.Root(),
						name,
					); !both ||
						string(read) != name+" "+round {
						t.Errorf("%q %s: %q, read by both %t", name, round, read, both)
					}
				}

				if _, both := agreed(t, server, repository.Root(), "not/published"); both {
					t.Errorf("a name that is not published, %s: read", round)
				}

				repository.Rotate()
			}
		})
	}
}

// keptThere tells whether go-tuf's updater can keep the metadata of a role.
// It names the file after the role, escaped as a part of a URL's path is,
// which leaves a colon: no file's name on Windows, where go-tuf reads
// nothing such a role publishes.
func keptThere(role string) bool {
	return runtime.GOOS != "windows" || !strings.Contains(role, ":")
}

// TestDelegationsAreFollowedAsGoTUFFollowsThem: each case of the roles a
// repository delegates to, whose names are read or refused here as its case
// says, is read or refused by go-tuf's updater alike, but for a role whose
// metadata go-tuf cannot keep: what it publishes is read here alone.
func TestDelegationsAreFollowedAsGoTUFFollowsThem(t *testing.T) {
	t.Parallel()

	for name, scenario := range builder.Scenarios() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			repository := builder.New(t, nightfall(), builder.Options{})
			scenario.Build(t, repository)

			server := httptest.NewTLSServer(repository)
			t.Cleanup(server.Close)

			for file, content := range scenario.Wants {
				// Each of the roles of any name publishes its own name.
				if name == "roles of any name" && !keptThere(content) {
					read, err := readHere(t, server, repository.Root(), t.TempDir(), file)
					_, theirs := readThere(t, server, repository.Root(), file)

					if err != nil || string(read) != content || theirs == nil {
						t.Errorf(
							"%q: %q and %v here, %v with go-tuf; want %q here alone",
							file,
							read,
							err,
							theirs,
							content,
						)
					}

					continue
				}

				if read, both := agreed(t, server, repository.Root(), file); !both || string(read) != content {
					t.Errorf("%q: %q, read by both %t, want %q", file, read, both, content)
				}
			}

			for _, name := range scenario.Refuses {
				if read, both := agreed(t, server, repository.Root(), name); both {
					t.Errorf("%q: %q, want it refused", name, read)
				}
			}
		})
	}
}

// TestADirectoryGoTUFFilledIsRead: what go-tuf's updater keeps, in the
// directories of the same names, is in the way of nothing: the files are
// read with a client, then with none.
func TestADirectoryGoTUFFilledIsRead(t *testing.T) {
	t.Parallel()

	repository := builder.New(t, nightfall(), builder.Options{})
	repository.Delegate(wire.TargetsRole, "a role", false, "delegated/*")
	repository.Publish(wire.TargetsRole, "trusted_root.json", []byte("published"))
	repository.Publish("a role", "delegated/file", []byte("delegated"))
	repository.Rotate()

	server := httptest.NewTLSServer(repository)
	t.Cleanup(server.Close)

	dir := t.TempDir()

	pinned, err := tuf.ParseRepository(repository.Root(), server.URL)
	if err != nil {
		t.Fatal(err)
	}

	for name, content := range map[string]string{"trusted_root.json": "published", "delegated/file": "delegated"} {
		if read, err := readThereInto(t, server, repository.Root(), dir, name); err != nil || string(read) != content {
			t.Fatalf("%q with go-tuf: %q, %v", name, read, err)
		}

		for _, client := range []*http.Client{server.Client(), nil} {
			read, err := pinned.Target(t.Context(), name, tuf.Source{Dir: dir, Client: client}, midday())
			if err != nil || string(read) != content {
				t.Errorf("%q, a client %t: %q, %v", name, client != nil, read, err)
			}
		}
	}
}

// written is a repository go-tuf writes: its targets, a role they delegate
// to, and keys of one kind.
type written struct {
	t    *testing.T
	kind builder.Kind

	lock      sync.Mutex
	keys      map[string]crypto.Signer
	root      *metadata.Metadata[metadata.RootType]
	roles     map[string]*metadata.Metadata[metadata.TargetsType]
	snapshot  *metadata.Metadata[metadata.SnapshotType]
	timestamp *metadata.Metadata[metadata.TimestampType]
	pin       []byte
	served    map[string][]byte
}

const theirDelegate = "a role"

func top() [4]string {
	return [...]string{metadata.ROOT, metadata.TARGETS, metadata.SNAPSHOT, metadata.TIMESTAMP}
}

func write(t *testing.T, kind builder.Kind) *written {
	t.Helper()

	repository := &written{
		t: t, kind: kind,
		keys: map[string]crypto.Signer{},
		root: metadata.Root(nightfall().AddDate(1, 0, 0)),
		roles: map[string]*metadata.Metadata[metadata.TargetsType]{
			metadata.TARGETS: metadata.Targets(nightfall()),
			theirDelegate:    metadata.Targets(nightfall()),
		},
		snapshot:  metadata.Snapshot(nightfall()),
		timestamp: metadata.Timestamp(nightfall()),
		served:    map[string][]byte{},
	}

	repository.root.Signed.ConsistentSnapshot = true

	for _, role := range top() {
		repository.keys[role] = repository.newKey()

		if err := repository.root.Signed.AddKey(repository.listed(role), role); err != nil {
			t.Fatal(err)
		}
	}

	repository.keys[theirDelegate] = repository.newKey()
	delegate := repository.listed(theirDelegate)

	id, err := delegate.ID()
	if err != nil {
		t.Fatal(err)
	}

	repository.role(metadata.TARGETS).Signed.Delegations = &metadata.Delegations{
		Keys: map[string]*metadata.Key{id: delegate},
		Roles: []metadata.DelegatedRole{{
			Name: theirDelegate, KeyIDs: []string{id}, Threshold: 1, Terminating: true, Paths: []string{"delegated/*"},
		}},
	}

	repository.publishRoot(nil)
	repository.pin = repository.served["1.root.json"]
	repository.issue()

	return repository
}

func (w *written) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	w.lock.Lock()
	content, published := w.served[strings.TrimPrefix(request.URL.Path, "/")]
	w.lock.Unlock()

	if !published || request.Method != http.MethodGet {
		http.NotFound(writer, request)

		return
	}

	_, _ = writer.Write(content)
}

// key is the key of a role the repository has.
func (w *written) key(role string) crypto.Signer {
	w.t.Helper()

	key := w.keys[role]
	if key == nil {
		w.t.Fatalf("no role %s", role)
	}

	return key
}

// role is a role of the repository that publishes.
func (w *written) role(name string) *metadata.Metadata[metadata.TargetsType] {
	w.t.Helper()

	role := w.roles[name]
	if role == nil {
		w.t.Fatalf("no role %s publishes", name)
	}

	return role
}

// The root of Sigstore's post-quantum staging repository is signed with an
// ML-DSA-44 key, by a signer that is neither go-tuf nor the kit of these
// tests.
func TestSigstoresPostQuantumRootIsRead(t *testing.T) {
	t.Parallel()

	published := sigstoretuf.StagingPQCRoot()

	theirs, err := metadata.Root().FromBytes(published)
	if err != nil {
		t.Fatal(err)
	}

	if err = theirs.VerifyDelegate(metadata.ROOT, theirs); err != nil {
		t.Fatalf("go-tuf does not read it: %v", err)
	}

	root, err := wire.ReadRoot(published)
	if err != nil {
		t.Fatal(err)
	}

	if root.Version != theirs.Signed.Version || !root.Expires.Equal(theirs.Signed.Expires) {
		t.Errorf("version %d that expires %s, and go-tuf reads version %d that expires %s",
			root.Version, root.Expires, theirs.Signed.Version, theirs.Signed.Expires)
	}
}

// kinds are the kinds of key both clients read.
func kinds() []builder.Kind {
	return []builder.Kind{
		builder.Ed25519, builder.P256, builder.P384, builder.RSA,
		builder.MLDSA44, builder.MLDSA65, builder.MLDSA87,
	}
}

func (w *written) newKey() crypto.Signer {
	w.t.Helper()

	var (
		key crypto.Signer
		err error
	)

	switch w.kind {
	case builder.Ed25519:
		_, key, err = ed25519.GenerateKey(nil)
	case builder.P256:
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case builder.P384:
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case builder.RSA:
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	case builder.MLDSA44:
		key, err = mldsa.GenerateKey(mldsa.MLDSA44())
	case builder.MLDSA65:
		key, err = mldsa.GenerateKey(mldsa.MLDSA65())
	case builder.MLDSA87:
		key, err = mldsa.GenerateKey(mldsa.MLDSA87())
	default:
		w.t.Fatalf("no kind of key %d", w.kind)
	}

	if err != nil {
		w.t.Fatal(err)
	}

	return key
}

// listed is the key of a role as go-tuf lists it.
func (w *written) listed(role string) *metadata.Key {
	w.t.Helper()

	key, err := metadata.KeyFromPublicKey(w.key(role).Public())
	if err != nil {
		w.t.Fatal(err)
	}

	return key
}

// signer signs as go-tuf verifies a key of its kind.
func (w *written) signer(key crypto.Signer) signature.Signer {
	w.t.Helper()

	var (
		signer signature.Signer
		err    error
	)

	switch key := key.(type) {
	case ed25519.PrivateKey:
		signer, err = signature.LoadED25519Signer(key)
	case *ecdsa.PrivateKey:
		hash := crypto.SHA256
		if key.Curve == elliptic.P384() {
			hash = crypto.SHA384
		}

		signer, err = signature.LoadECDSASigner(key, hash)
	case *rsa.PrivateKey:
		signer, err = signature.LoadRSAPSSSigner(key, crypto.SHA256, &rsa.PSSOptions{Hash: crypto.SHA256})
	case *mldsa.PrivateKey:
		signer, err = signature.LoadMLDSASigner(key)
	default:
		w.t.Fatalf("no signer for %T", key)
	}

	if err != nil {
		w.t.Fatal(err)
	}

	return signer
}

func (w *written) publish(role, name string, content []byte) {
	w.t.Helper()
	w.lock.Lock()
	defer w.lock.Unlock()

	file, err := metadata.TargetFile().FromBytes(name, content, "sha256")
	if err != nil {
		w.t.Fatal(err)
	}

	w.role(role).Signed.Targets[name] = file

	directory, base := "", name
	if at := strings.LastIndex(name, "/"); at >= 0 {
		directory, base = name[:at+1], name[at+1:]
	}

	w.served["targets/"+directory+hex.EncodeToString(file.Hashes["sha256"])+"."+base] = content

	w.issue()
}

// rotate publishes a new root, with a new key for each of the four roles.
func (w *written) rotate() {
	w.t.Helper()
	w.lock.Lock()
	defer w.lock.Unlock()

	before := w.key(metadata.ROOT)

	for _, role := range top() {
		id, err := w.listed(role).ID()
		if err != nil {
			w.t.Fatal(err)
		}

		if err = w.root.Signed.RevokeKey(id, role); err != nil {
			w.t.Fatal(err)
		}

		w.keys[role] = w.newKey()

		if err = w.root.Signed.AddKey(w.listed(role), role); err != nil {
			w.t.Fatal(err)
		}
	}

	w.root.Signed.Version++
	w.publishRoot(before)
	w.issue()
}

func (w *written) publishRoot(before crypto.Signer) {
	w.t.Helper()

	w.root.ClearSignatures()

	for _, key := range []crypto.Signer{before, w.key(metadata.ROOT)} {
		if key == nil {
			continue
		}

		if _, err := w.root.Sign(w.signer(key)); err != nil {
			w.t.Fatal(err)
		}
	}

	w.serve(fmt.Sprintf("%d.root.json", w.root.Signed.Version), w.root.ToBytes)
}

// issue signs every role's targets, a snapshot and a timestamp anew, each
// one version further.
func (w *written) issue() {
	w.t.Helper()

	for name, role := range w.roles {
		role.Signed.Version++
		role.ClearSignatures()

		if _, err := role.Sign(w.signer(w.key(name))); err != nil {
			w.t.Fatal(err)
		}

		w.serve(fmt.Sprintf("%d.%s.json", role.Signed.Version, name), role.ToBytes)
		w.snapshot.Signed.Meta[name+".json"] = metadata.MetaFile(role.Signed.Version)
	}

	w.snapshot.Signed.Version++
	w.snapshot.ClearSignatures()

	if _, err := w.snapshot.Sign(w.signer(w.key(metadata.SNAPSHOT))); err != nil {
		w.t.Fatal(err)
	}

	w.serve(fmt.Sprintf("%d.snapshot.json", w.snapshot.Signed.Version), w.snapshot.ToBytes)

	w.timestamp.Signed.Meta["snapshot.json"] = metadata.MetaFile(w.snapshot.Signed.Version)
	w.timestamp.Signed.Version++
	w.timestamp.ClearSignatures()

	if _, err := w.timestamp.Sign(w.signer(w.key(metadata.TIMESTAMP))); err != nil {
		w.t.Fatal(err)
	}

	w.serve("timestamp.json", w.timestamp.ToBytes)
}

func (w *written) serve(name string, encoded func(pretty bool) ([]byte, error)) {
	w.t.Helper()

	content, err := encoded(false)
	if err != nil {
		w.t.Fatal(err)
	}

	w.served[name] = content
}

// TestARepositoryGoTUFWritesIsRead: with keys of each kind, its targets and
// those of a role they delegate to, from its first root, before and after
// every key of its four roles changed; with a client, and with none once
// read.
func TestARepositoryGoTUFWritesIsRead(t *testing.T) {
	t.Parallel()

	names := map[string]string{"trusted_root.json": metadata.TARGETS, "delegated/file": theirDelegate}

	for _, kind := range kinds() {
		t.Run(fmt.Sprintf("keys of kind %d", kind), func(t *testing.T) {
			t.Parallel()

			repository := write(t, kind)

			server := httptest.NewTLSServer(repository)
			t.Cleanup(server.Close)

			dir := t.TempDir()

			for _, round := range []string{"under the first keys", "under the next"} {
				for name, role := range names {
					repository.publish(role, name, []byte(name+" "+round))
				}

				for name := range names {
					if read, both := agreed(t, server, repository.pin, name); !both || string(read) != name+" "+round {
						t.Errorf("%q %s: %q, read by both %t", name, round, read, both)
					}

					// Into a directory that kept the last round, then from it.
					read, err := readHere(t, server, repository.pin, dir, name)
					if err != nil || string(read) != name+" "+round {
						t.Errorf("%q %s, into what was kept: %q, %v", name, round, read, err)
					}

					pinned, err := tuf.ParseRepository(repository.pin, server.URL)
					if err != nil {
						t.Fatal(err)
					}

					read, err = pinned.Target(t.Context(), name, tuf.Source{Dir: dir}, midday())
					if err != nil || string(read) != name+" "+round {
						t.Errorf("%q %s, no client: %q, %v", name, round, read, err)
					}
				}

				repository.rotate()
			}
		})
	}
}
