// Package tuftest writes TUF metadata for tests: keys of the kinds a
// repository signs with, a document signed by any of them, and a repository
// that publishes, delegates and changes its keys.
package tuftest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	wire "go.farcloser.world/trust/internal/tuf"
)

// Kind is a kind of key.
type Kind int

// The kinds of key a repository signs with.
const (
	Ed25519 Kind = iota
	P256
	P384
	RSA
	MLDSA44
	MLDSA65
	MLDSA87
)

const (
	rsaBits = 2048
	// Expires is how metadata writes a time.
	Expires = "2006-01-02T15:04:05Z"
	// Specification is the version of the specification the metadata is of.
	Specification = "1.0.31"

	keysMember  = "keys"
	rolesMember = "roles"
)

// Key is a key that signs.
type Key struct {
	// ID is what metadata lists the key under.
	ID string
	// Listed is the key as metadata lists it.
	Listed map[string]any

	sign func(payload []byte) ([]byte, error)
}

// NewKey makes a key no other has.
func NewKey(tb testing.TB, kind Kind) *Key {
	tb.Helper()

	var (
		key = &Key{}
		err error
	)

	switch kind {
	case Ed25519:
		var (
			public  ed25519.PublicKey
			private ed25519.PrivateKey
		)

		public, private, err = ed25519.GenerateKey(nil)
		key.Listed = listed("ed25519", "ed25519", hex.EncodeToString(public))
		key.sign = func(payload []byte) ([]byte, error) { return ed25519.Sign(private, payload), nil }
	case P256, P384:
		var private *ecdsa.PrivateKey

		curve, scheme, hash := elliptic.P256(), "ecdsa-sha2-nistp256", crypto.SHA256
		if kind == P384 {
			curve, scheme, hash = elliptic.P384(), "ecdsa-sha2-nistp384", crypto.SHA384
		}

		if private, err = ecdsa.GenerateKey(curve, rand.Reader); err == nil {
			key.Listed = listed("ecdsa", scheme, encoded(tb, &private.PublicKey))
			key.sign = func(payload []byte) ([]byte, error) {
				return ecdsa.SignASN1(rand.Reader, private, digest(hash, payload))
			}
		}
	case RSA:
		var private *rsa.PrivateKey

		if private, err = rsa.GenerateKey(rand.Reader, rsaBits); err == nil {
			key.Listed = listed("rsa", "rsassa-pss-sha256", encoded(tb, &private.PublicKey))
			key.sign = func(payload []byte) ([]byte, error) {
				return rsa.SignPSS(rand.Reader, private, crypto.SHA256, digest(crypto.SHA256, payload),
					&rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
			}
		}
	case MLDSA44, MLDSA65, MLDSA87:
		var private *mldsa.PrivateKey

		parameters := map[Kind]mldsa.Parameters{
			MLDSA44: mldsa.MLDSA44(), MLDSA65: mldsa.MLDSA65(), MLDSA87: mldsa.MLDSA87(),
		}[kind]

		if private, err = mldsa.GenerateKey(parameters); err == nil {
			scheme := strings.ToLower(parameters.String()) + "/1"
			key.Listed = listed("ml-dsa", scheme, encoded(tb, private.PublicKey()))
			key.sign = func(payload []byte) ([]byte, error) {
				return private.Sign(nil, presigned(payload), &mldsa.Options{})
			}
		}
	default:
		tb.Fatalf("no kind of key %d", kind)
	}

	if err != nil {
		tb.Fatal(err)
	}

	_, payload := written(tb, key.Listed)
	id := sha256.Sum256(payload)
	key.ID = hex.EncodeToString(id[:])

	return key
}

// presigned is what an ML-DSA key signs for a payload (TAP 21, version 1):
// "tuf", the version, and the payload's SHA-512.
func presigned(payload []byte) []byte {
	sum := sha512.Sum512(payload)

	return append([]byte{'t', 'u', 'f', 1}, sum[:]...)
}

func listed(kind, scheme, public string) map[string]any {
	return map[string]any{"keytype": kind, "scheme": scheme, "keyval": map[string]any{"public": public}}
}

func encoded(tb testing.TB, public crypto.PublicKey) string {
	tb.Helper()

	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		tb.Fatal(err)
	}

	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func digest(hash crypto.Hash, payload []byte) []byte {
	if hash == crypto.SHA384 {
		sum := sha512.Sum384(payload)

		return sum[:]
	}

	sum := sha256.Sum256(payload)

	return sum[:]
}

// written is a value as JSON, and the form of it that is signed.
func written(tb testing.TB, value any) (document, payload []byte) {
	tb.Helper()

	document, err := json.Marshal(value, json.Deterministic(true))
	if err != nil {
		tb.Fatal(err)
	}

	if payload, err = wire.Canonical(document); err != nil {
		tb.Fatal(err)
	}

	return document, payload
}

// Sign is the metadata file of what is signed, with a signature by each key.
func Sign(tb testing.TB, signed map[string]any, keys ...*Key) []byte {
	tb.Helper()

	// The form signed is no JSON when a string of it holds a line break, as
	// a key in PEM does: the file holds what is signed as JSON.
	served, payload := written(tb, signed)
	signatures := []map[string]string{}

	for _, key := range keys {
		signature, err := key.sign(payload)
		if err != nil {
			tb.Fatal(err)
		}

		signatures = append(signatures, map[string]string{"keyid": key.ID, "sig": hex.EncodeToString(signature)})
	}

	document, err := json.Marshal(map[string]any{"signatures": signatures, "signed": jsontext.Value(served)},
		json.Deterministic(true))
	if err != nil {
		tb.Fatal(err)
	}

	return document
}

// Signed is what every role signs, of a kind, at a version, with what the
// kind adds to it.
func Signed(kind string, version int64, expires time.Time, more map[string]any) map[string]any {
	signed := map[string]any{
		"_type":        kind,
		"spec_version": Specification,
		"version":      version,
		"expires":      expires.UTC().Format(Expires),
	}

	maps.Copy(signed, more)

	return signed
}

// Role is what a root or a delegation requires of a role: one signature, by
// one key.
func Role(key *Key) map[string]any {
	return map[string]any{"keyids": []string{key.ID}, "threshold": 1}
}

// File is a file as targets name it.
func File(content []byte) map[string]any {
	sum := sha256.Sum256(content)

	return map[string]any{"length": len(content), "hashes": map[string]string{"sha256": hex.EncodeToString(sum[:])}}
}

// Options shape a repository.
type Options struct {
	// Keys is the kind of every key of the repository; Ed25519 when zero.
	Keys Kind
	// Plain serves every file under its name alone: the repository has no
	// consistent snapshots.
	Plain bool
	// Sized names metadata by its length and its hashes too, where it is
	// named by its version alone without.
	Sized bool
	// Expires is when the metadata of a role expires, by the role's name,
	// where it is not when the repository's does.
	Expires map[string]time.Time
}

// targets is a role that publishes.
type targets struct {
	version int64
	// document is the metadata of the role as it was last signed.
	document []byte
	files    map[string]any
	// keys and roles are the delegations of the role, and delegations what
	// stands in their place when it is set.
	keys        map[string]any
	roles       []map[string]any
	delegations map[string]any
}

// Repository is a repository that publishes. It serves what it published as
// a TUF repository does, every version of it when its snapshots are
// consistent, and is safe for use by several goroutines.
type Repository struct {
	tb      testing.TB
	expires time.Time
	options Options

	lock sync.Mutex
	// keys are the keys of every role, the delegated ones included.
	keys      map[string]*Key
	roles     map[string]*targets
	root      int64
	snapshot  int64
	timestamp int64
	first     []byte
	served    map[string][]byte
}

// New makes a repository that has published no file yet. What it signs
// expires at the time given, but for its roots, which last a year longer:
// a repository's root outlives what is signed under it.
func New(tb testing.TB, expires time.Time, options Options) *Repository {
	tb.Helper()

	options.Expires = maps.Clone(options.Expires)
	if options.Expires == nil {
		options.Expires = map[string]time.Time{}
	}

	repository := &Repository{
		tb: tb, expires: expires, options: options,
		keys:   map[string]*Key{},
		roles:  map[string]*targets{wire.TargetsRole: {files: map[string]any{}}},
		served: map[string][]byte{},
	}

	for _, role := range top() {
		repository.keys[role] = NewKey(tb, options.Keys)
	}

	repository.publishRoot(nil)
	repository.first = repository.served[fmt.Sprintf("%d.root.json", repository.root)]
	repository.issue(wire.TargetsRole)

	return repository
}

func top() [4]string {
	return [...]string{wire.RootRole, wire.TargetsRole, wire.SnapshotRole, wire.TimestampRole}
}

// Root is the repository's pin: the first root it published.
func (r *Repository) Root() []byte {
	return slices.Clone(r.first)
}

// Publish makes content the file a role of the repository publishes under
// name, in place of what the role published there before. The role is one
// the repository delegates to, or its own targets.
func (r *Repository) Publish(role, name string, content []byte) {
	r.tb.Helper()
	r.lock.Lock()
	defer r.lock.Unlock()

	publisher := r.role(role)

	publisher.files[name] = File(content)

	served := name
	if !r.options.Plain {
		directory, base := "", name
		if at := strings.LastIndex(name, "/"); at >= 0 {
			directory, base = name[:at+1], name[at+1:]
		}

		sum := sha256.Sum256(content)
		served = directory + hex.EncodeToString(sum[:]) + "." + base
	}

	r.served["targets/"+served] = content

	r.issue(role)
}

// Delegate has a role of the repository delegate another the names that
// match one of the patterns. A role that is new has a key of its own.
func (r *Repository) Delegate(from, role string, terminating bool, patterns ...string) {
	r.tb.Helper()
	r.lock.Lock()
	defer r.lock.Unlock()

	delegator := r.role(from)
	if role == wire.TargetsRole {
		r.tb.Fatalf("%s cannot delegate to %s", from, role)
	}

	if _, known := r.roles[role]; !known {
		r.keys[role] = NewKey(r.tb, r.options.Keys)
		r.roles[role] = &targets{files: map[string]any{}}
	}

	key := r.keyOf(role)

	if delegator.keys == nil {
		delegator.keys = map[string]any{}
	}

	delegator.keys[key.ID] = key.Listed

	delegation := Role(key)
	delegation["name"] = role
	delegation["terminating"] = terminating
	delegation["paths"] = patterns
	delegator.roles = append(delegator.roles, delegation)

	r.issue(from, role)
}

// Expire has what a role of the repository signs from now on expire at a
// time of its own. It signs nothing anew.
func (r *Repository) Expire(role string, at time.Time) {
	r.lock.Lock()
	defer r.lock.Unlock()

	r.options.Expires[role] = at
}

// Key is the key a role of the repository signs with.
func (r *Repository) Key(role string) *Key {
	r.tb.Helper()
	r.lock.Lock()
	defer r.lock.Unlock()

	return r.keyOf(role)
}

// Delegations has a role of the repository say of its delegations what is
// given, whatever it is.
func (r *Repository) Delegations(role string, delegations map[string]any) {
	r.tb.Helper()
	r.lock.Lock()
	defer r.lock.Unlock()

	r.role(role).delegations = delegations

	r.issue(role)
}

// Drop has the repository no longer name the metadata of a role it
// delegated to.
func (r *Repository) Drop(role string) {
	r.tb.Helper()
	r.lock.Lock()
	defer r.lock.Unlock()

	delete(r.roles, role)

	r.issue()
}

// Rotate has the repository publish a new root, with a new key for each of
// its four roles, the root's included: signed as the root before it
// requires, and as it requires itself. What was published is signed anew
// under the new keys.
func (r *Repository) Rotate() {
	r.tb.Helper()
	r.lock.Lock()
	defer r.lock.Unlock()

	before := r.keyOf(wire.RootRole)

	for _, role := range top() {
		r.keys[role] = NewKey(r.tb, r.options.Keys)
	}

	r.publishRoot(before)
	r.issue(wire.TargetsRole)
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

// keyOf is the key of a role the repository has.
func (r *Repository) keyOf(role string) *Key {
	r.tb.Helper()

	key := r.keys[role]
	if key == nil {
		r.tb.Fatalf("no role %s", role)
	}

	return key
}

// role is a role of the repository that publishes.
func (r *Repository) role(name string) *targets {
	r.tb.Helper()

	role := r.roles[name]
	if role == nil {
		r.tb.Fatalf("no role %s publishes", name)
	}

	return role
}

// until is when what a role signs expires.
func (r *Repository) until(role string) time.Time {
	if at, own := r.options.Expires[role]; own {
		return at
	}

	if role == wire.RootRole {
		return r.expires.AddDate(1, 0, 0)
	}

	return r.expires
}

// publishRoot signs the next root and serves it under its version: with its
// own key, and with the key of the root before it when there is one.
func (r *Repository) publishRoot(before *Key) {
	r.tb.Helper()

	r.root++

	keys, roles := map[string]any{}, map[string]any{}

	for _, role := range top() {
		keys[r.keyOf(role).ID] = r.keyOf(role).Listed
		roles[role] = Role(r.keyOf(role))
	}

	signers := []*Key{r.keyOf(wire.RootRole)}
	if before != nil {
		signers = append(signers, before)
	}

	r.served[fmt.Sprintf("%d.root.json", r.root)] = Sign(r.tb,
		Signed(wire.RootRole, r.root, r.until(wire.RootRole), map[string]any{
			"consistent_snapshot": !r.options.Plain, keysMember: keys, rolesMember: roles,
		}), signers...)
}

// issue signs anew the targets of the roles given, one version further, and
// a snapshot and a timestamp that name every role's.
func (r *Repository) issue(changed ...string) {
	r.tb.Helper()

	meta := map[string]any{}

	for name, role := range r.roles {
		if slices.Contains(changed, name) {
			role.version++

			more := map[string]any{"targets": role.files}

			switch {
			case role.delegations != nil:
				more["delegations"] = role.delegations
			case role.roles != nil:
				more["delegations"] = map[string]any{keysMember: role.keys, rolesMember: role.roles}
			}

			role.document = Sign(r.tb, Signed(wire.TargetsRole, role.version, r.until(name), more), r.keyOf(name))
			r.serve(name, role.version, role.document)
		}

		meta[name+".json"] = r.named(role.version, role.document)
	}

	r.snapshot++

	snapshot := Sign(r.tb,
		Signed(wire.SnapshotRole, r.snapshot, r.until(wire.SnapshotRole), map[string]any{"meta": meta}),
		r.keyOf(wire.SnapshotRole))
	r.serve(wire.SnapshotRole, r.snapshot, snapshot)

	r.timestamp++
	r.served["timestamp.json"] = Sign(r.tb,
		Signed(wire.TimestampRole, r.timestamp, r.until(wire.TimestampRole), map[string]any{
			"meta": map[string]any{"snapshot.json": r.named(r.snapshot, snapshot)},
		}), r.keyOf(wire.TimestampRole))
}

// named is a metadata file as the metadata above it names it.
func (r *Repository) named(version int64, document []byte) map[string]any {
	named := map[string]any{"version": version}

	if r.options.Sized {
		maps.Copy(named, File(document))
	}

	return named
}

func (r *Repository) serve(role string, version int64, document []byte) {
	if r.options.Plain {
		r.served[role+".json"] = document

		return
	}

	r.served[fmt.Sprintf("%d.%s.json", version, role)] = document
}
