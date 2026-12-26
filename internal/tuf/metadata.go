// Package tuf reads the metadata of a TUF repository (The Update Framework,
// version 1 of its specification): what each of its roles signs, as the JSON
// the repository serves, and whether one is signed as the role that vouches
// for it requires.
//
//	{"signed": {"_type": "timestamp", "spec_version": "1.0.31", "version": 4,
//	            "expires": "2030-01-01T00:00:00Z", ...},
//	 "signatures": [{"keyid": "...", "sig": "<hex>"}, ...]}
//
// A signature is over the canonical form of what is signed, as it was served
// ([Canonical]): what this package does not read of it is signed all the
// same. The keys read are those the specification names, Ed25519, ECDSA on
// P-256 and P-384, and RSA with PSS, each with SHA-2, and ML-DSA-44, 65 and
// 87 as TAP 21 has them sign. A key of any other kind signs nothing here.
//
// Not read: a delegation to succinct roles (TAP 15), which is
// [ErrUnsupported] where a name is looked for under one.
package tuf

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	// ErrMetadata is the error for what is not the metadata it is read as.
	ErrMetadata = errors.New("not TUF metadata")
	// ErrSignature is the error for metadata that is not signed as the role
	// that vouches for it requires.
	ErrSignature = errors.New("TUF signatures")
	// ErrContent is the error for a file that is not the one metadata names.
	ErrContent = errors.New("not the file named")
	// ErrOrder is the error for metadata that does not follow what was read
	// before it: an older version, or one that drops what the last named.
	ErrOrder = errors.New("TUF metadata out of order")
	// ErrUnsupported is the error for what a repository may do and this
	// package does not read.
	ErrUnsupported = errors.ErrUnsupported
)

// The roles every repository has.
const (
	RootRole      = "root"
	TimestampRole = "timestamp"
	SnapshotRole  = "snapshot"
	TargetsRole   = "targets"
)

const (
	specification = "1."
	fileSuffix    = ".json"
)

// Signed is what the metadata of every role is: a version of it, the time it
// expires at, and the signatures it was served with.
type Signed struct {
	Version int64
	Expires time.Time
	// payload is what the signatures are over.
	payload    []byte
	signatures map[string][]byte
}

// Expired reports whether the metadata no longer holds at a time.
func (s *Signed) Expired(when time.Time) bool {
	return when.After(s.Expires)
}

type wireEnvelope struct {
	Signed     jsontext.Value  `json:"signed"`
	Signatures []wireSignature `json:"signatures"`
}

type wireSignature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

type wireHeader struct {
	Type    string    `json:"_type"`        //nolint:tagliatelle // the name TUF gives the member
	Spec    string    `json:"spec_version"` //nolint:tagliatelle // the name TUF gives the member
	Version int64     `json:"version"`
	Expires time.Time `json:"expires"`
}

// read reads the metadata of a role of some kind, and what that kind signs
// into body.
func read(data []byte, kind string, body any) (Signed, error) {
	var (
		envelope wireEnvelope
		header   wireHeader
	)

	if err := json.Unmarshal(data, &envelope); err != nil {
		return Signed{}, fmt.Errorf("%w: %w", ErrMetadata, err)
	}

	if err := json.Unmarshal(envelope.Signed, &header); err != nil {
		return Signed{}, fmt.Errorf("%w: %w", ErrMetadata, err)
	}

	switch {
	case header.Type != kind:
		return Signed{}, fmt.Errorf("%w: it is %q, where %q was read", ErrMetadata, header.Type, kind)
	case !strings.HasPrefix(header.Spec, specification):
		return Signed{}, fmt.Errorf("%w: of the specification %q", ErrMetadata, header.Spec)
	case header.Version < 1:
		return Signed{}, fmt.Errorf("%w: its version is %d", ErrMetadata, header.Version)
	case header.Expires.IsZero():
		return Signed{}, fmt.Errorf("%w: it says no time it expires at", ErrMetadata)
	}

	if err := json.Unmarshal(envelope.Signed, body); err != nil {
		return Signed{}, fmt.Errorf("%w: %w", ErrMetadata, err)
	}

	signed := Signed{Version: header.Version, Expires: header.Expires, signatures: map[string][]byte{}}

	var err error

	if signed.payload, err = Canonical(envelope.Signed); err != nil {
		return Signed{}, err
	}

	for _, signature := range envelope.Signatures {
		if _, twice := signed.signatures[signature.KeyID]; twice {
			return Signed{}, fmt.Errorf("%w: two signatures by the key %s", ErrMetadata, signature.KeyID)
		}

		// A key that has not signed yet is listed with no signature.
		if signed.signatures[signature.KeyID], err = hex.DecodeString(signature.Sig); err != nil {
			return Signed{}, fmt.Errorf("%w: the signature by the key %s: %w", ErrMetadata, signature.KeyID, err)
		}
	}

	return signed, nil
}

// File is a metadata file as the metadata above it names it: by its version,
// and by its length and hashes when it gives them.
type File struct {
	Version int64 `json:"version"`
	// Length is zero when none is given.
	Length int64             `json:"length"`
	Hashes map[string]string `json:"hashes"`
}

// Check reports whether data is the file named, as far as its length and its
// hashes say.
func (f File) Check(data []byte) error {
	if f.Length != 0 && int64(len(data)) != f.Length {
		return fmt.Errorf("%w: %d bytes, where %d are named", ErrContent, len(data), f.Length)
	}

	_, err := hashed(data, f.Hashes)

	return err
}

// Target is a file the repository publishes, as its targets name it.
type Target struct {
	Length int64             `json:"length"`
	Hashes map[string]string `json:"hashes"`
}

// Check reports whether data is the file named: of its length, and of every
// hash of it this package computes, of which there is one at least.
func (t Target) Check(data []byte) error {
	if int64(len(data)) != t.Length {
		return fmt.Errorf("%w: %d bytes, where %d are named", ErrContent, len(data), t.Length)
	}

	checked, err := hashed(data, t.Hashes)
	if err == nil && checked == 0 {
		return fmt.Errorf("%w: named by no hash that is SHA-256 or SHA-512", ErrContent)
	}

	return err
}

// Hash is a hash the file is named by, in hexadecimal: the one a repository
// with consistent snapshots serves it under. It is empty when the file is
// named by none this package computes.
func (t Target) Hash() string {
	for _, algorithm := range [...]string{"sha256", "sha512"} {
		if digest, err := hex.DecodeString(t.Hashes[algorithm]); err == nil && len(digest) > 0 {
			return hex.EncodeToString(digest)
		}
	}

	return ""
}

// hashed checks data against the hashes this package computes, and returns
// how many there were.
func hashed(data []byte, hashes map[string]string) (int, error) {
	checked := 0

	for algorithm, stated := range hashes {
		var digest []byte

		switch algorithm {
		case "sha256":
			sum := sha256.Sum256(data)
			digest = sum[:]
		case "sha512":
			sum := sha512.Sum512(data)
			digest = sum[:]
		default:
			continue
		}

		if named, err := hex.DecodeString(stated); err != nil || !bytes.Equal(named, digest) {
			return 0, fmt.Errorf("%w: its %s is not the one named", ErrContent, algorithm)
		}

		checked++
	}

	return checked, nil
}

// Timestamp is the metadata of the timestamp role: the snapshot that is
// current.
type Timestamp struct {
	Signed

	Snapshot File
}

type wireMeta struct {
	Meta map[string]File `json:"meta"`
}

func (w wireMeta) checked() error {
	for name, file := range w.Meta {
		if file.Version < 1 || file.Length < 0 {
			return fmt.Errorf("%w: %s is named with the version %d and the length %d",
				ErrMetadata, name, file.Version, file.Length)
		}
	}

	return nil
}

// ReadTimestamp reads the metadata of the timestamp role.
func ReadTimestamp(data []byte) (*Timestamp, error) {
	var body wireMeta

	signed, err := read(data, TimestampRole, &body)
	if err == nil {
		err = body.checked()
	}

	if err != nil {
		return nil, err
	}

	snapshot, named := body.Meta[SnapshotRole+fileSuffix]
	if !named {
		return nil, fmt.Errorf("%w: a timestamp that names no snapshot", ErrMetadata)
	}

	return &Timestamp{Signed: signed, Snapshot: snapshot}, nil
}

// After reports whether the timestamp may follow one read before it: it is
// no older, and names no older snapshot.
func (t *Timestamp) After(before *Timestamp) error {
	switch {
	case t.Version < before.Version:
		return fmt.Errorf("%w: the timestamp %d after the timestamp %d", ErrOrder, t.Version, before.Version)
	case t.Snapshot.Version < before.Snapshot.Version:
		return fmt.Errorf("%w: a timestamp that names the snapshot %d after one that named the snapshot %d",
			ErrOrder, t.Snapshot.Version, before.Snapshot.Version)
	default:
		return nil
	}
}

// Snapshot is the metadata of the snapshot role: the targets metadata that
// is current, of every role that has some.
type Snapshot struct {
	Signed

	files map[string]File
}

// ReadSnapshot reads the metadata of the snapshot role.
func ReadSnapshot(data []byte) (*Snapshot, error) {
	var body wireMeta

	signed, err := read(data, SnapshotRole, &body)
	if err == nil {
		err = body.checked()
	}

	if err != nil {
		return nil, err
	}

	if _, named := body.Meta[TargetsRole+fileSuffix]; !named {
		return nil, fmt.Errorf("%w: a snapshot that names no targets", ErrMetadata)
	}

	return &Snapshot{Signed: signed, files: body.Meta}, nil
}

// File is the targets metadata of a role as the snapshot names it, and
// whether it names any.
func (s *Snapshot) File(role string) (File, bool) {
	file, named := s.files[role+fileSuffix]

	return file, named
}

// After reports whether the snapshot may follow one read before it: it names
// everything that one named, and nothing older.
func (s *Snapshot) After(before *Snapshot) error {
	for name, was := range before.files {
		now, named := s.files[name]

		switch {
		case !named:
			return fmt.Errorf("%w: a snapshot that no longer names %s", ErrOrder, name)
		case now.Version < was.Version:
			return fmt.Errorf("%w: a snapshot that names %s at %d after one that named it at %d",
				ErrOrder, name, now.Version, was.Version)
		}
	}

	return nil
}
