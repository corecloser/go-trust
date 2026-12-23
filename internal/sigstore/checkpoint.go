package sigstore

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	errCheckpoint   = errors.New("it is no checkpoint with signatures under it")
	errNotByTheLog  = errors.New("the checkpoint is not signed by the log, or by another beside")
	errNotOfTheLog  = errors.New("the checkpoint is of a log of another name")
	errLogKey       = errors.New("the log's key is of a kind that signs no checkpoint")
	errLogHasNoName = errors.New("the trusted root does not say where the log is served, which is what names it")
)

// The most signatures a checkpoint is read with, and the fewest bytes one
// has: four that tell the key, and something signed.
const (
	mostSignatures = 100
	keyHashSize    = 4
)

// The longest a tree's size is written: every digit of the largest.
const longestSize = 20

// Checkpoint is what a log signs of its tree: the name it gives the tree,
// how many entries the tree has, and the hash at its root.
type Checkpoint struct {
	Origin string
	Size   uint64
	Hash   []byte
}

// noteSignature is a line under a checkpoint: who signed, by a name and the
// first bytes of a hash of the key, and the signature.
type noteSignature struct {
	name      string
	key       uint32
	signature []byte
}

// ReadCheckpoint reads a checkpoint signed by a log of the first Rekor: one
// whose every signature is the log's own, told by the hash of its key. The
// name the log gives its tree is not looked at: such a log names it by a
// host and a number a trusted root does not have.
func ReadCheckpoint(log Log, signed string) (Checkpoint, error) {
	text, signatures, err := readNote(signed)
	if err != nil {
		return Checkpoint{}, err
	}

	key, err := keyHash(log.Key)
	if err != nil {
		return Checkpoint{}, err
	}

	for _, each := range signatures {
		if each.key != key || signedMessage(log.Key, []byte(text), each.signature) != nil {
			return Checkpoint{}, errNotByTheLog
		}
	}

	return readTree(text)
}

// ReadNamedCheckpoint reads a checkpoint signed by a log of the second
// Rekor: one of the tree named by the host the trusted root has the log
// served at, with a signature of the log's under that name. What others
// signed beside is not looked at.
func ReadNamedCheckpoint(log Log, signed string) (Checkpoint, error) {
	text, signatures, err := readNote(signed)
	if err != nil {
		return Checkpoint{}, err
	}

	served, err := url.Parse(log.BaseURL)
	if err != nil || !named(served.Hostname()) {
		return Checkpoint{}, errLogHasNoName
	}

	name := served.Hostname()

	key, err := namedKeyHash(name, log.Key)
	if err != nil {
		return Checkpoint{}, err
	}

	var signedByTheLog bool

	for _, each := range signatures {
		// A second line of the log's is not read, as the first that says it
		// all: nothing is gained by one more.
		if signedByTheLog || each.name != name || each.key != key {
			continue
		}

		if signedMessage(log.Key, []byte(text), each.signature) != nil {
			return Checkpoint{}, errNotByTheLog
		}

		signedByTheLog = true
	}

	if !signedByTheLog {
		return Checkpoint{}, errNotByTheLog
	}

	tree, err := readTree(text)
	if err != nil {
		return Checkpoint{}, err
	}

	if tree.Origin != name {
		return Checkpoint{}, errNotOfTheLog
	}

	return tree, nil
}

// readNote reads a text and the signatures under it, as a signed note is
// written: text with no control character but the end of a line, an empty
// line, then a line for each signature.
func readNote(signed string) (string, []noteSignature, error) {
	if !utf8.ValidString(signed) || strings.ContainsFunc(signed, func(char rune) bool {
		return char < ' ' && char != '\n'
	}) {
		return "", nil, errCheckpoint
	}

	text, under, found := strings.CutLast(signed, "\n\n")
	if !found || !strings.HasSuffix(under, "\n") {
		return "", nil, errCheckpoint
	}

	lines := strings.Split(strings.TrimSuffix(under, "\n"), "\n")
	if len(lines) > mostSignatures {
		return "", nil, errCheckpoint
	}

	signatures := make([]noteSignature, 0, len(lines))

	for _, line := range lines {
		by, found := strings.CutPrefix(line, "— ")
		name, encoded, cut := strings.Cut(by, " ")

		raw, err := base64.StdEncoding.DecodeString(encoded)
		if !found || !cut || !named(name) || err != nil || len(raw) <= keyHashSize {
			return "", nil, errCheckpoint
		}

		signatures = append(signatures, noteSignature{
			name:      name,
			key:       binary.BigEndian.Uint32(raw),
			signature: raw[keyHashSize:],
		})
	}

	// The line that ends the text is the text's.
	return text + "\n", signatures, nil
}

// named tells whether a name is one a signature is under: something, with
// no space and no plus sign in it.
func named(name string) bool {
	return name != "" && !strings.ContainsFunc(name, func(char rune) bool {
		return unicode.IsSpace(char) || char == '+'
	})
}

// readTree reads what a checkpoint says of a tree, in its first three
// lines: a name, a size and the hash at the root. What a log says after is
// its own.
func readTree(text string) (Checkpoint, error) {
	origin, rest, named := strings.Cut(text, "\n")
	size, rest, sized := strings.Cut(rest, "\n")
	hash, _, hashed := strings.Cut(rest, "\n")

	if !named || !sized || !hashed || origin == "" || len(size) > longestSize {
		return Checkpoint{}, errCheckpoint
	}

	entries, err := strconv.ParseUint(size, 10, 64)
	if err != nil {
		return Checkpoint{}, errCheckpoint
	}

	root, err := base64.StdEncoding.DecodeString(hash)
	if err != nil {
		return Checkpoint{}, errCheckpoint
	}

	return Checkpoint{Origin: origin, Size: entries, Hash: root}, nil
}

// keyHash is what tells a key under a checkpoint of the first Rekor: the
// first bytes of the hash of the key as it is written.
func keyHash(key crypto.PublicKey) (uint32, error) {
	written, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return 0, errLogKey
	}

	hash := sha256.Sum256(written)

	return binary.BigEndian.Uint32(hash[:]), nil
}

// namedKeyHash is what tells a key under a checkpoint of the second Rekor:
// the same for a key on a curve, and for the others a hash of the name the
// key signs under, of the kind of key, and of the key.
func namedKeyHash(name string, key crypto.PublicKey) (uint32, error) {
	var kind, written []byte

	switch key := key.(type) {
	case *ecdsa.PublicKey:
		return keyHash(key)
	case ed25519.PublicKey:
		kind, written = []byte{1}, key
	case *rsa.PublicKey:
		var err error

		if written, err = x509.MarshalPKIXPublicKey(key); err != nil {
			return 0, errLogKey
		}

		kind = []byte("\xffPKIX-RSA-PKCS#1v1.5")
	default:
		return 0, errLogKey
	}

	hash := sha256.New()
	hash.Write([]byte(name + "\n"))
	hash.Write(kind)
	hash.Write(written)

	return binary.BigEndian.Uint32(hash.Sum(nil)), nil
}
