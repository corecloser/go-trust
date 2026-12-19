// Package minisign verifies a minisign signature of a file, in the two forms
// minisign writes today.
//
// By an Ed25519 key (minisign.pub, file.minisig): Ed25519 over the BLAKE2b-512
// digest of the file, and a second signature, by the same key, over the first
// followed by a comment.
//
//	untrusted comment: <anything, signed by nobody>
//	<base64 of "ED", the key number and the signature of the digest>
//	trusted comment: <text>
//	<base64 of the signature of the signature above followed by that text>
//
// By an SLH-DSA key (minisign2.pub, file.minisig2), which minisign 2 makes by
// default: one SLH-DSA-SHA2-128s signature, under the context "minisign", over
// the SHA-256 digest of the file followed by the comment.
//
//	untrusted comment: <anything, signed by nobody>
//	<base64 of "SL", the key number and the signature>
//	trusted comment: <text>
//
// A public key is the base64 of "Ed" or "SL", an eight-byte key number and the
// key. The earliest form, an Ed25519 signature of the file itself and not of its
// digest, is refused by name: minisign has written none since 2021, and
// verifying one takes the whole file in memory.
package minisign

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"strings"

	"golang.org/x/crypto/blake2b"
)

var (
	// ErrKey is the error for a public key that is not one.
	ErrKey = errors.New("not a minisign public key")
	// ErrSignature is the error for a signature that cannot be read, or that
	// does not hold.
	ErrSignature = errors.New("minisign signature")
)

const (
	keyNumberSize = 8
	algorithmSize = 2

	// The algorithms a key names, and those a signature does: Ed25519 of the
	// file's digest, Ed25519 of the file, SLH-DSA.
	ed25519Key         = "Ed"
	prehashedAlgorithm = "ED"
	legacyAlgorithm    = "Ed"
	slhAlgorithm       = "SL"

	// The context every SLH-DSA signature of minisign is made under.
	slhContext = "minisign"

	untrustedPrefix = "untrusted comment: "
	trustedPrefix   = "trusted comment: "
	// A signature by an SLH-DSA key has no fourth line.
	edLines, slhLines = 4, 3
)

// Key is a public key.
type Key struct {
	number [keyNumberSize]byte
	// One of the two is set.
	ed  ed25519.PublicKey
	slh []byte
}

// ParseKey reads a public key as minisign writes it: the one line of base64,
// without the comment above it.
func ParseKey(text string) (Key, error) {
	decoded, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		return Key{}, fmt.Errorf("%w: %w", ErrKey, err)
	}

	// Both kinds of key are 32 bytes.
	if len(decoded) != algorithmSize+keyNumberSize+ed25519.PublicKeySize {
		return Key{}, fmt.Errorf("%w: it is not a key with its number", ErrKey)
	}

	var key Key

	copy(key.number[:], decoded[algorithmSize:])

	switch public := decoded[algorithmSize+keyNumberSize:]; string(decoded[:algorithmSize]) {
	case ed25519Key:
		key.ed = ed25519.PublicKey(public)
	case slhAlgorithm:
		key.slh = public
	default:
		return Key{}, fmt.Errorf("%w: it is neither an Ed25519 nor an SLH-DSA key", ErrKey)
	}

	return key, nil
}

// Hash is the hash a file is digested with before [Key.Verify]: each kind of
// key signs another digest.
func (k Key) Hash() hash.Hash {
	if k.slh != nil {
		return sha256.New()
	}

	digest, err := blake2b.New512(nil)
	if err != nil {
		// Only a key that is too long is refused, and there is none.
		panic(err)
	}

	return digest
}

// Verify reports whether signature, a signature file's content, is this key's
// over a file whose [Key.Hash] sum is digest, and returns its trusted comment.
// Any other outcome is [ErrSignature].
func (k Key) Verify(signature, digest []byte) (string, error) {
	lines := strings.Split(strings.TrimRight(strings.ReplaceAll(string(signature), "\r\n", "\n"), "\n"), "\n")

	wanted, form := edLines, "four"
	if k.slh != nil {
		wanted, form = slhLines, "three"
	}

	if len(lines) != wanted ||
		!strings.HasPrefix(lines[0], untrustedPrefix) || !strings.HasPrefix(lines[2], trustedPrefix) {
		return "", fmt.Errorf("%w: it is not the %s lines minisign writes for such a key", ErrSignature, form)
	}

	signed, err := base64.StdEncoding.DecodeString(lines[1])
	if err != nil || len(signed) < algorithmSize+keyNumberSize {
		return "", fmt.Errorf("%w: its second line is not a signature", ErrSignature)
	}

	algorithm, number, over := string(signed[:algorithmSize]), signed[algorithmSize:algorithmSize+keyNumberSize],
		signed[algorithmSize+keyNumberSize:]
	comment := strings.TrimPrefix(lines[2], trustedPrefix)

	switch {
	case algorithm == legacyAlgorithm:
		return "", fmt.Errorf("%w: it signs the file and not its digest, a form this does not verify", ErrSignature)
	case algorithm != prehashedAlgorithm && algorithm != slhAlgorithm:
		return "", fmt.Errorf("%w: it names an algorithm that is not minisign's", ErrSignature)
	case (algorithm == slhAlgorithm) != (k.slh != nil):
		return "", fmt.Errorf(
			"%w: it is not by a key of the kind given: one is Ed25519, the other SLH-DSA",
			ErrSignature,
		)
	case !bytes.Equal(number, k.number[:]):
		return "", fmt.Errorf("%w: it is by key %X, and the key given is %X",
			ErrSignature, reversed(number), reversed(k.number[:]))
	}

	if k.slh != nil {
		// One signature covers the digest and the comment.
		if !slhVerify(k.slh, append(bytes.Clone(digest), comment...), []byte(slhContext), over) {
			return "", fmt.Errorf("%w: it is not the key's signature of this file and its comment", ErrSignature)
		}

		return comment, nil
	}

	if err := k.verifyEd(over, digest, comment, lines[3]); err != nil {
		return "", err
	}

	return comment, nil
}

// verifyEd checks the two signatures of an Ed25519 key: of the digest, and of
// that signature followed by the comment.
func (k Key) verifyEd(over, digest []byte, comment, last string) error {
	global, err := base64.StdEncoding.DecodeString(last)

	switch {
	case err != nil || len(global) != ed25519.SignatureSize:
		return fmt.Errorf("%w: its fourth line is not a signature", ErrSignature)
	case len(over) != ed25519.SignatureSize:
		return fmt.Errorf("%w: its second line is not a signature", ErrSignature)
	case !ed25519.Verify(k.ed, digest, over):
		return fmt.Errorf("%w: it is not the key's signature of this file", ErrSignature)
	// The comment is the key's word only once this holds.
	case !ed25519.Verify(k.ed, append(bytes.Clone(over), comment...), global):
		return fmt.Errorf("%w: its trusted comment is not signed by the key", ErrSignature)
	}

	return nil
}

// reversed is a key number in the order minisign prints it.
func reversed(number []byte) []byte {
	printed := bytes.Clone(number)

	for low, high := 0, len(printed)-1; low < high; low, high = low+1, high-1 {
		printed[low], printed[high] = printed[high], printed[low]
	}

	return printed
}
