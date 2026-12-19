// Package minisigntest is a publisher for a program's tests: it signs as
// minisign does, and gives out its pin and its signatures, never its key.
package minisigntest

import (
	"crypto/ed25519"
	"encoding/base64"
	"slices"
	"testing"

	"golang.org/x/crypto/blake2b"
)

// Publisher is a publisher that signs with an Ed25519 key of its own.
type Publisher struct {
	number  [8]byte
	public  ed25519.PublicKey
	private ed25519.PrivateKey
}

// New makes a publisher, with a key no other has.
func New(tb testing.TB) Publisher {
	tb.Helper()

	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		tb.Fatal(err)
	}

	return Publisher{number: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}, public: public, private: private}
}

// Key is the publisher's pin: its public key, as minisign prints it.
func (p Publisher) Key() string {
	return base64.StdEncoding.EncodeToString(slices.Concat([]byte("Ed"), p.number[:], p.public))
}

// Sign is the signature file the publisher serves for content.
func (p Publisher) Sign(content []byte) []byte {
	const comment = "signed in a test"

	sum := blake2b.Sum512(content)
	over := ed25519.Sign(p.private, sum[:])
	global := ed25519.Sign(p.private, slices.Concat(over, []byte(comment)))

	return []byte("untrusted comment: a test's signature\n" +
		base64.StdEncoding.EncodeToString(slices.Concat([]byte("ED"), p.number[:], over)) + "\n" +
		"trusted comment: " + comment + "\n" +
		base64.StdEncoding.EncodeToString(global) + "\n")
}
