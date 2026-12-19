// Package openpgptest is a publisher for a program's tests: it signs as an
// OpenPGP key does, and gives out its pin, its key block and its
// signatures, never its key.
package openpgptest

import (
	"crypto"
	"testing"

	wire "go.farcloser.world/trust/internal/openpgp/openpgptest"
)

// Publisher is a publisher that signs with an Ed25519 key of its own.
type Publisher struct{ signer *wire.Signer }

// New makes a publisher, with a key no other has.
func New(tb testing.TB) Publisher {
	tb.Helper()

	signer, err := wire.NewEd25519()
	if err != nil {
		tb.Fatal(err)
	}

	return Publisher{signer: signer}
}

// Fingerprint is the publisher's pin: its key's whole fingerprint.
func (p Publisher) Fingerprint() string {
	return p.signer.Fingerprint()
}

// KeyBlock is the armored public key block the publisher serves.
func (p Publisher) KeyBlock() []byte {
	return KeyBlock(p)
}

// KeyBlock is one armored public key block holding the key of each of
// publishers, in that order: what a project with several release keys serves.
func KeyBlock(publishers ...Publisher) []byte {
	return wire.KeyBlock(signers(publishers)...)
}

// Sign is the detached signature the publisher serves for content, armored.
func (p Publisher) Sign(content []byte) []byte {
	signature, err := p.signer.SignDetached(content, crypto.SHA512, wire.Detached{Armored: true})
	if err != nil {
		// Only a digest OpenPGP has no number for is refused, and this one has.
		panic(err)
	}

	return signature
}

// Clearsign is text as a clearsigned message, signed by the publisher.
func (p Publisher) Clearsign(text string) []byte {
	return Clearsign(text, p)
}

// Clearsign is text as one clearsigned message that carries a signature by
// each of publishers, in that order.
func Clearsign(text string, publishers ...Publisher) []byte {
	message, err := wire.ClearsignBy(text, crypto.SHA512, signers(publishers)...)
	if err != nil {
		// Only a digest OpenPGP has no number for is refused, and this one has.
		panic(err)
	}

	return message
}

func signers(publishers []Publisher) []*wire.Signer {
	keys := make([]*wire.Signer, 0, len(publishers))
	for _, publisher := range publishers {
		keys = append(keys, publisher.signer)
	}

	return keys
}
