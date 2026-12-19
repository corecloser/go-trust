// Package minisign tells whether the publisher a program pins by its
// minisign public key signed some content.
//
// The pin is the key as minisign prints it, the line of base64 under the
// comment in minisign.pub or minisign2.pub. The signature is the .minisig or
// .minisig2 file the publisher serves, whole. Both of minisign's keys are
// read, Ed25519 and SLH-DSA.
//
//	publisher, err := minisign.ParsePublisher(key)
//	// ...
//	err = publisher.Signed(content, signature)
package minisign

import (
	"errors"
	"fmt"

	"go.farcloser.world/trust"
	wire "go.farcloser.world/trust/internal/minisign"
	"go.farcloser.world/trust/internal/refusal"
)

var errNoPublisher = errors.New("minisign: no publisher is pinned")

// Publisher is who a program pins: the holder of a minisign key. The zero
// value is nobody, and has signed nothing.
type Publisher struct {
	key wire.Key
	// A key that was never read must not reach the verifier: a signature
	// that names key zero is checked against no key at all, which panics.
	pinned bool
}

// ParsePublisher reads a pin, the public key as minisign prints it, and
// refuses what is not one. It reads nothing else, so a pin is checked where
// it is written, before anything is fetched.
func ParsePublisher(key string) (Publisher, error) {
	parsed, err := wire.ParseKey(key)
	if err != nil {
		return Publisher{}, err
	}

	return Publisher{key: parsed, pinned: true}, nil
}

// Signed reports whether signature, the signature file as the publisher
// serves it, is the publisher's over content. It returns nil when it is, an
// error that is [trust.ErrRefused] when it is not, and the content's own
// error when the content could not be read.
func (p Publisher) Signed(content trust.Content, signature []byte) error {
	if !p.pinned {
		return refusal.Of(errNoPublisher)
	}

	hashed := p.key.Hash()
	if err := content(hashed); err != nil {
		return fmt.Errorf("minisign: reading the content: %w", err)
	}

	if _, err := p.key.Verify(signature, hashed.Sum(nil)); err != nil {
		return refusal.Of(err)
	}

	return nil
}
