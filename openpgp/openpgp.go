// Package openpgp tells whether the publisher a program pins by its OpenPGP
// key's fingerprint signed some content.
//
// The pin is the whole fingerprint of the key that signs, a subkey's when a
// subkey does: 40 hexadecimal digits. The publisher serves the key itself, as
// an armored public key block, and a signature: detached, armored or not, or
// within a clearsigned message. The key block is no one's word, it is only
// where the key pinned is looked for.
//
//	publisher, err := openpgp.ParsePublisher(fingerprint)
//	// ...
//	keys, err := publisher.Keys(block)
//	// ...
//	err = keys.Signed(content, signature)
//
// Keys of RSA and Ed25519 are read, version 4, with a SHA-2 digest. The pin
// is the whole of the trust: no expiry of a key or of a signature, no
// revocation, no web of trust. What a signer marked critical and this does
// not act on, an expiry among them, refuses its signature.
package openpgp

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"go.farcloser.world/trust"
	wire "go.farcloser.world/trust/internal/openpgp"
	"go.farcloser.world/trust/internal/refusal"
)

// ErrNoKey is the refusal that is the key block's doing and not a
// signature's: the block served does not hold the key pinned. It is an
// [trust.ErrRefused] as every refusal is.
var ErrNoKey = errors.New("openpgp: the key block does not hold the key pinned")

var (
	errNoPublisher = errors.New("openpgp: no publisher is pinned")
	errFingerprint = errors.New("openpgp: not a key's whole fingerprint, 40 hexadecimal digits")
)

const fingerprintDigits = 40

// Publisher is who a program pins: the holder of an OpenPGP key. The zero
// value is nobody, and has signed nothing.
type Publisher struct{ fingerprint wire.Fingerprint }

// ParsePublisher reads a pin, a key's whole fingerprint in either case, and
// refuses what is not one. It reads nothing else, so a pin is checked where
// it is written, before anything is fetched.
func ParsePublisher(fingerprint string) (Publisher, error) {
	if len(fingerprint) != fingerprintDigits || strings.Trim(fingerprint, "0123456789abcdefABCDEF") != "" {
		return Publisher{}, fmt.Errorf("%w: %q", errFingerprint, fingerprint)
	}

	return Publisher{fingerprint: wire.Fingerprint(strings.ToUpper(fingerprint))}, nil
}

// Keys is a publisher with its key, as the block it serves holds it: what a
// signature is checked against. The zero value is nobody's, and nothing is
// signed by it.
type Keys struct {
	// pinned is the one key a signature is checked with. No other key of a
	// block is: what a verification costs is then the publisher's key's to
	// say, and not whoever served the block's.
	pinned []wire.Key
}

// Keys reads block, the armored public key block as the publisher serves it,
// and refuses what is not one, and, as an [ErrNoKey], one that does not hold
// the key pinned: before any content is fetched.
func (p Publisher) Keys(block []byte) (Keys, error) {
	if p.fingerprint == "" {
		return Keys{}, refusal.Of(errNoPublisher)
	}

	all, err := wire.ParseKeys(block)
	if err != nil {
		return Keys{}, refusal.Of(err)
	}

	at := slices.IndexFunc(all, func(key wire.Key) bool { return key.Fingerprint == p.fingerprint })
	if at < 0 {
		return Keys{}, refusal.Of(fmt.Errorf("%w, %s", ErrNoKey, p.fingerprint))
	}

	return Keys{pinned: all[at : at+1 : at+1]}, nil
}

// Signed reports whether signature, a detached signature as the publisher
// serves it, armored or not, is the publisher's over content: the bytes as
// they are. One of several signatures in the file is enough. It returns nil
// when it is, an error that is [trust.ErrRefused] when it is not, and
// the content's own error when the content could not be read.
func (k Keys) Signed(content trust.Content, signature []byte) error {
	if len(k.pinned) == 0 {
		return refusal.Of(errNoPublisher)
	}

	var unread error

	_, err := wire.VerifyDetached(func(into io.Writer) error {
		unread = content(into)

		return unread
	}, signature, k.pinned)

	switch {
	case err == nil:
		return nil
	case unread != nil:
		return fmt.Errorf("openpgp: reading the content: %w", unread)
	default:
		return refusal.Of(err)
	}
}

// Clearsigned reports whether message, a clearsigned message as the
// publisher serves it, is signed by the publisher, and returns the text the
// signature covers: line ends as line feeds, with one after the last line,
// and no blank at the end of a line. That text is all of the message a
// caller may read. One of several signatures is enough. The error is an
// [trust.ErrRefused] when the message is not the publisher's.
func (k Keys) Clearsigned(message []byte) ([]byte, error) {
	if len(k.pinned) == 0 {
		return nil, refusal.Of(errNoPublisher)
	}

	verified, err := wire.VerifyClearsigned(message, k.pinned)
	if err != nil {
		return nil, refusal.Of(err)
	}

	return verified.Text, nil
}
