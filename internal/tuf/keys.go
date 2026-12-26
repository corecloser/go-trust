package tuf

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strings"
)

// rsaMaxBits is the largest RSA key a signature is checked with: what a
// repository pays to make one check last.
const rsaMaxBits = 8192

// mldsaVersion is the one version of what an ML-DSA key signs (TAP 21):
// "tuf", this byte, and the SHA-512 of the payload.
const mldsaVersion = 1

// Role is what metadata must be signed by to be a role's: that many of
// these keys, each a different key.
type Role struct {
	KeyIDs    []string `json:"keyids"`
	Threshold int      `json:"threshold"`
}

type wireKey struct {
	Type   string       `json:"keytype"`
	Scheme string       `json:"scheme"`
	Value  wireKeyValue `json:"keyval"`
}

type wireKeyValue struct {
	Public string `json:"public"`
}

// key is a key that signs.
type key struct {
	// identity is the key itself, whatever ID metadata lists it under: the
	// same key under two IDs has signed once.
	identity string
	signed   verifier
}

// verifier reports whether a signature is a key's, over a payload.
type verifier = func(payload, signature []byte) bool

// readKeys reads the keys metadata lists, by their IDs. One of a kind this
// package does not read, or that is no key of its kind, is left out: it
// signs nothing.
func readKeys(listed map[string]wireKey) map[string]key {
	keys := map[string]key{}

	for listedAs, wire := range listed {
		public, signed := readKey(wire)
		if signed == nil {
			continue
		}

		identity, err := x509.MarshalPKIXPublicKey(public)
		if err != nil {
			continue
		}

		keys[listedAs] = key{identity: string(identity), signed: signed}
	}

	return keys
}

func readKey(wire wireKey) (crypto.PublicKey, verifier) {
	switch {
	case wire.Type == "ed25519" && wire.Scheme == "ed25519":
		return readEd25519(wire.Value.Public)
	// "ecdsa-sha2-nistp256" is what earlier writers named the type of every
	// ECDSA key.
	case wire.Type == "ecdsa" || wire.Type == "ecdsa-sha2-nistp256":
		return readECDSA(wire.Scheme, wire.Value.Public)
	case wire.Type == "rsa" && wire.Scheme == "rsassa-pss-sha256":
		return readRSA(wire.Value.Public)
	case wire.Type == "ml-dsa":
		return readMLDSA(wire.Scheme, wire.Value.Public)
	default:
		return nil, nil
	}
}

func readEd25519(text string) (crypto.PublicKey, verifier) {
	public, err := hex.DecodeString(text)
	if err != nil || len(public) != ed25519.PublicKeySize {
		return nil, nil
	}

	return ed25519.PublicKey(public), func(payload, signature []byte) bool {
		return ed25519.Verify(public, payload, signature)
	}
}

func readECDSA(scheme, text string) (crypto.PublicKey, verifier) {
	public, isECDSA := readPEM(text).(*ecdsa.PublicKey)
	if !isECDSA {
		return nil, nil
	}

	switch {
	case scheme == "ecdsa-sha2-nistp256" && public.Curve == elliptic.P256():
		return public, func(payload, signature []byte) bool {
			digest := sha256.Sum256(payload)

			return ecdsa.VerifyASN1(public, digest[:], signature)
		}
	case scheme == "ecdsa-sha2-nistp384" && public.Curve == elliptic.P384():
		return public, func(payload, signature []byte) bool {
			digest := sha512.Sum384(payload)

			return ecdsa.VerifyASN1(public, digest[:], signature)
		}
	default:
		return nil, nil
	}
}

func readRSA(text string) (crypto.PublicKey, verifier) {
	public, isRSA := readPEM(text).(*rsa.PublicKey)
	if !isRSA || public.N.BitLen() > rsaMaxBits {
		return nil, nil
	}

	return public, func(payload, signature []byte) bool {
		digest := sha256.Sum256(payload)

		// The salt is as long as the signer made it.
		return rsa.VerifyPSS(public, crypto.SHA256, digest[:], signature, nil) == nil
	}
}

func readMLDSA(scheme, text string) (crypto.PublicKey, verifier) {
	public, isMLDSA := readPEM(text).(*mldsa.PublicKey)
	if !isMLDSA {
		return nil, nil
	}

	// The scheme names the parameter set, which is the key's own and never
	// one taken from a signature, and the version: "ml-dsa-65/1".
	if scheme != fmt.Sprintf("%s/%d", strings.ToLower(public.Parameters().String()), mldsaVersion) {
		return nil, nil
	}

	return public, func(payload, signature []byte) bool {
		digest := sha512.Sum512(payload)

		// With no context, which is what no options are.
		return mldsa.Verify(public, append([]byte{'t', 'u', 'f', mldsaVersion}, digest[:]...), signature, nil) == nil
	}
}

// readPEM reads a public key as metadata gives every key but an Ed25519 one:
// one PEM block of its SubjectPublicKeyInfo. It is nil for anything else.
func readPEM(text string) crypto.PublicKey {
	block, rest := pem.Decode([]byte(text))
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil
	}

	public, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil
	}

	return public
}

// verify reports whether signed carries the signatures a role requires, by
// the keys given.
func verify(keys map[string]key, name string, role Role, signed *Signed) error {
	if role.Threshold < 1 {
		return fmt.Errorf("%w: the role %s requires %d signatures", ErrMetadata, name, role.Threshold)
	}

	signers, checked := map[string]struct{}{}, map[string]struct{}{}

	for _, listedAs := range role.KeyIDs {
		// A check is over the whole payload, and a root is held to the list
		// it gives itself: an ID listed again is not checked again.
		if _, again := checked[listedAs]; again {
			continue
		}

		checked[listedAs] = struct{}{}

		signer, known := keys[listedAs]
		// A key that has not signed is listed with no signature.
		signature := signed.signatures[listedAs]

		if known && len(signature) > 0 && signer.signed(signed.payload, signature) {
			signers[signer.identity] = struct{}{}
		}
	}

	if len(signers) < role.Threshold {
		return fmt.Errorf("%w: %d of the %d the role %s requires", ErrSignature, len(signers), role.Threshold, name)
	}

	return nil
}
