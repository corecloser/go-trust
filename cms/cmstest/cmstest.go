// Package cmstest is a publisher for a program's tests, and a timestamp
// authority: each signs as a certificate holder does, under a root of its
// own, and gives out its pin, its root and its signatures, never its key.
package cmstest

import (
	"crypto/x509/pkix"
	"encoding/pem"
	"testing"
	"time"

	"go.farcloser.world/trust/cms"
	wire "go.farcloser.world/trust/internal/cms"
	signer "go.farcloser.world/trust/internal/cms/cmstest"
)

// Publisher is a publisher that signs with a code-signing certificate of its
// own, issued an hour ago for a year, under a root no other has.
type Publisher struct{ chain *signer.Chain }

// New makes a publisher whose certificate bears a name.
func New(tb testing.TB, commonName, organization string) Publisher {
	tb.Helper()

	chain, err := signer.NewChain(signer.Options{
		Subject: pkix.Name{CommonName: commonName, Organization: []string{organization}},
	})
	if err != nil {
		tb.Fatal(err)
	}

	return Publisher{chain: chain}
}

// Pin is the publisher's pin: its root and its name, and no timestamp
// authority.
func (p Publisher) Pin() cms.Pin {
	subject := p.chain.Leaf.Subject

	return cms.Pin{
		Root:         wire.Fingerprint(p.chain.Root),
		CommonName:   subject.CommonName,
		Organization: subject.Organization[0],
	}
}

// Issuer is the SHA-256 of the certificate that issued the publisher's own,
// an intermediate of its authority: a [cms.Pin]'s Root for a program that
// pins that and not the authority's root. Every signature carries it.
func (p Publisher) Issuer() string {
	return wire.Fingerprint(p.chain.Intermediate)
}

// Roots is the file the publisher's authority publishes: its root, as PEM.
func (p Publisher) Roots() []byte {
	return rootFile(p.chain)
}

// Sign is the detached signature the publisher serves for content, which
// carries the certificates up to its root, the root included.
func (p Publisher) Sign(content []byte) []byte {
	return sign(p.chain, content, signer.SignOptions{})
}

// SignWithoutRoot is [Publisher.Sign], with the root left for [Publisher.Roots]
// to serve.
func (p Publisher) SignWithoutRoot(content []byte) []byte {
	return sign(p.chain, content, signer.SignOptions{OmitRoot: true})
}

// SignDated is [Publisher.Sign], with a timestamp by an authority that
// states the signature was made at a time.
func (p Publisher) SignDated(content []byte, by Authority, at time.Time) []byte {
	return sign(p.chain, content, signer.SignOptions{Stamp: func(signature []byte) ([]byte, error) {
		return by.chain.Stamp(signature, signer.StampOptions{At: at})
	}})
}

// Authority is a timestamp authority, with a certificate of its own for
// timestamping, issued an hour ago for a year, under a root no other has.
type Authority struct{ chain *signer.Chain }

// NewAuthority makes a timestamp authority.
func NewAuthority(tb testing.TB) Authority {
	tb.Helper()

	chain, err := signer.NewChain(signer.Options{Timestamping: true})
	if err != nil {
		tb.Fatal(err)
	}

	return Authority{chain: chain}
}

// Root is the authority's pin, a [cms.Pin]'s TimestampRoot: the SHA-256 of
// its root certificate.
func (a Authority) Root() string {
	return wire.Fingerprint(a.chain.Root)
}

// Issuer is the SHA-256 of the certificate that issued the authority's own,
// an intermediate of its: a [cms.Pin]'s TimestampRoot for a program that
// pins that and not the root. Every timestamp carries it.
func (a Authority) Issuer() string {
	return wire.Fingerprint(a.chain.Intermediate)
}

// Roots is the file the authority publishes: its root, as PEM.
func (a Authority) Roots() []byte {
	return rootFile(a.chain)
}

func rootFile(chain *signer.Chain) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain.Root.Raw})
}

func sign(chain *signer.Chain, content []byte, opts signer.SignOptions) []byte {
	signature, err := chain.Sign(content, opts)
	if err != nil {
		// Only an encoding or a key that fails is refused, and neither does.
		panic(err)
	}

	return signature
}
