// Package sigstore tells whether a publisher a program pins signed some
// content, under a sigstore the program pins by its trusted root.
//
// A sigstore issues a certificate, good for minutes, to whoever proves an
// identity to it, and its logs and timestamp authorities vouch for when that
// certificate signed. There are two pins. One is the sigstore: its trusted
// root, the trusted_root.json it publishes with the keys of them all, and
// what a signature must come with to be believed. The other is the
// publisher: a judgement on what a certificate says of who signed, since
// anyone gets a certificate for their own identity. The signature is a
// sigstore bundle.
//
//	authority, err := sigstore.ParseAuthority(trustedRoot, sigstore.Proof{
//		CertificateLogs: 1, Logs: 1, Times: 1,
//	})
//	// ...
//	_, err = authority.Signed(content, bundle, func(signer sigstore.Signer) error {
//		if signer.Issuer != issuer || signer.Subject != subject {
//			return errNotThePublisher
//		}
//
//		return nil
//	})
package sigstore

import (
	"crypto"
	"errors"
	"fmt"

	"go.farcloser.world/integrity/digest"

	"go.farcloser.world/trust/internal/refusal"
	inner "go.farcloser.world/trust/internal/sigstore"
)

var (
	errNoAuthority  = errors.New("sigstore: no authority is pinned")
	errNoPublisher  = errors.New("sigstore: no publisher is pinned")
	errNoContent    = errors.New("sigstore: no digest names the content")
	errKey          = errors.New("sigstore: it is signed with a key, and no certificate names who holds it")
	errProof        = errors.New("sigstore: a proof dates the signature, and asks for nothing fewer than no times")
	errNoCertifier  = errors.New("sigstore: the trusted root pinned has no certificate authority")
	errAlgorithm    = errors.New("sigstore: a signature is over a SHA-256, a SHA-384 or a SHA-512 of the content")
	errNotPublisher = errors.New("sigstore: it is not the publisher's")
)

// Proof is what a signature must come with to be believed, each a number of
// witnesses under the trusted root. The zero value asks for none, and is no
// proof: [ParseAuthority] refuses a Proof that dates nothing.
type Proof struct {
	// CertificateLogs is how many certificate logs must have signed that
	// they hold the certificate.
	CertificateLogs int
	// Logs is how many transparency logs must hold the signature.
	Logs int
	// Timestamps is how many timestamp authorities must have dated the
	// signature.
	Timestamps int
	// Times is how many times the signature must be dated in all: by a
	// timestamp authority, and by a log's own date for its entry, which
	// counts only when Logs asks for logs. The certificate is held to
	// each: a signature is of no worth outside the minutes its
	// certificate was good for.
	Times int
}

// Authority is what a program pins: a sigstore, by its trusted root, and the
// proof a signature under it must come with. The zero value is no authority,
// and vouches for nobody.
type Authority struct {
	// root is nil in the zero value, which is no authority.
	root  *inner.Root
	needs Proof
}

// ParseAuthority reads a pin: the trusted root of a sigstore, as its
// trusted_root.json, and the proof asked of a signature. It refuses what is
// no trusted root, one with no certificate authority, and a proof that dates
// nothing. It reads nothing else, so a pin is checked where it is written.
func ParseAuthority(trustedRoot []byte, needs Proof) (Authority, error) {
	root, err := inner.ReadRoot(trustedRoot)
	if err != nil {
		return Authority{}, fmt.Errorf("sigstore: the trusted root pinned is none: %w", err)
	}

	if len(root.Certifiers) == 0 {
		return Authority{}, errNoCertifier
	}

	if min(needs.CertificateLogs, needs.Logs, needs.Timestamps, needs.Times) < 0 ||
		needs.Timestamps == 0 && needs.Times == 0 {
		return Authority{}, fmt.Errorf("%w: %+v", errProof, needs)
	}

	return Authority{root: &root, needs: needs}, nil
}

// Signer is what the certificate of a signature that holds says of who
// signed. Subject is in every certificate. Issuer is in those of a sigstore
// that names who the signer proved an identity to; the others are what an
// issuer states of a build, under the names Fulcio gives them. Each is empty
// when the certificate does not say.
type Signer struct {
	// Issuer vouches for Subject: who the signer proved an identity to.
	Issuer string
	// Subject is the identity proved: an email address, or a URI.
	Subject string

	BuildSignerURI                      string
	BuildSignerDigest                   string
	RunnerEnvironment                   string
	SourceRepositoryURI                 string
	SourceRepositoryDigest              string
	SourceRepositoryRef                 string
	SourceRepositoryIdentifier          string
	SourceRepositoryOwnerURI            string
	SourceRepositoryOwnerIdentifier     string
	BuildConfigURI                      string
	BuildConfigDigest                   string
	BuildTrigger                        string
	RunInvocationURI                    string
	SourceRepositoryVisibilityAtSigning string
}

// Statement is what was signed about the content, when the content itself
// was not: an in-toto statement that lists it among its subjects, by its
// digest. The names a statement gives its subjects are not returned.
type Statement struct {
	// Type is the type of the predicate, a URI, and empty when the content
	// itself was signed.
	Type string
	// Predicate is the predicate, the JSON that was signed, byte for byte.
	// It is nil when the statement has none.
	Predicate []byte
}

// Signed reports whether signature, a sigstore bundle as JSON, is the
// publisher's over the content a digest names: that the signature holds,
// that its certificate was issued by the authority, that the proof the pin
// asks for is there, each witness under the trusted root and the certificate
// valid at each time the signature is dated at, and that publisher, the
// caller's judgement on who signed, returns nil for what the certificate
// says. A bundle that signs a statement must make it about that content, and
// the statement is returned.
//
// It returns an error that is [trust.ErrRefused] when any of that does not
// hold, the error of publisher within it; and for a bundle signed with a
// key, which names nobody. publisher is asked only about a signature that
// holds, and nothing is established about the content by a signature it was
// not asked about.
//
// The digest is of the algorithm the signature was made over: the right
// content named by another is refused. A message signed with an Ed25519 key
// is signed as Ed25519ph does, over a SHA-512 of the content: a plain
// signature, of the digest or of the content, is refused.
//
// Nothing is read but the arguments: no clock, and no network.
//
// [trust.ErrRefused]: https://pkg.go.dev/go.farcloser.world/trust#ErrRefused
func (a Authority) Signed(content digest.Digest, signature []byte, publisher func(Signer) error) (Statement, error) {
	switch {
	case a.root == nil:
		return Statement{}, refusal.Of(errNoAuthority)
	// With nobody to hold the signer to, any signer would do.
	case publisher == nil:
		return Statement{}, refusal.Of(errNoPublisher)
	case content.IsZero():
		return Statement{}, errNoContent
	}

	hash, signs := map[digest.Algorithm]crypto.Hash{
		digest.SHA256: crypto.SHA256,
		digest.SHA384: crypto.SHA384,
		digest.SHA512: crypto.SHA512,
	}[content.Algorithm()]
	if !signs {
		return Statement{}, fmt.Errorf("%w, and this is its %s", errAlgorithm, content.Algorithm())
	}

	bundle, err := inner.ReadBundle(signature)

	switch {
	case errors.Is(err, inner.ErrKeyed):
		return Statement{}, refusal.Of(errKey)
	case err != nil:
		return Statement{}, refusal.Of(fmt.Errorf("sigstore: not a bundle: %w", err))
	}

	signer, stated, err := inner.Believed(*a.root, inner.Witnesses(a.needs), bundle, hash, content.Bytes())
	if err != nil {
		return Statement{}, refusal.Of(fmt.Errorf("sigstore: %w", err))
	}

	if err = publisher(Signer(signer)); err != nil {
		return Statement{}, refusal.Of(fmt.Errorf("%w: %w", errNotPublisher, err))
	}

	return Statement(stated), nil
}
