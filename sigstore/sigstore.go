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
	"encoding/json"
	"errors"
	"fmt"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"go.farcloser.world/integrity/digest"

	"go.farcloser.world/trust/internal/refusal"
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
	verifier *verify.Verifier
}

// ParseAuthority reads a pin: the trusted root of a sigstore, as its
// trusted_root.json, and the proof asked of a signature. It refuses what is
// no trusted root, one with no certificate authority, and a proof that dates
// nothing. It reads nothing else, so a pin is checked where it is written.
func ParseAuthority(trustedRoot []byte, needs Proof) (Authority, error) {
	material, err := root.NewTrustedRootFromJSON(trustedRoot)
	if err != nil {
		return Authority{}, fmt.Errorf("sigstore: the trusted root pinned is none: %w", err)
	}

	if len(material.FulcioCertificateAuthorities()) == 0 {
		return Authority{}, errNoCertifier
	}

	var options []verify.VerifierOption

	for _, option := range []struct {
		threshold int
		with      func(int) verify.VerifierOption
	}{
		{needs.CertificateLogs, verify.WithSignedCertificateTimestamps},
		{needs.Logs, verify.WithTransparencyLog},
		{needs.Timestamps, verify.WithSignedTimestamps},
		{needs.Times, verify.WithObserverTimestamps},
	} {
		switch {
		case option.threshold < 0:
			return Authority{}, fmt.Errorf("%w: %+v", errProof, needs)
		case option.threshold > 0:
			options = append(options, option.with(option.threshold))
		}
	}

	if needs.Timestamps == 0 && needs.Times == 0 {
		return Authority{}, fmt.Errorf("%w: %+v", errProof, needs)
	}

	verifier, err := verify.NewVerifier(material, options...)
	if err != nil {
		return Authority{}, fmt.Errorf("sigstore: %w", err)
	}

	return Authority{verifier: verifier}, nil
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
	case a.verifier == nil:
		return Statement{}, refusal.Of(errNoAuthority)
	// With nobody to hold the signer to, any signer would do.
	case publisher == nil:
		return Statement{}, refusal.Of(errNoPublisher)
	case content.IsZero():
		return Statement{}, errNoContent
	}

	if named := content.Algorithm(); named != digest.SHA256 && named != digest.SHA384 && named != digest.SHA512 {
		return Statement{}, fmt.Errorf("%w, and this is its %s", errAlgorithm, named)
	}

	var read bundle.Bundle

	if err := read.UnmarshalJSON(signature); err != nil {
		return Statement{}, refusal.Of(fmt.Errorf("sigstore: not a bundle: %w", err))
	}

	// The identity is the caller's to judge, claim by claim: the policy
	// here holds the bundle to the content alone.
	result, err := a.verifier.Verify(&read, verify.NewPolicy(
		verify.WithArtifactDigest(string(content.Algorithm()), content.Bytes()),
		verify.WithoutIdentitiesUnsafe(),
	))
	if err != nil {
		return Statement{}, refusal.Of(fmt.Errorf("sigstore: %w", err))
	}

	if result.Signature == nil || result.Signature.Certificate == nil {
		return Statement{}, refusal.Of(errKey)
	}

	holder := result.Signature.Certificate

	err = publisher(Signer{
		Issuer:                              holder.Issuer,
		Subject:                             holder.SubjectAlternativeName,
		BuildSignerURI:                      holder.BuildSignerURI,
		BuildSignerDigest:                   holder.BuildSignerDigest,
		RunnerEnvironment:                   holder.RunnerEnvironment,
		SourceRepositoryURI:                 holder.SourceRepositoryURI,
		SourceRepositoryDigest:              holder.SourceRepositoryDigest,
		SourceRepositoryRef:                 holder.SourceRepositoryRef,
		SourceRepositoryIdentifier:          holder.SourceRepositoryIdentifier,
		SourceRepositoryOwnerURI:            holder.SourceRepositoryOwnerURI,
		SourceRepositoryOwnerIdentifier:     holder.SourceRepositoryOwnerIdentifier,
		BuildConfigURI:                      holder.BuildConfigURI,
		BuildConfigDigest:                   holder.BuildConfigDigest,
		BuildTrigger:                        holder.BuildTrigger,
		RunInvocationURI:                    holder.RunInvocationURI,
		SourceRepositoryVisibilityAtSigning: holder.SourceRepositoryVisibilityAtSigning,
	})
	if err != nil {
		return Statement{}, refusal.Of(fmt.Errorf("%w: %w", errNotPublisher, err))
	}

	if result.Statement == nil {
		return Statement{}, nil
	}

	// The statement the verification read holds every number as a float64,
	// and encoding it anew would not always give the predicate signed back.
	// Its members are read from the payload by their exact names: the
	// verification refused a payload with a member twice, or one more.
	var signed map[string]json.RawMessage

	if err = json.Unmarshal(read.GetDsseEnvelope().GetPayload(), &signed); err != nil {
		return Statement{}, refusal.Of(fmt.Errorf("sigstore: the statement signed: %w", err))
	}

	stated := Statement{Type: result.Statement.GetPredicateType()}

	if predicate := signed["predicate"]; string(predicate) != "null" {
		stated.Predicate = predicate
	}

	return stated, nil
}
