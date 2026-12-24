package sigstore

import (
	"crypto"
	"errors"
	"fmt"
	"time"
)

var (
	errUndated         = errors.New("nothing asked for dates the signature")
	errFewLogs         = errors.New("fewer logs hold the signature than asked for")
	errFewTimestamps   = errors.New("fewer timestamp authorities dated the signature than asked for")
	errFewTimes        = errors.New("the signature is dated fewer times than asked for")
	errFewCertificates = errors.New("fewer certificate logs signed for the certificate than asked for")
)

// Witnesses is what a signature must come with to be believed, each a number
// of witnesses under a trusted root. A number below one asks for none.
type Witnesses struct {
	// CertificateLogs is how many certificate logs must have signed that
	// they logged the certificate.
	CertificateLogs int
	// Logs is how many logs must hold the signature.
	Logs int
	// Timestamps is how many timestamp authorities must have dated the
	// signature.
	Timestamps int
	// Times is how many times the signature must be dated in all: by a
	// timestamp authority, and by a log's own date for its entry, which
	// counts only when Logs asks for logs.
	Times int
}

// Believed tells whether a bundle's signature is to be believed over the
// content a digest names, under a trusted root: it comes with the witnesses
// asked for, a certificate authority issued its certificate, good at each
// time the signature is dated at, and the certificate's key signed the
// content. It returns what the certificate says of who signed, and what the
// signature states of the content. Who signed is the caller's to judge.
//
// Witnesses that ask for no timestamp and no time date nothing, and nothing
// is believed under them: a certificate is good for minutes, and a
// signature of no worth outside them.
//
// The certificate is held to every time a witness that counts dates the
// signature at, those beyond the number asked for included: a timestamp of
// an authority from outside the certificate's minutes refuses the bundle,
// whatever else dates it.
func Believed(root Root, needs Witnesses, bundle Bundle, hash crypto.Hash, digest []byte) (Signer, Statement, error) {
	times, err := timesOf(root, needs, bundle)
	if err != nil {
		return Signer{}, Statement{}, err
	}

	signer, err := ReadSigner(bundle.Certificate)
	if err != nil {
		return Signer{}, Statement{}, err
	}

	for _, at := range times {
		if err = Certified(root, bundle.Certificate, at); err != nil {
			return Signer{}, Statement{}, fmt.Errorf("at %s: %w", at.UTC().Format(time.RFC3339), err)
		}
	}

	if needs.CertificateLogs > 0 {
		var logs int

		if logs, err = Logged(root, bundle.Certificate); err != nil {
			return Signer{}, Statement{}, err
		}

		if logs < needs.CertificateLogs {
			return Signer{}, Statement{}, fmt.Errorf("%w: %d of %d", errFewCertificates, logs, needs.CertificateLogs)
		}
	}

	stated, err := Signed(bundle, hash, digest)
	if err != nil {
		return Signer{}, Statement{}, err
	}

	return signer, stated, nil
}

// timesOf is the times a signature is dated at, once it comes with the
// logs, the timestamp authorities and the times asked for: one at least.
func timesOf(root Root, needs Witnesses, bundle Bundle) ([]time.Time, error) {
	if needs.Timestamps < 1 && needs.Times < 1 {
		return nil, errUndated
	}

	var logged []time.Time

	if needs.Logs > 0 {
		logs, taken, err := Entered(root, bundle)
		if err != nil {
			return nil, err
		}

		if logs < needs.Logs {
			return nil, fmt.Errorf("%w: %d of %d", errFewLogs, logs, needs.Logs)
		}

		logged = taken
	}

	authorities, times, err := Dated(root, bundle)
	if err != nil {
		return nil, err
	}

	if authorities < needs.Timestamps {
		return nil, fmt.Errorf("%w: %d of %d", errFewTimestamps, authorities, needs.Timestamps)
	}

	// A log's date is a witness of the time only where times are asked
	// for: asked for timestamps alone, the authorities date the signature.
	if needs.Times > 0 {
		times = append(times, logged...)
	}

	if len(times) < needs.Times {
		return nil, fmt.Errorf("%w: %d of %d", errFewTimes, len(times), needs.Times)
	}

	return times, nil
}
