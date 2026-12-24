package sigstore

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"time"
)

var (
	errNotCertified = errors.New(
		"no certificate authority of the trusted root issued the certificate, good at that time",
	)
	errNoTime    = errors.New("the certificate is held to no time")
	errNoSubject = errors.New("the certificate names not exactly one subject, as a URI or an email address")
	errSaid      = errors.New("the certificate says something that is no string")
)

// Holds tells whether a time is within what a key or an authority is trusted
// for, the bounds included.
func (s Span) Holds(at time.Time) bool {
	// A zero start is before any time there is: only the end needs opening.
	return !at.Before(s.Start) && (s.End.IsZero() || !at.After(s.End))
}

// Certified tells whether a certificate authority of a trusted root issued a
// certificate to sign code with, that was good at a time: the authority
// trusted at that time, and every certificate up to its root valid then.
// The time is the one the signature is dated at, not the present one: a
// signer's certificate is good for minutes. No time at all is refused.
func Certified(root Root, certificate *x509.Certificate, when time.Time) error {
	if certificate == nil {
		return errNoCertificate
	}

	// x509 takes no time for the present one, and so would a span with no
	// start.
	if when.IsZero() {
		return errNoTime
	}

	var last error

	for _, certifier := range root.Certifiers {
		if !certifier.Valid.Holds(when) || len(certifier.Chain) == 0 {
			continue
		}

		// The trusted root lists an authority's certificates from the one
		// that signs to its root: only the last is trusted on its own.
		ends := len(certifier.Chain) - 1
		roots, between := x509.NewCertPool(), x509.NewCertPool()

		roots.AddCert(certifier.Chain[ends])

		for _, each := range certifier.Chain[:ends] {
			between.AddCert(each)
		}

		_, err := certificate.Verify(x509.VerifyOptions{
			CurrentTime:   when,
			Roots:         roots,
			Intermediates: between,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		})
		if err == nil {
			return nil
		}

		last = err
	}

	if last != nil {
		return fmt.Errorf("%w: %w", errNotCertified, last)
	}

	return errNotCertified
}

// Signer is what a certificate says of who holds its key. Subject is in
// every certificate. Issuer is in those of a sigstore that names who the
// signer proved an identity to; the others are what an issuer states of a
// build, under the names Fulcio gives them. Each is empty when the
// certificate does not say.
type Signer struct {
	Issuer  string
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

// fulcio is the arc Fulcio's certificate extensions are under: each is this
// and one more number.
func fulcio() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1} }

// The issuer as Fulcio first said it: the text itself, and not a string of
// DER as every later extension is.
const issuerAsText = 1

// said is where each of Fulcio's extensions is read to, by its last number.
func (s *Signer) said() map[int]*string {
	return map[int]*string{
		8:  &s.Issuer,
		9:  &s.BuildSignerURI,
		10: &s.BuildSignerDigest,
		11: &s.RunnerEnvironment,
		12: &s.SourceRepositoryURI,
		13: &s.SourceRepositoryDigest,
		14: &s.SourceRepositoryRef,
		15: &s.SourceRepositoryIdentifier,
		16: &s.SourceRepositoryOwnerURI,
		17: &s.SourceRepositoryOwnerIdentifier,
		18: &s.BuildConfigURI,
		19: &s.BuildConfigDigest,
		20: &s.BuildTrigger,
		21: &s.RunInvocationURI,
		22: &s.SourceRepositoryVisibilityAtSigning,
	}
}

// ReadSigner reads what a certificate says of who holds its key. The subject
// is the one name the certificate is for, a URI or an email address: a
// certificate for several, or for a name of another kind, is refused. The
// issuer is read from the extension that has it as a string of DER, and
// from the older one, which has it as text, when the newer is not there or
// says nothing: the newer wins where both speak, in whichever order.
func ReadSigner(certificate *x509.Certificate) (Signer, error) {
	if certificate == nil {
		return Signer{}, errNoCertificate
	}

	var read Signer

	switch {
	case len(certificate.URIs)+len(certificate.EmailAddresses) != 1,
		len(certificate.DNSNames)+len(certificate.IPAddresses) != 0:
		return Signer{}, errNoSubject
	case len(certificate.URIs) == 1:
		read.Subject = certificate.URIs[0].String()
	default:
		read.Subject = certificate.EmailAddresses[0]
	}

	var (
		arc    = fulcio()
		said   = read.said()
		asText string
	)

	for _, extension := range certificate.Extensions {
		if len(extension.Id) != len(arc)+1 || !extension.Id[:len(arc)].Equal(arc) {
			continue
		}

		last := extension.Id[len(arc)]

		if last == issuerAsText {
			asText = string(extension.Value)

			continue
		}

		into, known := said[last]
		if !known {
			continue
		}

		rest, err := asn1.Unmarshal(extension.Value, into)
		if err != nil || len(rest) != 0 {
			return Signer{}, fmt.Errorf("%w: %s", errSaid, extension.Id)
		}
	}

	if read.Issuer == "" {
		read.Issuer = asText
	}

	return read, nil
}
