// Package cms tells whether the publisher a program pins by its certificate
// signed some content: a detached CMS signature (RFC 5652, the PKCS#7 file a
// vendor publishes beside a download) by a code-signing certificate.
//
// A certificate authority's root vouches for every customer it sold a
// certificate to, so the root alone pins nobody. The pin is the root, by the
// SHA-256 of its certificate, and the publisher's name as its certificate
// writes it: common name and organization.
//
//	publisher, err := cms.ParsePublisher(cms.Pin{Root: root, CommonName: name, Organization: organization})
//	// ...
//	err = publisher.Signed(content, signature, time.Now())
//
// The time is the caller's to give: nothing here reads a clock. A certificate
// lasts a year or three, and what it signed is used for longer; a pin that
// names a timestamp authority's root too holds the certificate to the time
// that authority says the signature was made (RFC 3161), for as long as the
// authority is believed.
//
// The certificate a pin names is the only one trusted, and a chain is held
// to end at it. It is an authority's root or one of its intermediates: an
// intermediate vouches for fewer, and the chain stops at it, so the root it
// was issued under need not be carried or served.
//
// No root is looked for in the system's store, and no revocation is read.
package cms

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"go.farcloser.world/trust"
	wire "go.farcloser.world/trust/internal/cms"
	"go.farcloser.world/trust/internal/refusal"
)

var (
	errNoPublisher = errors.New("cms: no publisher is pinned")
	errNoTime      = errors.New("cms: no time is given to hold the certificate to")
	errName        = errors.New("cms: a pin names the publisher by common name and organization, both")
	errAnother     = errors.New("signed by the certificate")
	errRoot        = errors.New("cms: not the SHA-256 of a root certificate, 64 hexadecimal digits")
)

//nolint:gochecknoglobals // an immutable identifier.
var oidCommonName = asn1.ObjectIdentifier{2, 5, 4, 3}

// Pin is who a program pins.
type Pin struct {
	// Root is the SHA-256, in hexadecimal, of the certificate the publisher's
	// certificate chains to: an authority's root, or an intermediate of its.
	Root string
	// CommonName and Organization are the publisher's, as its certificate
	// writes them: the one organization it names.
	CommonName, Organization string
	// TimestampRoot, when it is not empty, is the SHA-256 of the certificate
	// the timestamp authority's own chains to, its root or an intermediate
	// of its: the authority trusted to say when a signature was made. Only
	// a signature that authority dated is the publisher's then.
	TimestampRoot string
}

// Publisher is a pin read, with the certificates served for it. The zero
// value is nobody, and has signed nothing.
type Publisher struct {
	pin    Pin
	served []*x509.Certificate
}

// ParsePublisher reads a pin and refuses what is not one. It reads nothing
// else, so a pin is checked where it is written, before anything is fetched.
func ParsePublisher(pin Pin) (Publisher, error) {
	if pin.CommonName == "" || pin.Organization == "" {
		return Publisher{}, errName
	}

	roots := []*string{&pin.Root}
	if pin.TimestampRoot != "" {
		roots = append(roots, &pin.TimestampRoot)
	}

	for _, root := range roots {
		if len(*root) != fingerprintDigits || strings.Trim(*root, "0123456789abcdefABCDEF") != "" {
			return Publisher{}, fmt.Errorf("%w: %q", errRoot, *root)
		}

		*root = strings.ToLower(*root)
	}

	return Publisher{pin: pin}, nil
}

const fingerprintDigits = 64

// Roots is the publisher with the certificates of served added to those a
// pinned certificate is looked for among: a file an authority publishes, as
// PEM, as DER or as a certificates-only PKCS#7. It refuses what is none. A
// signature may carry the certificate its pin names, and Roots is then not
// needed; it is called once for each file served otherwise, the timestamp
// authority's included. A certificate is trusted for the pin that names it,
// never for being served.
func (p Publisher) Roots(served []byte) (Publisher, error) {
	if p.pin.Root == "" {
		return Publisher{}, refusal.Of(errNoPublisher)
	}

	certificates, err := wire.ParseCertificates(served)
	if err != nil {
		return Publisher{}, refusal.Of(fmt.Errorf("cms: %w", err))
	}

	p.served = slices.Concat(p.served, certificates)

	return p, nil
}

// Signed reports whether signature, a detached CMS signature as the
// publisher serves it, in DER, is over content by a code-signing certificate
// that bears the name pinned and chains to the certificate pinned. One of
// several signers is enough, wherever it comes among them. A certificate
// bears the name when it has one common name and one organization, those
// pinned.
//
// The certificate is held to now, the present as the caller gives it. When
// the pin names a timestamp authority, it is held to the time that authority
// dated the signature instead, which is not after now, and a signature the
// authority did not date is refused.
//
// It returns nil when the signature is the publisher's, an error that is
// [trust.ErrRefused] when it is not, and the content's own error when
// the content could not be read.
func (p Publisher) Signed(content trust.Content, signature []byte, now time.Time) error {
	switch {
	case p.pin.Root == "":
		return refusal.Of(errNoPublisher)
	// A chain verified at no time is verified at the clock's.
	case now.IsZero():
		return refusal.Of(errNoTime)
	}

	var unread error

	reading := func(into io.Writer) error {
		err := content(into)
		if err != nil {
			unread = err
		}

		return err
	}

	var authority *wire.Authority

	if p.pin.TimestampRoot != "" {
		authority = &wire.Authority{Roots: p.served, Fingerprint: p.pin.TimestampRoot}
	}

	_, err := wire.VerifyHeldBy(reading, signature, p.served, p.pin.Root, p.named, authority, now)

	switch {
	case err == nil:
		return nil
	case unread != nil:
		return fmt.Errorf("cms: reading the content: %w", unread)
	default:
		return refusal.Of(fmt.Errorf("cms: %w", err))
	}
}

// named refuses a certificate that does not bear the name pinned: one common
// name, the one pinned, and the one organization pinned.
func (p Publisher) named(signer *x509.Certificate) error {
	subject := signer.Subject
	names := 0

	// CommonName is the last of them: a certificate of two would pass under
	// the second, whatever the first says.
	for _, attr := range subject.Names {
		if attr.Type.Equal(oidCommonName) {
			names++
		}
	}

	if names != 1 || subject.CommonName != p.pin.CommonName ||
		!slices.Equal(subject.Organization, []string{p.pin.Organization}) {
		return fmt.Errorf("%w of %q, not of %q (%q)", errAnother, whole(signer), p.pin.CommonName, p.pin.Organization)
	}

	return nil
}

// whole is a certificate's subject with every name it bears: pkix.Name
// writes one of each kind.
func whole(signer *x509.Certificate) string {
	var names pkix.RDNSequence

	if _, err := asn1.Unmarshal(signer.RawSubject, &names); err != nil {
		return signer.Subject.String()
	}

	return names.String()
}
