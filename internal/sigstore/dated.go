package sigstore

import (
	"crypto/x509"
	"slices"
	"time"

	"go.farcloser.world/trust/internal/cms"
)

// Dated tells how many timestamp authorities of a trusted root dated the
// bundle's signature, and when each says it was made. No clock is read: a
// time stated is held to no present.
//
// A timestamp that does not hold is passed over, and counts for nothing: one
// that is not an authority's response granting a timestamp of the bundle's
// signature, one no authority of the trusted root signed, and one stated at a
// time its authority was not trusted. So is a second one of an authority
// that dated the signature already: two authorities are two witnesses, and
// one twice is one.
func Dated(root Root, bundle Bundle) (int, []time.Time, error) {
	if (bundle.Message == nil) == (bundle.Envelope == nil) {
		return 0, nil, errContent
	}

	if len(bundle.Timestamps) > most {
		return 0, nil, errTooMany
	}

	signature := bundle.signature()

	var (
		authorities []string
		times       []time.Time
	)

	for _, response := range bundle.Timestamps {
		for _, authority := range root.Timestampers {
			stated, dated := authority.dated(response, signature)
			if !dated {
				continue
			}

			if !slices.Contains(authorities, authority.URI) {
				authorities = append(authorities, authority.URI)
				times = append(times, stated)
			}

			// The first authority that signed a timestamp is the one
			// it is of.
			break
		}
	}

	return len(authorities), times, nil
}

// signature is the bundle's signature, which a timestamp is of: of the
// content's digest for a message, and of the envelope's payload and type for
// an envelope.
func (b *Bundle) signature() []byte {
	if b.Message != nil {
		return b.Message.Signature
	}

	return b.Envelope.Signature
}

// dated tells whether the authority granted a timestamp of a signature, by
// its response, at a time it is trusted for, and that time.
//
// The last certificate of its chain is the root a timestamp's signer chains
// to, and one that issues certificates: an authority whose last certificate
// does not has no root, and dated nothing, a timestamp that certificate
// signed included. The first, when it does not issue certificates, is the
// one the authority signs with: a timestamp by any other is not its own,
// whatever it chains to.
func (c *Certifier) dated(response, signature []byte) (time.Time, bool) {
	if len(c.Chain) == 0 || !c.Chain[len(c.Chain)-1].IsCA {
		return time.Time{}, false
	}

	var signs *x509.Certificate

	if first := c.Chain[0]; !first.IsCA {
		signs = first
	}

	verified, err := cms.VerifyTimestamp(response, signature, cms.Authority{
		Roots:       c.Chain,
		Fingerprint: cms.Fingerprint(c.Chain[len(c.Chain)-1]),
	})
	if err != nil {
		return time.Time{}, false
	}

	if signs != nil && !verified.Signer.Equal(signs) {
		return time.Time{}, false
	}

	return verified.Dated, c.Valid.Holds(verified.Dated)
}
