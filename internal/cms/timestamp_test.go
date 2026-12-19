package cms_test

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"testing"
	"time"

	"go.farcloser.world/trust/internal/cms"
	"go.farcloser.world/trust/internal/cms/cmstest"
)

// stamped is a signature by a certificate that has expired since, dated by an
// authority while the certificate was valid, unless the options say otherwise.
func stamped(
	t *testing.T,
	signer, authority *cmstest.Chain,
	opts cmstest.StampOptions,
) []byte {
	t.Helper()

	if opts.At.IsZero() {
		opts.At = time.Now().Add(-30 * time.Minute)
	}

	return sign(t, signer, cmstest.SignOptions{
		Stamp: func(signature []byte) ([]byte, error) { return authority.Stamp(signature, opts) },
	})
}

// expired is a signer whose certificate was valid from an hour ago to a minute
// ago.
func expired(t *testing.T) *cmstest.Chain {
	t.Helper()

	return chain(t, cmstest.Options{NotAfter: time.Now().Add(-time.Minute)})
}

func TestADatedSignatureOutlivesItsCertificate(t *testing.T) {
	t.Parallel()

	signer, authority := expired(t), chain(t, cmstest.Options{Timestamping: true})
	trusted := cms.Authority{Fingerprint: cms.Fingerprint(authority.Root)}

	for name, opts := range map[string]cmstest.StampOptions{
		"the certificate named by its SHA-256": {},
		"the certificate named by its SHA-1":   {SHA1: true},
	} {
		signature := stamped(t, signer, authority, opts)

		// Held to today, the certificate has expired.
		_, err := cms.Verify(cms.Bytes(content), signature, nil, cms.Fingerprint(signer.Root), time.Now())
		if !errors.Is(err, cms.ErrChain) {
			t.Errorf("%s, undated: got %v, want a chain refused", name, err)
		}

		verified, err := cms.VerifyDated(
			cms.Bytes(content), signature, nil, cms.Fingerprint(signer.Root), trusted, time.Now(),
		)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		if !verified.Signer.Equal(signer.Leaf) || time.Since(verified.Dated) < 29*time.Minute {
			t.Errorf("%s: signer %s, dated %s", name, verified.Signer.Subject, verified.Dated)
		}
	}

	// The authority's root may be given, when the timestamp does not carry it:
	// it is the pin that makes it trusted.
	signature := stamped(t, signer, authority, cmstest.StampOptions{})
	given := cms.Authority{Roots: []*x509.Certificate{authority.Root}, Fingerprint: cms.Fingerprint(authority.Root)}

	if _, err := cms.VerifyDated(
		cms.Bytes(content), signature, nil, cms.Fingerprint(signer.Root), given, time.Now(),
	); err != nil {
		t.Errorf("with the authority's root given: %v", err)
	}
}

func TestADatedSignatureIsRefused(t *testing.T) {
	t.Parallel()

	signer, authority := expired(t), chain(t, cmstest.Options{Timestamping: true})
	trusted := cms.Authority{Fingerprint: cms.Fingerprint(authority.Root)}
	lax := chain(t, cmstest.Options{Timestamping: true, NotCritical: true})
	busy := chain(t, cmstest.Options{Timestamping: true, Besides: []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 3}}})
	odd := chain(t, cmstest.Options{Timestamping: true, Besides: []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 99999, 2}}})

	for name, test := range map[string]struct {
		signature []byte
		trusted   cms.Authority
		want      error
	}{
		"no timestamp": {
			signature: sign(t, signer, cmstest.SignOptions{}), trusted: trusted, want: cms.ErrTimestamp,
		},
		"a timestamp of another signature": {
			signature: stamped(t, signer, authority, cmstest.StampOptions{OfAnother: true}),
			trusted:   trusted, want: cms.ErrSignature,
		},
		"a time before the certificate": {
			signature: stamped(t, signer, authority, cmstest.StampOptions{At: time.Now().Add(-2 * time.Hour)}),
			trusted:   trusted, want: cms.ErrChain,
		},
		"a time after the certificate": {
			signature: stamped(t, signer, authority, cmstest.StampOptions{At: time.Now().Add(-10 * time.Second)}),
			trusted:   trusted, want: cms.ErrChain,
		},
		"a time yet to come": {
			signature: stamped(t, signer, authority, cmstest.StampOptions{At: time.Now().Add(time.Hour)}),
			trusted:   trusted, want: cms.ErrSignature,
		},
		"an authority that is not the one pinned": {
			signature: stamped(t, signer, authority, cmstest.StampOptions{}),
			trusted:   cms.Authority{Fingerprint: cms.Fingerprint(signer.Root)}, want: cms.ErrChain,
		},
		"a timestamp by a certificate for code signing": {
			// The signer's own authority, pinned to date: its certificates
			// are not for that.
			signature: stamped(t, signer, chain(t, cmstest.Options{}), cmstest.StampOptions{}),
			trusted:   trusted, want: cms.ErrChain,
		},
		"a timestamp by a certificate whose usage is not critical": {
			signature: stamped(t, signer, lax, cmstest.StampOptions{}),
			trusted:   cms.Authority{Fingerprint: cms.Fingerprint(lax.Root)}, want: cms.ErrChain,
		},
		"a timestamp by a certificate for timestamping and code signing": {
			signature: stamped(t, signer, busy, cmstest.StampOptions{}),
			trusted:   cms.Authority{Fingerprint: cms.Fingerprint(busy.Root)}, want: cms.ErrChain,
		},
		"a timestamp by a certificate for timestamping and a usage unknown": {
			signature: stamped(t, signer, odd, cmstest.StampOptions{}),
			trusted:   cms.Authority{Fingerprint: cms.Fingerprint(odd.Root)}, want: cms.ErrChain,
		},
		"a timestamp that names another certificate": {
			signature: stamped(t, signer, authority, cmstest.StampOptions{AnotherCertificate: true}),
			trusted:   trusted, want: cms.ErrSignature,
		},
		"a timestamp that names no certificate": {
			signature: stamped(t, signer, authority, cmstest.StampOptions{NoCertificate: true}),
			trusted:   trusted, want: cms.ErrShape,
		},
		"a fingerprint that is none": {
			signature: stamped(t, signer, authority, cmstest.StampOptions{}),
			trusted:   cms.Authority{Fingerprint: "sectigo"}, want: cms.ErrFingerprint,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := cms.VerifyDated(
				cms.Bytes(content), test.signature, nil, cms.Fingerprint(signer.Root), test.trusted, time.Now(),
			)
			if !errors.Is(err, test.want) {
				t.Fatalf("got %v, want %v", err, test.want)
			}
		})
	}
}

// TestACertificateWhoseKeyIsNotForSignaturesDidNotSign: a certificate may say
// what its key is for. One that says so, and not signatures, signed nothing,
// content or timestamp. One that does not say may sign.
func TestACertificateWhoseKeyIsNotForSignaturesDidNotSign(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]cmstest.Options{
		"signatures":              {KeyUsage: x509.KeyUsageDigitalSignature},
		"commitment to content":   {KeyUsage: x509.KeyUsageContentCommitment},
		"signatures among others": {KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment},
		"nothing it says":         {NoKeyUsage: true},
	} {
		held(t, name, test, nil)
	}

	for name, test := range map[string]cmstest.Options{
		"the encipherment of keys":    {KeyUsage: x509.KeyUsageKeyEncipherment},
		"the signing of certificates": {KeyUsage: x509.KeyUsageCertSign},
		"nothing, as it says":         {EmptyKeyUsage: true},
	} {
		held(t, name, test, cms.ErrChain)
	}
}

// held asks whether a certificate whose key is for what the options say
// signs, content and a timestamp.
func held(t *testing.T, name string, opts cmstest.Options, want error) {
	t.Helper()

	signer := chain(t, opts)

	_, err := cms.Verify(
		cms.Bytes(content), sign(t, signer, cmstest.SignOptions{}), nil, cms.Fingerprint(signer.Root), time.Now(),
	)
	if !errors.Is(err, want) {
		t.Errorf("content signed with a key for %s: got %v, want %v", name, err, want)
	}

	signer = expired(t)
	opts.Timestamping = true
	authority := chain(t, opts)

	_, err = cms.VerifyDated(
		cms.Bytes(content), stamped(t, signer, authority, cmstest.StampOptions{}), nil,
		cms.Fingerprint(signer.Root), cms.Authority{Fingerprint: cms.Fingerprint(authority.Root)}, time.Now(),
	)
	if !errors.Is(err, want) {
		t.Errorf("a timestamp signed with a key for %s: got %v, want %v", name, err, want)
	}
}
