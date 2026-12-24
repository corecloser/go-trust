package cms_test

import (
	"bytes"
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

// issues are the options of an authority whose certificate is for timestamping
// alone, critically, and may issue others: its key is for both.
func issues() cmstest.Options {
	return cmstest.Options{
		Timestamping: true, Issues: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}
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

// A timestamp is yet to come when it states a time after the present given,
// and not when it states that very second.
func TestADatedSignatureIsHeldToThePresentGiven(t *testing.T) {
	t.Parallel()

	signer, authority := chain(t, cmstest.Options{}), chain(t, cmstest.Options{Timestamping: true})
	trusted := cms.Authority{Fingerprint: cms.Fingerprint(authority.Root)}
	stated := time.Now().Add(-30 * time.Minute).Truncate(time.Second)
	signature := stamped(t, signer, authority, cmstest.StampOptions{At: stated})

	for name, test := range map[string]struct {
		now  time.Time
		want error
	}{
		"the second it states": {stated, nil},
		"the second before":    {stated.Add(-time.Second), cms.ErrSignature},
	} {
		_, err := cms.VerifyDated(
			cms.Bytes(content), signature, nil, cms.Fingerprint(signer.Root), trusted, test.now,
		)
		if !errors.Is(err, test.want) {
			t.Errorf("held to %s: got %v, want %v", name, err, test.want)
		}
	}
}

func TestADatedSignatureIsRefused(t *testing.T) {
	t.Parallel()

	signer, authority := expired(t), chain(t, cmstest.Options{Timestamping: true})
	trusted := cms.Authority{Fingerprint: cms.Fingerprint(authority.Root)}
	lax := chain(t, cmstest.Options{Timestamping: true, NotCritical: true})
	busy := chain(t, cmstest.Options{Timestamping: true, Besides: []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 3}}})
	odd := chain(t, cmstest.Options{Timestamping: true, Besides: []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 99999, 2}}})
	issuing := chain(t, issues())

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
		"a timestamp by a certificate that issues others": {
			signature: stamped(t, signer, issuing, cmstest.StampOptions{}),
			trusted:   cms.Authority{Fingerprint: cms.Fingerprint(issuing.Root)}, want: cms.ErrChain,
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

// answer is an authority's response to a request to date data: one that
// grants a timestamp of it, half an hour ago unless the options say
// otherwise.
func answer(t *testing.T, authority *cmstest.Chain, data []byte, opts cmstest.StampOptions) []byte {
	t.Helper()

	if opts.At.IsZero() {
		opts.At = time.Now().Add(-30 * time.Minute)
	}

	token, err := authority.Stamp(data, opts)
	if err != nil {
		t.Fatal(err)
	}

	return respond(t, 0, token)
}

func respond(t *testing.T, status int, token []byte) []byte {
	t.Helper()

	response, err := cmstest.Respond(status, token)
	if err != nil {
		t.Fatal(err)
	}

	return response
}

func TestATimestampResponseDatesWhatItIsOf(t *testing.T) {
	t.Parallel()

	authority := chain(t, cmstest.Options{Timestamping: true})
	pinned := cms.Authority{Fingerprint: cms.Fingerprint(authority.Root)}
	whole := cms.Authority{
		Roots:       []*x509.Certificate{authority.Leaf, authority.Intermediate, authority.Root},
		Fingerprint: cms.Fingerprint(authority.Root),
	}

	for name, test := range map[string]struct {
		response []byte
		trusted  cms.Authority
	}{
		"one that carries its certificates":      {answer(t, authority, content, cmstest.StampOptions{}), pinned},
		"one named by its SHA-1":                 {answer(t, authority, content, cmstest.StampOptions{SHA1: true}), pinned},
		"one of a digest under SHA-384":          {answer(t, authority, content, cmstest.StampOptions{SHA384: true}), pinned},
		"one of a digest under SHA-512":          {answer(t, authority, content, cmstest.StampOptions{SHA512: true}), pinned},
		"one that carries not the root, given":   {answer(t, authority, content, cmstest.StampOptions{OmitRoot: true}), whole},
		"one that carries no certificate, given": {answer(t, authority, content, cmstest.StampOptions{Bare: true}), whole},
	} {
		verified, err := cms.VerifyTimestamp(test.response, content, test.trusted)
		if err != nil {
			t.Errorf("%s: %v", name, err)

			continue
		}

		if !verified.Signer.Equal(authority.Leaf) || !verified.Root.Equal(authority.Root) ||
			time.Since(verified.Dated) < 29*time.Minute || time.Since(verified.Dated) > 31*time.Minute {
			t.Errorf("%s: signer %s, root %s, dated %s",
				name, verified.Signer.Subject, verified.Root.Subject, verified.Dated)
		}
	}
}

// A timestamp is held to its authority's certificate at the time it states,
// and not at the clock's: one by a certificate that has expired since dates,
// and one from before the certificate does not.
func TestATimestampIsHeldToItsCertificateAtTheTimeItStates(t *testing.T) {
	t.Parallel()

	gone := chain(t, cmstest.Options{Timestamping: true, NotAfter: time.Now().Add(-time.Minute)})

	if _, err := cms.VerifyTimestamp(
		answer(t, gone, content, cmstest.StampOptions{}), content,
		cms.Authority{Fingerprint: cms.Fingerprint(gone.Root)},
	); err != nil {
		t.Errorf("one by a certificate that has expired since: %v", err)
	}

	authority := chain(t, cmstest.Options{Timestamping: true})

	if _, err := cms.VerifyTimestamp(
		answer(t, authority, content, cmstest.StampOptions{At: time.Now().Add(-2 * time.Hour)}), content,
		cms.Authority{Fingerprint: cms.Fingerprint(authority.Root)},
	); !errors.Is(err, cms.ErrChain) {
		t.Errorf("one from before its certificate: got %v, want %v", err, cms.ErrChain)
	}
}

// No clock is read: a response that states a time yet to come dates as any
// other does. A signature that carries one is refused where a present is
// given, in VerifyDated.
func TestATimestampResponseIsHeldToNoClock(t *testing.T) {
	t.Parallel()

	authority := chain(t, cmstest.Options{Timestamping: true})
	stated := time.Now().Add(time.Hour).Truncate(time.Second)

	verified, err := cms.VerifyTimestamp(
		answer(t, authority, content, cmstest.StampOptions{At: stated}), content,
		cms.Authority{Fingerprint: cms.Fingerprint(authority.Root)},
	)
	if err != nil || !verified.Dated.Equal(stated) {
		t.Errorf("one yet to come: dated %s, %v: want %s", verified.Dated, err, stated)
	}
}

func TestATimestampResponseIsRefused(t *testing.T) {
	t.Parallel()

	authority, stranger := chain(t, cmstest.Options{Timestamping: true}), chain(t, cmstest.Options{Timestamping: true})
	pinned := cms.Authority{Fingerprint: cms.Fingerprint(authority.Root)}
	issuing := chain(t, issues())
	granted := answer(t, authority, content, cmstest.StampOptions{})

	token, err := authority.Stamp(content, cmstest.StampOptions{At: time.Now().Add(-30 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}

	for name, test := range map[string]struct {
		response []byte
		data     []byte
		trusted  cms.Authority
		want     error
	}{
		"of other data":                      {granted, []byte("other data"), pinned, cms.ErrSignature},
		"nothing":                            {nil, content, pinned, cms.ErrShape},
		"no response":                        {[]byte("no response"), content, pinned, cms.ErrShape},
		"a token, with no response":          {token, content, pinned, cms.ErrShape},
		"a response and a byte more":         {append(bytes.Clone(granted), 0), content, pinned, cms.ErrShape},
		"a response cut short":               {granted[:len(granted)-1], content, pinned, cms.ErrShape},
		"one granted with changes":           {respond(t, 1, token), content, pinned, cms.ErrTimestamp},
		"one refused":                        {respond(t, 2, nil), content, pinned, cms.ErrTimestamp},
		"one refused, with a token":          {respond(t, 2, token), content, pinned, cms.ErrTimestamp},
		"one granted, with no token":         {respond(t, 0, nil), content, pinned, cms.ErrTimestamp},
		"one granted, with what is no token": {respond(t, 0, []byte{0x04, 0x01, 0x00}), content, pinned, cms.ErrShape},
		"one of a digest under SHA-1": {
			answer(t, authority, content, cmstest.StampOptions{SHA1Digest: true}), content, pinned, cms.ErrShape,
		},
		"a stranger's": {answer(t, stranger, content, cmstest.StampOptions{}), content, pinned, cms.ErrChain},
		"one by a certificate that issues others": {
			answer(t, issuing, content, cmstest.StampOptions{}), content,
			cms.Authority{Fingerprint: cms.Fingerprint(issuing.Root)},
			cms.ErrChain,
		},
		"one that carries no certificate, none given": {
			answer(t, authority, content, cmstest.StampOptions{Bare: true}), content, pinned, cms.ErrChain,
		},
		"one that carries no certificate, the root alone given": {
			answer(t, authority, content, cmstest.StampOptions{Bare: true}), content,
			cms.Authority{Roots: []*x509.Certificate{authority.Root}, Fingerprint: cms.Fingerprint(authority.Root)},
			cms.ErrChain,
		},
		"one that names no certificate": {
			answer(t, authority, content, cmstest.StampOptions{NoCertificate: true}), content, pinned, cms.ErrShape,
		},
		"one its authority signed twice": {
			answer(t, authority, content, cmstest.StampOptions{Twice: true}), content, pinned, cms.ErrShape,
		},
		"under a fingerprint that is none": {granted, content, cms.Authority{Fingerprint: "sectigo"}, cms.ErrFingerprint},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if _, err := cms.VerifyTimestamp(
				test.response,
				test.data,
				test.trusted,
			); !errors.Is(
				err,
				test.want,
			) {
				t.Fatalf("got %v, want %v", err, test.want)
			}
		})
	}
}
