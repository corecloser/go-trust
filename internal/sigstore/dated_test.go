package sigstore_test

import (
	"crypto/x509"
	"slices"
	"sync"
	"testing"
	"time"

	"go.farcloser.world/trust/internal/cms/cmstest"
	"go.farcloser.world/trust/internal/sigstore"
)

// The signature the timestamps of these tests are of.
func dateable() []byte {
	return []byte("a signature to date")
}

// timestamper is a timestamp authority: a root, an intermediate, and the
// certificate it signs with.
func timestamper(t *testing.T) *cmstest.Chain {
	t.Helper()

	made, err := cmstest.NewChain(cmstest.Options{Timestamping: true})
	if err != nil {
		t.Fatal(err)
	}

	return made
}

// listed is what a trusted root has of an authority, under a name: the
// certificate it signs with first, its root last.
func listed(uri string, of *cmstest.Chain) sigstore.Certifier {
	return sigstore.Certifier{URI: uri, Chain: []*x509.Certificate{of.Leaf, of.Intermediate, of.Root}}
}

// half is the time the timestamps of these tests state when they state no
// other: half an hour ago, to the second. The clock is asked once: asked
// again, it gives another second to the test that runs across one.
//
//nolint:gochecknoglobals // the one time every test of the package stamps and expects.
var half = sync.OnceValue(func() time.Time {
	return time.Now().Add(-30 * time.Minute).UTC().Truncate(time.Second)
})

// response is an authority's response that grants a timestamp of a
// signature, half an hour ago unless the options say otherwise.
func response(t *testing.T, by *cmstest.Chain, signature []byte, opts cmstest.StampOptions) []byte {
	t.Helper()

	if opts.At.IsZero() {
		opts.At = half()
	}

	token, err := by.Stamp(signature, opts)
	if err != nil {
		t.Fatal(err)
	}

	return answered(t, 0, token)
}

// answered is an authority's response of a status, with a token or none.
func answered(t *testing.T, status int, token []byte) []byte {
	t.Helper()

	made, err := cmstest.Respond(status, token)
	if err != nil {
		t.Fatal(err)
	}

	return made
}

// message is a bundle of a message signature with timestamps.
func message(signature []byte, stamps ...[]byte) sigstore.Bundle {
	return sigstore.Bundle{Message: &sigstore.Message{Signature: signature}, Timestamps: stamps}
}

func TestTheAuthoritiesThatDatedASignatureAreCounted(t *testing.T) {
	t.Parallel()

	first, second, stranger := timestamper(t), timestamper(t),
		timestamper(t)

	renewed, err := first.Peer(cmstest.Options{Timestamping: true})
	if err != nil {
		t.Fatal(err)
	}

	signature := dateable()
	stamp := response(t, first, signature, cmstest.StampOptions{})
	earlier := half().Add(-10 * time.Minute)
	stampEarlier := response(t, first, signature, cmstest.StampOptions{At: earlier})
	stampSecond := response(t, second, signature, cmstest.StampOptions{At: earlier})
	bare := response(t, first, signature, cmstest.StampOptions{Bare: true})

	one := sigstore.Root{Timestampers: []sigstore.Certifier{listed("first", first)}}
	two := sigstore.Root{Timestampers: []sigstore.Certifier{listed("first", first), listed("second", second)}}

	within := func(span sigstore.Span) sigstore.Root {
		bounded := listed("first", first)
		bounded.Valid = span

		return sigstore.Root{Timestampers: []sigstore.Certifier{bounded}}
	}

	chained := func(chain ...*x509.Certificate) sigstore.Root {
		return sigstore.Root{Timestampers: []sigstore.Certifier{{URI: "first", Chain: chain}}}
	}

	for name, test := range map[string]struct {
		root   sigstore.Root
		bundle sigstore.Bundle
		want   []time.Time
	}{
		"by one authority": {one, message(signature, stamp), []time.Time{half()}},
		"of an envelope's signature": {
			one,
			sigstore.Bundle{Envelope: &sigstore.Envelope{Signature: signature}, Timestamps: [][]byte{stamp}},
			[]time.Time{half()},
		},
		"under SHA-384": {
			one, message(signature, response(t, first, signature, cmstest.StampOptions{SHA384: true})),
			[]time.Time{half()},
		},
		"under SHA-512": {
			one, message(signature, response(t, first, signature, cmstest.StampOptions{SHA512: true})),
			[]time.Time{half()},
		},
		"by two authorities": {two, message(signature, stamp, stampSecond), []time.Time{half(), earlier}},
		"by two authorities, the second first": {
			two, message(signature, stampSecond, stamp), []time.Time{earlier, half()},
		},
		"by one of two authorities": {two, message(signature, stampSecond), []time.Time{earlier}},
		"twice by one authority":    {one, message(signature, stampEarlier, stamp), []time.Time{earlier}},
		"the same timestamp twice":  {one, message(signature, stamp, stamp), []time.Time{half()}},
		"by one authority under two certificates": {
			sigstore.Root{Timestampers: []sigstore.Certifier{listed("first", first), listed("first", renewed)}},
			message(signature, stamp, response(t, renewed, signature, cmstest.StampOptions{At: earlier})),
			[]time.Time{half()},
		},
		"by an authority listed twice, under two names": {
			sigstore.Root{Timestampers: []sigstore.Certifier{listed("first", first), listed("again", first)}},
			message(signature, stamp, stampEarlier),
			[]time.Time{half()},
		},
		"by an authority that lists its root alone": {
			chained(first.Root), message(signature, stamp), []time.Time{half()},
		},
		"by an authority that lists not what it signs with": {
			chained(first.Intermediate, first.Root), message(signature, stamp), []time.Time{half()},
		},
		"by an authority that lists not its intermediate, which the timestamp carries": {
			chained(first.Leaf, first.Root), message(signature, stamp), []time.Time{half()},
		},
		// The last certificate listed is the one trusted, whatever issued it.
		"by an authority whose last certificate is not a root": {
			chained(first.Leaf, first.Intermediate), message(signature, stamp), []time.Time{half()},
		},
		"with a timestamp that carries no certificate": {one, message(signature, bare), []time.Time{half()}},
		"with a timestamp that carries not the root": {
			one, message(signature, response(t, first, signature, cmstest.StampOptions{OmitRoot: true})),
			[]time.Time{half()},
		},
		"at the time the authority is trusted from": {
			within(sigstore.Span{Start: half()}), message(signature, stamp), []time.Time{half()},
		},
		"at the time the authority is trusted until": {
			within(sigstore.Span{End: half()}), message(signature, stamp), []time.Time{half()},
		},
		"by the second listing of an authority, trusted when the first was not": {
			sigstore.Root{Timestampers: []sigstore.Certifier{
				{URI: "first", Chain: one.Timestampers[0].Chain, Valid: sigstore.Span{End: half().Add(-time.Second)}},
				{URI: "first", Chain: one.Timestampers[0].Chain, Valid: sigstore.Span{Start: half()}},
			}},
			message(signature, stamp),
			[]time.Time{half()},
		},
		"beside a timestamp that is none": {
			one, message(signature, []byte("none"), stamp, answered(t, 2, nil)), []time.Time{half()},
		},
		"beside a stranger's": {
			one, message(signature, response(t, stranger, signature, cmstest.StampOptions{}), stamp),
			[]time.Time{half()},
		},

		"with no timestamp":    {one, message(signature), nil},
		"with no authority":    {sigstore.Root{}, message(signature, stamp), nil},
		"by a stranger":        {one, message(signature, response(t, stranger, signature, cmstest.StampOptions{})), nil},
		"of another signature": {one, message([]byte("another signature"), stamp), nil},
		"of another signature, as said": {
			one, message(signature, response(t, first, signature, cmstest.StampOptions{OfAnother: true})), nil,
		},
		"a second before the authority is trusted": {
			within(sigstore.Span{Start: half().Add(time.Second)}), message(signature, stamp), nil,
		},
		"a second after the authority is trusted": {
			within(sigstore.Span{End: half().Add(-time.Second)}), message(signature, stamp), nil,
		},
		"under SHA-1": {
			one, message(signature, response(t, first, signature, cmstest.StampOptions{SHA1Digest: true})), nil,
		},
		"by another certificate of the authority than the one it lists": {
			one, message(signature, response(t, renewed, signature, cmstest.StampOptions{})), nil,
		},
		"with no certificate, by an authority that lists not what it signs with": {
			chained(first.Intermediate, first.Root), message(signature, bare), nil,
		},
		"with no intermediate anywhere": {
			chained(first.Leaf, first.Root), message(signature, bare), nil,
		},
		"by an authority that lists what it signs with alone": {
			chained(first.Leaf), message(signature, stamp), nil,
		},
		"by an authority listed from its root": {
			chained(first.Root, first.Intermediate, first.Leaf), message(signature, stamp), nil,
		},
		"by an authority with no certificate": {chained(), message(signature, stamp), nil},
		"granted with changes": {
			one, message(signature, answered(t, 1, stampToken(t, first, signature))), nil,
		},
		"refused, with a token all the same": {
			one, message(signature, answered(t, 2, stampToken(t, first, signature))), nil,
		},
		"granted, with no token":     {one, message(signature, answered(t, 0, nil)), nil},
		"as a token, not a response": {one, message(signature, stampToken(t, first, signature)), nil},
		"with a byte more":           {one, message(signature, append(slices.Clone(stamp), 0)), nil},
		"cut short":                  {one, message(signature, stamp[:len(stamp)-1]), nil},
		"that names another certificate": {
			one, message(signature, response(t, first, signature, cmstest.StampOptions{AnotherCertificate: true})), nil,
		},
		"that names no certificate": {
			one, message(signature, response(t, first, signature, cmstest.StampOptions{NoCertificate: true})), nil,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			count, times, err := sigstore.Dated(test.root, test.bundle)
			if err != nil {
				t.Fatal(err)
			}

			if count != len(test.want) || !slices.EqualFunc(times, test.want, time.Time.Equal) {
				t.Fatalf("%d authorities at %v, want %d at %v", count, times, len(test.want), test.want)
			}
		})
	}
}

// stampToken is a timestamp token of a signature, with no response about it.
func stampToken(t *testing.T, by *cmstest.Chain, signature []byte) []byte {
	t.Helper()

	token, err := by.Stamp(signature, cmstest.StampOptions{At: half()})
	if err != nil {
		t.Fatal(err)
	}

	return token
}

// No clock is read: a timestamp that states a time yet to come dates as any
// other does, at the time it states.
func TestATimestampIsHeldToNoClock(t *testing.T) {
	t.Parallel()

	by := timestamper(t)
	trusted := sigstore.Root{Timestampers: []sigstore.Certifier{listed("first", by)}}
	stated := time.Now().Add(time.Hour).Truncate(time.Second)
	bundle := message(dateable(), response(t, by, dateable(), cmstest.StampOptions{At: stated}))

	count, times, err := sigstore.Dated(trusted, bundle)
	if err != nil || count != 1 || len(times) != 1 || !times[0].Equal(stated) {
		t.Errorf("%d authorities at %v, %v: want one at %s", count, times, err, stated)
	}
}

// An authority's certificate is for timestamping alone, critically, with a key
// for signatures, and issues no certificate: one that is anything else dates
// nothing, listed as it may be.
func TestAnAuthoritysCertificateIsForTimestampingAlone(t *testing.T) {
	t.Parallel()

	for name, opts := range map[string]cmstest.Options{
		"issues certificates": {
			Timestamping: true, Issues: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		},
		"is for timestamping, not critically":  {Timestamping: true, NotCritical: true},
		"has a key that is not for signatures": {Timestamping: true, KeyUsage: x509.KeyUsageKeyEncipherment},
	} {
		by, err := cmstest.NewChain(opts)
		if err != nil {
			t.Fatal(err)
		}

		trusted := sigstore.Root{Timestampers: []sigstore.Certifier{listed("first", by)}}
		bundle := message(dateable(), response(t, by, dateable(), cmstest.StampOptions{}))

		if count, times, err := sigstore.Dated(trusted, bundle); err != nil || count != 0 {
			t.Errorf("an authority whose certificate %s: %d authorities at %v, %v: want none", name, count, times, err)
		}
	}
}

func TestABundleThatIsNotWholeIsDatedByNone(t *testing.T) {
	t.Parallel()

	by := timestamper(t)
	trusted := sigstore.Root{Timestampers: []sigstore.Certifier{listed("first", by)}}
	stamp := response(t, by, dateable(), cmstest.StampOptions{})

	many := make([][]byte, 33)
	for place := range many {
		many[place] = stamp
	}

	for name, bundle := range map[string]sigstore.Bundle{
		"neither a message nor an envelope": {Timestamps: [][]byte{stamp}},
		"both a message and an envelope": {
			Message:    &sigstore.Message{Signature: dateable()},
			Envelope:   &sigstore.Envelope{Signature: dateable()},
			Timestamps: [][]byte{stamp},
		},
		"more timestamps than a bundle may hold": message(dateable(), many...),
	} {
		if count, times, err := sigstore.Dated(trusted, bundle); err == nil {
			t.Errorf("%s: %d authorities at %v, want it refused", name, count, times)
		}
	}

	// As many as a bundle may hold are read, each one.
	if count, _, err := sigstore.Dated(
		trusted,
		message(dateable(), many[:32]...),
	); err != nil ||
		count != 1 {
		t.Errorf("thirty-two timestamps: %d authorities, %v: want one", count, err)
	}
}
