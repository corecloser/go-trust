package sigstore_test

import (
	"crypto"
	"crypto/x509"
	"testing"
	"time"

	"go.farcloser.world/trust/internal/cms/cmstest"
	"go.farcloser.world/trust/internal/sigstore"
)

// realm is a sigstore made on the spot: a certificate authority, a timestamp
// authority, a log of signatures and a log of certificates, and the trusted
// root that has them.
type realm struct {
	root      sigstore.Root
	authority *issuer
	stamper   *cmstest.Chain
	journal   journal
	witness   witness
}

func founded(t *testing.T) realm {
	t.Helper()

	made := realm{
		authority: authority(t, nil, "a certificate authority", time.Now().AddDate(1, 0, 0)),
		stamper:   timestamper(t),
		journal:   journalOf(t, "P-256"),
		witness:   witnessed(t, keyed(t)),
	}

	made.root = sigstore.Root{
		Certifiers:      []sigstore.Certifier{{URI: "ca", Chain: []*x509.Certificate{made.authority.certificate}}},
		Timestampers:    []sigstore.Certifier{listed("tsa", made.stamper)},
		Logs:            []sigstore.Log{made.journal.log},
		CertificateLogs: []sigstore.Log{made.witness.log},
	}

	return made
}

// holder is a key in a certificate the realm's authority issued, to a
// workflow, for the ten minutes around half an hour ago, which its
// certificate log signed for; or in one with something changed.
func (r realm) holder(t *testing.T, change func(template *x509.Certificate)) holder {
	t.Helper()

	key := keyed(t)

	template := signing()
	template.NotBefore, template.NotAfter = half().Add(-5*time.Minute), half().Add(5*time.Minute)

	if change != nil {
		change(template)
	}

	return holder{
		key: key,
		certificate: loggedFor(t, r.authority, template, key, func(body []byte) []timestamp {
			return []timestamp{stamped(t, r.witness, r.authority.certificate, body, crypto.SHA256, nil)}
		}),
	}
}

// bundle is a holder's signature over the tests' content, dated by the
// realm's timestamp authority at a time, and held by its log since another.
func (r realm) bundle(t *testing.T, by holder, datedAt, loggedAt time.Time) sigstore.Bundle {
	t.Helper()

	bundle := by.message(t, crypto.SHA256)
	bundle.Timestamps = [][]byte{response(t, r.stamper, bundle.Message.Signature, cmstest.StampOptions{At: datedAt})}
	bundle.Entries = []sigstore.Entry{r.journal.first(t, rekord(bundle), 7, loggedAt)}

	return bundle
}

// signed is a bundle of the realm that holds: dated and logged half an hour
// ago.
func (r realm) signed(t *testing.T) sigstore.Bundle {
	t.Helper()

	return r.bundle(t, r.holder(t, nil), half(), half())
}

// A signature is believed with the witnesses asked for and no fewer: one
// certificate log, one log, one timestamp authority, and two times, of which
// the log's counts only where logs are asked for.
func TestABundleIsBelievedWithTheWitnessesAskedFor(t *testing.T) {
	t.Parallel()

	realm := founded(t)
	bundle := realm.signed(t)
	digest := sum(crypto.SHA256, []byte(content))

	for name, test := range map[string]struct {
		needs    sigstore.Witnesses
		believed bool
	}{
		"a timestamp":                              {sigstore.Witnesses{Timestamps: 1}, true},
		"a time":                                   {sigstore.Witnesses{Times: 1}, true},
		"a log and two times":                      {sigstore.Witnesses{Logs: 1, Times: 2}, true},
		"a log and a timestamp":                    {sigstore.Witnesses{Logs: 1, Timestamps: 1}, true},
		"one of each, and two times":               {sigstore.Witnesses{CertificateLogs: 1, Logs: 1, Timestamps: 1, Times: 2}, true},
		"a certificate log and a timestamp":        {sigstore.Witnesses{CertificateLogs: 1, Timestamps: 1}, true},
		"a timestamp, and logs below none":         {sigstore.Witnesses{CertificateLogs: -1, Logs: -1, Timestamps: 1, Times: -1}, true},
		"nothing":                                  {sigstore.Witnesses{}, false},
		"a log, which dates nothing by itself":     {sigstore.Witnesses{Logs: 1}, false},
		"a certificate log, which dates nothing":   {sigstore.Witnesses{CertificateLogs: 1}, false},
		"two times, and no log to give one":        {sigstore.Witnesses{Times: 2}, false},
		"a log and three times":                    {sigstore.Witnesses{Logs: 1, Times: 3}, false},
		"two timestamps":                           {sigstore.Witnesses{Timestamps: 2}, false},
		"two logs":                                 {sigstore.Witnesses{Logs: 2, Timestamps: 1}, false},
		"two certificate logs":                     {sigstore.Witnesses{CertificateLogs: 2, Timestamps: 1}, false},
		"a timestamp, and times that are too many": {sigstore.Witnesses{Timestamps: 1, Times: 2}, false},
	} {
		signer, stated, err := sigstore.Believed(realm.root, test.needs, bundle, crypto.SHA256, digest)

		switch {
		case test.believed && (err != nil || signer.Subject != workflow || stated.Type != "" || stated.Predicate != nil):
			t.Errorf("asked for %s: signed by %q stating %+v, %v", name, signer.Subject, stated, err)
		case !test.believed && err == nil:
			t.Errorf("asked for %s: believed", name)
		}
	}
}

// Each step refuses the bundle: a certificate of another authority, another
// content, a certificate that says nothing of who holds it.
func TestABundleIsBelievedOfItsContentUnderItsAuthority(t *testing.T) {
	t.Parallel()

	realm, another := founded(t), founded(t)
	bundle := realm.signed(t)
	digest := sum(crypto.SHA256, []byte(content))
	needs := sigstore.Witnesses{Timestamps: 1}

	if _, _, err := sigstore.Believed(realm.root, needs, bundle, crypto.SHA256, digest); err != nil {
		t.Fatal(err)
	}

	strangers := realm.root
	strangers.Certifiers = another.root.Certifiers

	if _, _, err := sigstore.Believed(strangers, needs, bundle, crypto.SHA256, digest); err == nil {
		t.Error("under another certificate authority: believed")
	}

	if _, _, err := sigstore.Believed(
		realm.root, needs, bundle, crypto.SHA256, sum(crypto.SHA256, []byte("something else")),
	); err == nil {
		t.Error("of another content: believed")
	}

	nameless := realm.bundle(t, realm.holder(t, func(template *x509.Certificate) {
		template.URIs = nil
		template.Subject.CommonName = "nobody"
	}), half(), half())

	if _, _, err := sigstore.Believed(realm.root, needs, nameless, crypto.SHA256, digest); err == nil {
		t.Error("with a certificate its authority issued to no name: believed")
	}

	// A certificate no log signed for is believed until a certificate log
	// is asked for.
	key := keyed(t)
	template := signing()
	template.NotBefore, template.NotAfter = half().Add(-5*time.Minute), half().Add(5*time.Minute)
	unlogged := realm.bundle(
		t, holder{key: key, certificate: issue(t, realm.authority, template, key)}, half(), half(),
	)

	if _, _, err := sigstore.Believed(realm.root, needs, unlogged, crypto.SHA256, digest); err != nil {
		t.Errorf("with a certificate no log signed for, and none asked for: %v", err)
	}

	if _, _, err := sigstore.Believed(
		realm.root, sigstore.Witnesses{CertificateLogs: 1, Timestamps: 1}, unlogged, crypto.SHA256, digest,
	); err == nil {
		t.Error("with a certificate no log signed for, and one asked for: believed")
	}
}

// The certificate is held to each time the signature is dated at. A
// timestamp from after its minutes refuses the bundle, where a log dates it
// within them and one time is asked for; and a log's date is no time to
// hold it to where timestamps alone are asked for.
func TestTheCertificateIsHeldToEachTimeTheSignatureIsDatedAt(t *testing.T) {
	t.Parallel()

	realm := founded(t)
	digest := sum(crypto.SHA256, []byte(content))
	late := realm.bundle(t, realm.holder(t, nil), half().Add(10*time.Minute), half())

	for name, needs := range map[string]sigstore.Witnesses{
		"a timestamp":       {Timestamps: 1},
		"a time":            {Times: 1},
		"a log, and a time": {Logs: 1, Times: 1},
	} {
		if _, _, err := sigstore.Believed(realm.root, needs, late, crypto.SHA256, digest); err == nil {
			t.Errorf("dated by a timestamp after the certificate, asked for %s: believed", name)
		}
	}

	// The same with no timestamp is dated by its log alone, within the
	// certificate's minutes.
	logged := late
	logged.Timestamps = nil

	if _, _, err := sigstore.Believed(
		realm.root, sigstore.Witnesses{Logs: 1, Times: 1}, logged, crypto.SHA256, digest,
	); err != nil {
		t.Errorf("dated by its log alone: %v", err)
	}

	// An authority trusted until between the timestamp and the log's
	// date: the certificate holds at the first, and not at the second.
	brief := realm.root
	brief.Certifiers = []sigstore.Certifier{{
		URI:   "ca",
		Chain: realm.root.Certifiers[0].Chain,
		Valid: sigstore.Span{End: half().Add(time.Minute)},
	}}
	between := realm.bundle(t, realm.holder(t, nil), half(), half().Add(2*time.Minute))

	if _, _, err := sigstore.Believed(
		brief, sigstore.Witnesses{Logs: 1, Timestamps: 1}, between, crypto.SHA256, digest,
	); err != nil {
		t.Errorf("asked for a log and a timestamp, the log's date after the authority's time: %v", err)
	}

	if _, _, err := sigstore.Believed(
		brief, sigstore.Witnesses{Logs: 1, Times: 1}, between, crypto.SHA256, digest,
	); err == nil {
		t.Error("asked for a log and a time, the log's date after the authority's time: believed")
	}
}

// What a log holds is held to the bundle it comes in: the entry of another
// signature refuses a bundle asked for a log, and is not looked at when none
// is asked for.
func TestALogEntryOfAnotherSignatureIsNotTheBundles(t *testing.T) {
	t.Parallel()

	realm := founded(t)
	digest := sum(crypto.SHA256, []byte(content))
	bundle, other := realm.signed(t), realm.signed(t)
	bundle.Entries = other.Entries

	if _, _, err := sigstore.Believed(
		realm.root, sigstore.Witnesses{Timestamps: 1}, bundle, crypto.SHA256, digest,
	); err != nil {
		t.Errorf("asked for no log: %v", err)
	}

	if _, _, err := sigstore.Believed(
		realm.root, sigstore.Witnesses{Logs: 1, Timestamps: 1}, bundle, crypto.SHA256, digest,
	); err == nil {
		t.Error("asked for a log: believed")
	}
}
