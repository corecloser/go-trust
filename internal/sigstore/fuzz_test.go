package sigstore_test

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"slices"
	"testing"

	"go.farcloser.world/trust/internal/cms/cmstest"
	"go.farcloser.world/trust/internal/sigstore"
)

// FuzzReadBundle: whatever is given as a bundle, it is refused or read whole,
// as Bundle states one is: a certificate, exactly one signature, no number
// below zero, and nothing empty that is there.
func FuzzReadBundle(f *testing.F) {
	f.Add(fixture(f, signedMessage))
	f.Add(fixture(f, signedEnvelope))
	f.Add([]byte("{}"))

	f.Fuzz(func(t *testing.T, bundle []byte) {
		read, err := sigstore.ReadBundle(bundle)
		if err != nil {
			return
		}

		if read.Certificate == nil || (read.Message == nil) == (read.Envelope == nil) {
			t.Fatalf(
				"read with a certificate %v, a message %v and an envelope %v",
				read.Certificate,
				read.Message,
				read.Envelope,
			)
		}

		if signed := read.Message; signed != nil &&
			(len(signed.Signature) == 0 || !signed.Hash.Available() || len(signed.Digest) != signed.Hash.Size()) {
			t.Errorf("a message signature read as %+v", signed)
		}

		if signed := read.Envelope; signed != nil && len(signed.Signature) == 0 {
			t.Errorf("an envelope read as %+v", signed)
		}

		for _, stamp := range read.Timestamps {
			if len(stamp) == 0 {
				t.Error("an empty timestamp read")
			}
		}

		for _, logged := range read.Entries {
			if len(logged.LogID) == 0 || len(logged.Body) == 0 || logged.Kind == "" || logged.Version == "" ||
				logged.Index < 0 || logged.Time < 0 || (logged.Promise == nil && logged.Proof == nil) {
				t.Errorf("a log entry read as %+v", logged)
			}

			if proof := logged.Proof; proof != nil && (proof.Checkpoint == "" || proof.Index < 0 || proof.Size < 0) {
				t.Errorf("a proof read as %+v", proof)
			}
		}
	})
}

// FuzzReadRoot: whatever is given as a trusted root, it is refused or read
// as Root states one is: every authority with a certificate, every log with
// an identifier, a key and a time its key is good from.
func FuzzReadRoot(f *testing.F) {
	f.Add(fixture(f, "trusted_root.json"))
	f.Add(fixture(f, "github_trusted_root.json"))
	f.Add([]byte("{}"))
	// A log whose key is good from the first instant there is.
	f.Add(bytes.Replace(fixture(f, "trusted_root.json"),
		[]byte(`"start": "2021-01-12T11:53:27Z"`), []byte(`"start": "0001-01-01T00:00:00Z"`), 1))

	f.Fuzz(func(t *testing.T, trustedRoot []byte) {
		read, err := sigstore.ReadRoot(trustedRoot)
		if err != nil {
			return
		}

		for _, certifier := range append(read.Certifiers, read.Timestampers...) {
			if len(certifier.Chain) == 0 {
				t.Error("an authority read with no certificate")
			}
		}

		for _, log := range append(read.Logs, read.CertificateLogs...) {
			if len(log.ID) == 0 || log.Key == nil || log.Valid.Start.IsZero() {
				t.Errorf("a log read as %+v", log)
			}
		}
	})
}

// FuzzLogged: whatever a certificate carries where its log timestamps go, it
// is refused or no log is counted: none signed for a certificate made on the
// spot.
func FuzzLogged(f *testing.F) {
	f.Add([]byte{0x04, 0x02, 0x00, 0x00})
	f.Add(append([]byte{0x04, 0x33, 0x00, 0x31, 0x00, 0x2f}, make([]byte, 47)...))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, carried []byte) {
		top := authority(t, nil, "a root", born().AddDate(10, 0, 0))
		log := witnessed(t, keyed(t))

		template := signing()
		template.ExtraExtensions = []pkix.Extension{said(carried)}

		// A timestamp of nothing but zeroes names the log of that name.
		for _, id := range [][]byte{log.log.ID, make([]byte, sha256.Size)} {
			log.log.ID = id

			logs, err := sigstore.Logged(sigstore.Root{
				Certifiers:      []sigstore.Certifier{{Chain: []*x509.Certificate{top.certificate}}},
				CertificateLogs: []sigstore.Log{log.log},
			}, issue(t, top, template, keyed(t)))
			if err == nil && logs != 0 {
				t.Fatalf("%d logs are counted for what none signed", logs)
			}
		}
	})
}

// FuzzEntered: whatever a bundle gives as a log entry, or as the checkpoint
// of its proof, in place of what a log made on the spot holds and signed,
// the bundle is refused or no log is counted: the log holds nothing else.
func FuzzEntered(f *testing.F) {
	f.Add(
		[]byte(`{"apiVersion":"0.0.1","kind":"hashedrekord","spec":{"data":{"hash":{"algorithm":"sha256",`+
			`"value":"00"}},"signature":{"content":"AAAA","publicKey":{"content":"AAAA"}}}}`),
		"log.example - 1234\n11\nAAAA\n\n\u2014 log.example AAAAAAAA\n",
	)
	f.Add(
		[]byte(`{"apiVersion":"0.0.2","kind":"hashedrekord","spec":{"hashedRekordV002":{}}}`),
		"log.example\n11\nAAAA\n\n\u2014 log.example AAAAAAAA\n",
	)
	f.Add([]byte(`{"apiVersion":"0.0.1","kind":"dsse","spec":{"signatures":[{}]}}`), "")
	f.Add([]byte(`{"apiVersion":"0.0.2","kind":"intoto","spec":{"content":{}}}`), "\n\n")
	f.Add([]byte{}, "")

	f.Fuzz(func(t *testing.T, body []byte, checkpoint string) {
		message := held(t, "P-256").message(t, crypto.SHA256)
		log := journalOf(t, "P-256")
		first := log.first(t, rekord(message), 77, seconds())
		second := log.second(t, rekordNext(message), 5)

		for name, entry := range map[string]sigstore.Entry{
			"another entry": but(first, func(entry *sigstore.Entry) { entry.Body = body }),
			"another entry, promised alone": but(first, func(entry *sigstore.Entry) {
				entry.Body, entry.Proof = body, nil
			}),
			"another entry, proven alone": but(first, func(entry *sigstore.Entry) {
				entry.Body, entry.Promise = body, nil
			}),
			"another checkpoint": but(first, func(entry *sigstore.Entry) {
				entry.Promise, entry.Proof.Checkpoint = nil, checkpoint
			}),
			"another entry of the second Rekor": but(second, func(entry *sigstore.Entry) { entry.Body = body }),
			"another checkpoint of the second Rekor": but(second, func(entry *sigstore.Entry) {
				entry.Proof.Checkpoint = checkpoint
			}),
		} {
			logs, times, err := sigstore.Entered(sigstore.Root{Logs: []sigstore.Log{log.log}}, with(message, entry))
			if err == nil && (logs != 0 || times != nil) {
				t.Fatalf("%s: %d logs at %v for what the log does not hold", name, logs, times)
			}
		}
	})
}

// FuzzDated: whatever a bundle gives as a timestamp, in place of the
// response an authority made on the spot, or after it, or as a part of it,
// no authority is counted: it signed nothing else.
func FuzzDated(f *testing.F) {
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x00})
	f.Add([]byte{0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x00})
	f.Add([]byte{0x30, 0x80, 0x30, 0x03, 0x02, 0x01, 0x00, 0x30, 0x80})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, carried []byte) {
		by := timestamper(t)
		trusted := sigstore.Root{Timestampers: []sigstore.Certifier{listed("first", by)}}
		genuine := response(t, by, dateable(), cmstest.StampOptions{})

		stamps := map[string][]byte{
			"another response":         carried,
			"the start of its own":     genuine[:len(carried)%len(genuine)],
			"its own, in another's":    append(slices.Clone(carried), genuine...),
			"its own, with more after": append(slices.Clone(genuine), carried...),
		}

		if len(carried) == 0 {
			// With nothing before or after, the response is its own.
			delete(stamps, "its own, in another's")
			delete(stamps, "its own, with more after")
		}

		for name, stamp := range stamps {
			count, times, err := sigstore.Dated(trusted, message(dateable(), stamp))
			if err != nil || count != 0 || times != nil {
				t.Fatalf("%s: %d authorities at %v, %v, for what the authority did not sign", name, count, times, err)
			}
		}
	})
}
