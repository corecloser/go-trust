package sigstore_test

import (
	"bytes"
	"testing"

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
