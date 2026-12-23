package conformance_test

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gobundle "github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"

	"go.farcloser.world/trust/internal/sigstore"
)

// What there is to read: the suite's cases and the library's own test data.
// A count that moves is a suite that was updated, or a pattern that no
// longer finds its files.
const (
	rootsToRead   = 47
	bundlesToRead = 82
)

// on is every file of a name pattern there is to read: the suite's, and the
// library's own.
func on(t *testing.T, patterns ...string) []string {
	t.Helper()

	var found []string

	for _, pattern := range patterns {
		matched, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}

		found = append(found, matched...)
	}

	if len(found) == 0 {
		t.Fatal("nothing to read")
	}

	return found
}

func raws(chain []*x509.Certificate) [][]byte {
	raw := make([][]byte, 0, len(chain))

	for _, each := range chain {
		if each != nil {
			raw = append(raw, each.Raw)
		}
	}

	return raw
}

func same(left, right [][]byte) bool {
	if len(left) != len(right) {
		return false
	}

	for index := range left {
		if !bytes.Equal(left[index], right[index]) {
			return false
		}
	}

	return true
}

func sameSpan(read sigstore.Span, start, end time.Time) bool {
	return read.Start.Equal(start) && read.End.Equal(end)
}

func sameLogs(t *testing.T, read []sigstore.Log, theirs map[string]*root.TransparencyLog) {
	t.Helper()

	if len(read) != len(theirs) {
		t.Errorf("%d logs, where sigstore-go has %d", len(read), len(theirs))
	}

	for _, log := range read {
		their, known := theirs[hex.EncodeToString(log.ID)]
		if !known {
			t.Errorf("log %x is not one sigstore-go has", log.ID)

			continue
		}

		key, compared := log.Key.(interface {
			Equal(other crypto.PublicKey) bool
		})
		if !compared || !key.Equal(their.PublicKey) {
			t.Errorf("log %x has another key than sigstore-go's", log.ID)
		}

		if log.BaseURL != their.BaseURL || !sameSpan(log.Valid, their.ValidityPeriodStart, their.ValidityPeriodEnd) {
			t.Errorf("log %x is %q for %v, and sigstore-go's %q from %v to %v",
				log.ID, log.BaseURL, log.Valid, their.BaseURL, their.ValidityPeriodStart, their.ValidityPeriodEnd)
		}
	}
}

// A trusted root is read as sigstore-go reads it: the same ones refused, and
// the same authorities, logs, keys and times out of the others.
func TestATrustedRootIsReadAsSigstoreGoReadsIt(t *testing.T) {
	t.Parallel()

	roots := on(
		t,
		filepath.Join("testdata", "bundle-verify", "*", "trusted_root.json"),
		filepath.Join("..", "..", "sigstore", "testdata", "*trusted_root.json"),
	)
	if len(roots) != rootsToRead {
		t.Fatalf("%d trusted roots to read, where there are %d", len(roots), rootsToRead)
	}

	for _, path := range roots {
		t.Run(path, func(t *testing.T) {
			t.Parallel()

			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			read, err := sigstore.ReadRoot(raw)
			theirs, theirErr := root.NewTrustedRootFromJSON(raw)

			if (err == nil) != (theirErr == nil) {
				t.Fatalf("read with %v, and by sigstore-go with %v", err, theirErr)
			}

			if err != nil {
				return
			}

			sameLogs(t, read.Logs, theirs.RekorLogs())
			sameLogs(t, read.CertificateLogs, theirs.CTLogs())

			if len(read.Certifiers) != len(theirs.FulcioCertificateAuthorities()) {
				t.Fatalf("%d certificate authorities, where sigstore-go has %d",
					len(read.Certifiers), len(theirs.FulcioCertificateAuthorities()))
			}

			for index, each := range theirs.FulcioCertificateAuthorities() {
				their, known := each.(*root.FulcioCertificateAuthority)
				if !known {
					t.Fatalf("sigstore-go has a certificate authority that is a %T", each)
				}

				if !same(raws(read.Certifiers[index].Chain), raws(append(their.Intermediates, their.Root))) ||
					!sameSpan(read.Certifiers[index].Valid, their.ValidityPeriodStart, their.ValidityPeriodEnd) {
					t.Errorf("certificate authority %d is not sigstore-go's", index)
				}
			}

			if len(read.Timestampers) != len(theirs.TimestampingAuthorities()) {
				t.Fatalf("%d timestamp authorities, where sigstore-go has %d",
					len(read.Timestampers), len(theirs.TimestampingAuthorities()))
			}

			for index, each := range theirs.TimestampingAuthorities() {
				their, known := each.(*root.SigstoreTimestampingAuthority)
				if !known {
					t.Fatalf("sigstore-go has a timestamp authority that is a %T", each)
				}

				chain := append([]*x509.Certificate{their.Leaf}, append(their.Intermediates, their.Root)...)

				if !same(raws(read.Timestampers[index].Chain), raws(chain)) ||
					!sameSpan(read.Timestampers[index].Valid, their.ValidityPeriodStart, their.ValidityPeriodEnd) {
					t.Errorf("timestamp authority %d is not sigstore-go's", index)
				}
			}
		})
	}
}

func sameEntries(t *testing.T, read []sigstore.Entry, theirs *gobundle.Bundle) {
	t.Helper()

	entries := theirs.GetVerificationMaterial().GetTlogEntries()

	if len(read) != len(entries) {
		t.Fatalf("%d log entries, where sigstore-go has %d", len(read), len(entries))
	}

	for index, their := range entries {
		entry := read[index]

		if !bytes.Equal(entry.LogID, their.GetLogId().GetKeyId()) ||
			entry.Index != their.GetLogIndex() ||
			entry.Kind != their.GetKindVersion().GetKind() ||
			entry.Version != their.GetKindVersion().GetVersion() ||
			entry.Time != their.GetIntegratedTime() ||
			!bytes.Equal(entry.Promise, their.GetInclusionPromise().GetSignedEntryTimestamp()) ||
			!bytes.Equal(entry.Body, their.GetCanonicalizedBody()) {
			t.Errorf("log entry %d is not sigstore-go's", index)
		}

		proof := their.GetInclusionProof()

		if (entry.Proof == nil) != (proof == nil) {
			t.Fatalf("log entry %d has a proof for one reader alone", index)
		}

		if proof != nil && (entry.Proof.Index != proof.GetLogIndex() ||
			entry.Proof.Size != proof.GetTreeSize() ||
			!bytes.Equal(entry.Proof.Root, proof.GetRootHash()) ||
			!same(entry.Proof.Hashes, proof.GetHashes()) ||
			entry.Proof.Checkpoint != proof.GetCheckpoint().GetEnvelope()) {
			t.Errorf("the proof of log entry %d is not sigstore-go's", index)
		}
	}
}

func sameSignature(t *testing.T, read sigstore.Bundle, theirs *gobundle.Bundle) {
	t.Helper()

	if message := theirs.GetMessageSignature(); message != nil {
		if read.Message == nil || read.Envelope != nil ||
			strings.ReplaceAll(
				read.Message.Hash.String(),
				"-",
				"2_",
			) != message.GetMessageDigest().
				GetAlgorithm().
				String() ||
			!bytes.Equal(read.Message.Digest, message.GetMessageDigest().GetDigest()) ||
			!bytes.Equal(read.Message.Signature, message.GetSignature()) {
			t.Error("the message signature is not sigstore-go's")
		}

		return
	}

	envelope := theirs.GetDsseEnvelope()

	if read.Envelope == nil || read.Message != nil ||
		read.Envelope.PayloadType != envelope.GetPayloadType() ||
		!bytes.Equal(read.Envelope.Payload, envelope.GetPayload()) ||
		len(envelope.GetSignatures()) != 1 ||
		!bytes.Equal(read.Envelope.Signature, envelope.GetSignatures()[0].GetSig()) {
		t.Error("the envelope is not sigstore-go's")
	}
}

// later tells whether a bundle is one of the two of the suite that
// sigstore-go refuses for what is not read here yet: the body of a log
// entry, which it reads with the bundle.
func later(path string) bool {
	switch filepath.Base(filepath.Dir(path)) {
	case "incorrect-public-key_fail", "intoto-log-entry-mismatch_fail":
		return true
	default:
		return false
	}
}

// A bundle is read as sigstore-go reads it: the same ones refused, but for
// one signed with a key, which is refused here, and one whose log entry has
// a body that is none, which is not read here; and the same certificate, log
// entries, timestamps and signature out of the others.
func TestABundleIsReadAsSigstoreGoReadsIt(t *testing.T) {
	t.Parallel()

	bundles := on(
		t,
		filepath.Join("testdata", "bundle-verify", "*", "bundle.sigstore.json"),
		filepath.Join("..", "..", "sigstore", "testdata", "*.sigstore.json"),
		filepath.Join("..", "..", "sigstore", "testdata", "*.release.json"),
	)
	if len(bundles) != bundlesToRead {
		t.Fatalf("%d bundles to read, where there are %d", len(bundles), bundlesToRead)
	}

	for _, path := range bundles {
		t.Run(path, func(t *testing.T) {
			t.Parallel()

			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			var theirs gobundle.Bundle

			theirErr := theirs.UnmarshalJSON(raw)
			read, err := sigstore.ReadBundle(raw)

			switch {
			case errors.Is(err, sigstore.ErrKeyed):
				if theirErr == nil && theirs.GetVerificationMaterial().GetPublicKey() == nil {
					t.Fatal("refused as signed with a key, which sigstore-go does not read in it")
				}

				return
			case err == nil && theirErr != nil && later(path):
				return
			case (err == nil) != (theirErr == nil):
				t.Fatalf("read with %v, and by sigstore-go with %v", err, theirErr)
			case err != nil:
				return
			}

			signer := theirs.GetVerificationMaterial().GetCertificate().GetRawBytes()
			if chain := theirs.GetVerificationMaterial().GetX509CertificateChain(); chain != nil {
				signer = chain.GetCertificates()[0].GetRawBytes()
			}

			if !bytes.Equal(read.Certificate.Raw, signer) {
				t.Error("the certificate is not sigstore-go's")
			}

			sameEntries(t, read.Entries, &theirs)
			sameSignature(t, read, &theirs)

			var stamps [][]byte

			for _, each := range theirs.GetVerificationMaterial().GetTimestampVerificationData().GetRfc3161Timestamps() {
				stamps = append(stamps, each.GetSignedTimestamp())
			}

			if !same(read.Timestamps, stamps) {
				t.Error("the timestamps are not sigstore-go's")
			}
		})
	}
}
