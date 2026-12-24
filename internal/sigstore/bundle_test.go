package sigstore_test

import (
	"crypto"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"

	"go.farcloser.world/trust/internal/sigstore"
)

const (
	signedMessage  = "checksums.txt.sigstore.json"
	signedEnvelope = "coreutils-0.12.0.release.json"
)

func material(t *testing.T, bundle object) object {
	t.Helper()

	return in(t, bundle, "verificationMaterial")
}

func entry(t *testing.T, bundle object) object {
	t.Helper()

	return in(t, material(t, bundle), "tlogEntries", 0)
}

// A bundle that signs a message is read: its certificate, its signature and
// the digest it is over, the timestamp, and the log entry with its promise
// and its proof.
func TestABundleThatSignsAMessageIsRead(t *testing.T) {
	t.Parallel()

	read, err := sigstore.ReadBundle(fixture(t, signedMessage))
	if err != nil {
		t.Fatal(err)
	}

	if read.Envelope != nil || read.Message == nil || read.Message.Hash != crypto.SHA256 ||
		hex.EncodeToString(read.Message.Digest) != "98cc8b9ca185bbdb7ced27d136a8741a2ed39ca94c063607b7c7d9c53085c953" ||
		len(read.Message.Signature) == 0 {
		t.Fatalf("the signature is read as %+v, with an envelope %+v", read.Message, read.Envelope)
	}

	if read.Certificate == nil || len(read.Certificate.URIs) != 1 || len(read.Timestamps) != 1 ||
		len(read.Entries) != 1 {
		t.Fatalf(
			"read %d timestamps, %d log entries, and the certificate %+v",
			len(read.Timestamps),
			len(read.Entries),
			read.Certificate,
		)
	}

	logged := read.Entries[0]

	if hex.EncodeToString(logged.LogID) != "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d" ||
		logged.Index != 4273882017 || logged.Kind != "hashedrekord" || logged.Version != "0.0.1" ||
		logged.Time != 1796499890 || len(logged.Promise) == 0 || !strings.HasPrefix(string(logged.Body), `{"apiVersion":"0.0.1"`) {
		t.Errorf("the log entry is read as %+v", logged)
	}

	if proof := logged.Proof; proof == nil || proof.Index != 4151977755 || proof.Size != 4151977756 ||
		len(proof.Hashes) != 20 || len(proof.Hashes[0]) != 32 ||
		hex.EncodeToString(proof.Root) != "cf0850e0f2e598fe955dcbaddb885177cd15fd7c50e7aafa20de4795224a86c7" ||
		!strings.HasPrefix(proof.Checkpoint, "rekor.sigstore.dev - 1193050959916656506\n4151977756\n") {
		t.Errorf("the proof is read as %+v", proof)
	}
}

// A bundle that signs an envelope is read: the payload, its type, and the
// one signature, with no log entry when it comes with none.
func TestABundleThatSignsAnEnvelopeIsRead(t *testing.T) {
	t.Parallel()

	read, err := sigstore.ReadBundle(fixture(t, signedEnvelope))
	if err != nil {
		t.Fatal(err)
	}

	if read.Message != nil || read.Envelope == nil || read.Envelope.PayloadType != "application/vnd.in-toto+json" ||
		!strings.HasPrefix(string(read.Envelope.Payload), "{") || len(read.Envelope.Signature) == 0 {
		t.Fatalf("the envelope is read as %+v, with a message %+v", read.Envelope, read.Message)
	}

	if read.Certificate == nil || len(read.Timestamps) != 1 || len(read.Entries) != 0 {
		t.Errorf("read %d timestamps and %d log entries", len(read.Timestamps), len(read.Entries))
	}
}

// A bundle of each version is read, with what each brings: a chain of
// certificates before version 0.3, whose first is the signer's, a log entry
// with a promise alone in version 0.1, and one with a proof alone after.
func TestABundleOfEachVersionIsRead(t *testing.T) {
	t.Parallel()

	whole := fixture(t, signedMessage)

	chained := func(bundle object) {
		held := material(t, bundle)["certificate"]
		delete(material(t, bundle), "certificate")
		material(t, bundle)["x509CertificateChain"] = object{
			"certificates": []any{held, object{"rawBytes": "bm9uZQ=="}},
		}
	}

	edit := func(change func(object)) []byte { return edited(t, whole, change) }

	for name, bundle := range map[string][]byte{
		"0.1": edit(func(bundle object) {
			bundle["mediaType"] = "application/vnd.dev.sigstore.bundle+json;version=0.1"
			delete(entry(t, bundle), "inclusionProof")
			chained(bundle)
		}),
		"0.2": edit(func(bundle object) {
			bundle["mediaType"] = "application/vnd.dev.sigstore.bundle+json;version=0.2"
			delete(entry(t, bundle), "inclusionPromise")
			chained(bundle)
		}),
		"0.3 under its first name": edit(func(bundle object) {
			bundle["mediaType"] = "application/vnd.dev.sigstore.bundle+json;version=0.3"
			delete(entry(t, bundle), "inclusionPromise")
		}),
		"0.3 with no time from the log": edit(func(bundle object) {
			delete(entry(t, bundle), "integratedTime")
			entry(t, bundle)["inclusionPromise"] = nil
		}),
		"0.3 with nothing to date it": edit(func(bundle object) {
			delete(material(t, bundle), "tlogEntries")
			material(t, bundle)["timestampVerificationData"] = object{}
		}),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			read, err := sigstore.ReadBundle(bundle)
			if err != nil {
				t.Fatal(err)
			}

			if read.Certificate == nil || len(read.Certificate.URIs) != 1 {
				t.Errorf("the certificate is read as %+v", read.Certificate)
			}

			for _, logged := range read.Entries {
				if (logged.Promise == nil) == (logged.Proof == nil) {
					t.Errorf("the log entry is read with a promise %v and a proof %v", logged.Promise, logged.Proof)
				}
			}
		})
	}
}

// A bundle signed with a key is refused as one, whatever else it holds.
func TestABundleSignedWithAKeyIsRefusedAsOne(t *testing.T) {
	t.Parallel()

	_, err := sigstore.ReadBundle(edited(t, fixture(t, signedMessage), func(bundle object) {
		delete(material(t, bundle), "certificate")
		material(t, bundle)["publicKey"] = object{"hint": "a key"}
	}))
	if !errors.Is(err, sigstore.ErrKeyed) {
		t.Errorf("read with %v, where it is signed with a key", err)
	}
}

// many is a list of as many of a thing.
func many(of any, count int) []any {
	list := make([]any, count)

	for index := range list {
		list[index] = of
	}

	return list
}

// What is no bundle is refused: another version, a member that is not known,
// named twice, or not written as the sigstore projects write it, no one
// signer, no one signature, more log entries or timestamps than a bundle
// may hold, and a log entry that is not whole.
func TestWhatIsNoBundleIsRefused(t *testing.T) {
	t.Parallel()

	message, envelope := fixture(t, signedMessage), fixture(t, signedEnvelope)

	edit := func(change func(object)) []byte { return edited(t, message, change) }
	enveloped := func(change func(object)) []byte { return edited(t, envelope, change) }
	proof := func(bundle object) object { return in(t, entry(t, bundle), "inclusionProof") }
	signed := func(bundle object) object { return in(t, bundle, "messageSignature") }

	for name, refused := range map[string]struct {
		bundle []byte
		wants  string
	}{
		"nothing":                      {nil, "not read"},
		"a later version":              {edit(func(bundle object) { bundle["mediaType"] = "application/vnd.dev.sigstore.bundle.v0.4+json" }), "version 0.1, 0.2 or 0.3"},
		"no media type":                {edit(func(bundle object) { delete(bundle, "mediaType") }), "version 0.1, 0.2 or 0.3"},
		"an unknown member":            {edit(func(bundle object) { entry(t, bundle)["other"] = 1 }), `"other"`},
		"a member twice":               {replaced(t, message, `"logIndex"`, `"logIndex": "1", "logIndex"`), "duplicate"},
		"something after it":           {append(slices.Clone(message), "{}"...), "not read"},
		"a number as a number":         {edit(func(bundle object) { entry(t, bundle)["logIndex"] = 4273882017 }), "not read"},
		"a number with a sign":         {edit(func(bundle object) { entry(t, bundle)["logIndex"] = "+4273882017" }), "not read"},
		"base64 over two lines":        {edit(func(bundle object) { entry(t, bundle)["canonicalizedBody"] = "e30=\nYQ==" }), "not read"},
		"base64 of the other alphabet": {edit(func(bundle object) { signed(bundle)["signature"] = "_-8=" }), "not read"},

		"nothing that vouches": {edit(func(bundle object) { delete(bundle, "verificationMaterial") }), "not exactly one"},
		"no signer":            {edit(func(bundle object) { delete(material(t, bundle), "certificate") }), "not exactly one"},
		"two signers": {edit(func(bundle object) {
			material(t, bundle)["x509CertificateChain"] = object{"certificates": []any{material(t, bundle)["certificate"]}}
		}), "not exactly one"},
		"a certificate and a key": {edit(func(bundle object) { material(t, bundle)["publicKey"] = object{"hint": "a key"} }), "not exactly one"},
		"a chain in version 0.3": {edit(func(bundle object) {
			material(t, bundle)["x509CertificateChain"] = object{"certificates": []any{material(t, bundle)["certificate"]}}
			delete(material(t, bundle), "certificate")
		}), "certificate chain"},
		"a chain of none": {edit(func(bundle object) {
			bundle["mediaType"] = "application/vnd.dev.sigstore.bundle+json;version=0.2"
			material(t, bundle)["x509CertificateChain"] = object{"certificates": []any{}}
			delete(material(t, bundle), "certificate")
		}), "no certificate"},
		"an empty certificate":       {edit(func(bundle object) { in(t, material(t, bundle), "certificate")["rawBytes"] = "" }), "no certificate"},
		"a certificate that is none": {edit(func(bundle object) { in(t, material(t, bundle), "certificate")["rawBytes"] = "bm9uZQ==" }), "its certificate"},

		"no signature at all": {edit(func(bundle object) { delete(bundle, "messageSignature") }), "not exactly one of a message"},
		"a message and an envelope": {edit(func(bundle object) {
			bundle["dsseEnvelope"] = object{"payload": "e30=", "payloadType": "a", "signatures": []any{object{"sig": "e30="}}}
		}), "not exactly one of a message"},
		"a message with no signature": {edit(func(bundle object) { delete(signed(bundle), "signature") }), "no signature"},
		"a message with no digest":    {edit(func(bundle object) { delete(signed(bundle), "messageDigest") }), "of that length"},
		"a digest of another hash":    {edit(func(bundle object) { in(t, signed(bundle), "messageDigest")["algorithm"] = "SHA3_256" }), "of that length"},
		"a digest of no hash":         {edit(func(bundle object) { delete(in(t, signed(bundle), "messageDigest"), "algorithm") }), "of that length"},
		"a digest of another length":  {edit(func(bundle object) { in(t, signed(bundle), "messageDigest")["algorithm"] = "SHA2_384" }), "of that length"},
		"an envelope with no signature": {enveloped(func(bundle object) {
			in(t, bundle, "dsseEnvelope")["signatures"] = []any{}
		}), "not exactly one signature"},
		"an envelope with two signatures": {enveloped(func(bundle object) {
			in(t, bundle, "dsseEnvelope")["signatures"] = many(in(t, in(t, bundle, "dsseEnvelope"), "signatures", 0), 2)
		}), "not exactly one signature"},
		"an envelope with an empty signature": {enveloped(func(bundle object) {
			in(t, in(t, bundle, "dsseEnvelope"), "signatures", 0)["sig"] = ""
		}), "no signature"},

		"a null among a proof's hashes": {edit(func(bundle object) {
			held, listed := proof(bundle)["hashes"].([]any)
			if !listed || len(held) == 0 {
				t.Fatal("the proof has no hashes to put a null among")
			}

			proof(bundle)["hashes"] = []any{held[0], nil}
		}), "no SHA-256"},
		"an empty hash in a proof": {edit(func(bundle object) { proof(bundle)["hashes"] = []any{""} }), "no SHA-256"},
		"a hash of a proof cut short": {edit(func(bundle object) {
			proof(bundle)["hashes"] = []any{make([]byte, 31)}
		}), "no SHA-256"},
		"a hash of a proof a byte too long": {edit(func(bundle object) {
			proof(bundle)["hashes"] = []any{make([]byte, 33)}
		}), "no SHA-256"},
		"more hashes than a tree is high": {edit(func(bundle object) {
			proof(bundle)["hashes"] = many(make([]byte, 32), 64)
		}), "more hashes than a tree is high"},
		"a null after a chain's first certificate": {edit(func(bundle object) {
			bundle["mediaType"] = "application/vnd.dev.sigstore.bundle+json;version=0.2"
			material(t, bundle)["x509CertificateChain"] = object{"certificates": []any{material(t, bundle)["certificate"], nil}}
			delete(material(t, bundle), "certificate")
		}), "no certificate"},

		"too many log entries": {edit(func(bundle object) {
			material(t, bundle)["tlogEntries"] = many(entry(t, bundle), 33)
		}), "more log entries or timestamps"},
		"too many timestamps": {edit(func(bundle object) {
			dated := in(t, material(t, bundle), "timestampVerificationData")
			dated["rfc3161Timestamps"] = many(in(t, dated, "rfc3161Timestamps", 0), 33)
		}), "more log entries or timestamps"},
		"an empty timestamp": {edit(func(bundle object) {
			in(t, in(t, material(t, bundle), "timestampVerificationData"), "rfc3161Timestamps", 0)["signedTimestamp"] = ""
		}), "timestamp is empty"},

		"an entry with no body":      {edit(func(bundle object) { delete(entry(t, bundle), "canonicalizedBody") }), "no body"},
		"an entry with no log":       {edit(func(bundle object) { delete(entry(t, bundle), "logId") }), "no body"},
		"an entry with an empty log": {edit(func(bundle object) { in(t, entry(t, bundle), "logId")["keyId"] = "" }), "no body"},
		"an entry of no kind":        {edit(func(bundle object) { delete(entry(t, bundle), "kindVersion") }), "no body"},
		"an entry of an empty kind":  {edit(func(bundle object) { in(t, entry(t, bundle), "kindVersion")["kind"] = "" }), "no body"},
		"an entry of no version":     {edit(func(bundle object) { delete(in(t, entry(t, bundle), "kindVersion"), "version") }), "no body"},
		"an entry before the first":  {edit(func(bundle object) { entry(t, bundle)["logIndex"] = "-1" }), "no body"},
		"an entry before 1970":       {edit(func(bundle object) { entry(t, bundle)["integratedTime"] = "-1" }), "no body"},
		"a proof with no checkpoint": {edit(func(bundle object) { delete(proof(bundle), "checkpoint") }), "no checkpoint"},
		"a proof with an empty one":  {edit(func(bundle object) { in(t, proof(bundle), "checkpoint")["envelope"] = "" }), "no checkpoint"},
		"a proof before the first":   {edit(func(bundle object) { proof(bundle)["logIndex"] = "-1" }), "no checkpoint"},
		"a proof of a tree of less":  {edit(func(bundle object) { proof(bundle)["treeSize"] = "-1" }), "no checkpoint"},
		"an entry with no proof":     {edit(func(bundle object) { delete(entry(t, bundle), "inclusionProof") }), "no proof"},
		"an entry with a null proof": {edit(func(bundle object) { entry(t, bundle)["inclusionProof"] = nil }), "no proof"},
		"an entry with no promise in version 0.1": {edit(func(bundle object) {
			bundle["mediaType"] = "application/vnd.dev.sigstore.bundle+json;version=0.1"
			delete(entry(t, bundle), "inclusionPromise")
		}), "no promise"},
		"an entry with an empty promise in version 0.1": {edit(func(bundle object) {
			bundle["mediaType"] = "application/vnd.dev.sigstore.bundle+json;version=0.1"
			in(t, entry(t, bundle), "inclusionPromise")["signedEntryTimestamp"] = ""
		}), "no promise"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := sigstore.ReadBundle(refused.bundle)
			if err == nil || !strings.Contains(err.Error(), refused.wants) {
				t.Errorf("read with %v, where it is refused with %q", err, refused.wants)
			}

			if errors.Is(err, sigstore.ErrKeyed) {
				t.Errorf("refused as signed with a key: %v", err)
			}
		})
	}
}
