package conformance_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"

	"go.farcloser.world/trust/internal/sigstore"
)

// logKey is a key a log signs with, and how a trusted root lists it.
type logKey struct {
	details string
	key     crypto.Signer
	raw     []byte
}

// logKeys is a new key of each kind a trusted root lists a log's key in.
func logKeys(t *testing.T) map[string]logKey {
	t.Helper()

	pkix := func(key crypto.PublicKey) []byte {
		written, err := x509.MarshalPKIXPublicKey(key)
		if err != nil {
			t.Fatal(err)
		}

		return written
	}

	kinds := map[string]logKey{}

	for details, curve := range map[string]elliptic.Curve{
		"PKIX_ECDSA_P256_SHA_256": elliptic.P256(),
		"PKIX_ECDSA_P384_SHA_384": elliptic.P384(),
		"PKIX_ECDSA_P521_SHA_512": elliptic.P521(),
	} {
		made, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}

		kinds[details] = logKey{details, made, pkix(made.Public())}
	}

	_, edwards, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	kinds["PKIX_ED25519"] = logKey{"PKIX_ED25519", edwards, pkix(edwards.Public())}

	lattice, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}

	kinds["ML_DSA_44"] = logKey{"ML_DSA_44", lattice, pkix(lattice.Public())}

	for bits, details := range map[int]string{
		2048: "PKIX_RSA_PKCS1V15_2048_SHA256",
		3072: "PKIX_RSA_PKCS1V15_3072_SHA256",
		4096: "PKIX_RSA_PKCS1V15_4096_SHA256",
	} {
		made, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}

		kinds[details] = logKey{details, made, pkix(made.Public())}

		if bits == 2048 {
			kinds["PKCS1_RSA_PKCS1V5"] = logKey{"PKCS1_RSA_PKCS1V5", made, x509.MarshalPKCS1PublicKey(&made.PublicKey)}
		}
	}

	return kinds
}

// keyedRoot is a trusted root with the key of one of its logs made another:
// the log of signatures that has an ID, or with none given the first of
// each list.
func keyedRoot(t *testing.T, raw []byte, id, details string, key []byte) []byte {
	t.Helper()

	var whole tree

	if err := json.Unmarshal(raw, &whole); err != nil {
		t.Fatal(err)
	}

	for _, list := range []string{"tlogs", "ctlogs"} {
		logs, listed := whole[list].([]any)
		if !listed {
			t.Fatalf("the trusted root has no %s", list)
		}

		for place, log := range logs {
			if (id == "" && place != 0) || (id != "" && (list != "tlogs" || in(log, "logId", "keyId") != id)) {
				continue
			}

			held, known := in(log, "publicKey").(tree)
			if !known {
				t.Fatal("a log has no key")
			}

			held["keyDetails"], held["rawBytes"] = details, key
		}
	}

	written, err := json.Marshal(whole)
	if err != nil {
		t.Fatal(err)
	}

	return written
}

// A log's key in each kind sigstore-go reads one in is read here as there,
// for a log of signatures and for one of certificates: the same key out of
// each. Here an RSA key has to be of the size its kind names, and a key on
// a curve on the curve its kind names, where sigstore-go goes by the key
// alone.
func TestALogsKeyOfEachKindIsReadAsSigstoreGoReadsIt(t *testing.T) {
	t.Parallel()

	public, err := os.ReadFile(publicRoot)
	if err != nil {
		t.Fatal(err)
	}

	kinds := logKeys(t)

	for name, each := range kinds {
		raw := keyedRoot(t, public, "", each.details, each.raw)

		read, readErr := sigstore.ReadRoot(raw)
		theirs, theirErr := root.NewTrustedRootFromJSON(raw)

		if readErr != nil || theirErr != nil {
			t.Errorf("%s: read with %v, and by sigstore-go with %v", name, readErr, theirErr)

			continue
		}

		sameLogs(t, read.Logs, theirs.RekorLogs())
		sameLogs(t, read.CertificateLogs, theirs.CTLogs())
	}

	for name, misnamed := range map[string]logKey{
		"an RSA key of 2048 bits said of 3072": {
			"PKIX_RSA_PKCS1V15_3072_SHA256", nil, kinds["PKIX_RSA_PKCS1V15_2048_SHA256"].raw,
		},
		"a key on P-256 said on P-521": {"PKIX_ECDSA_P521_SHA_512", nil, kinds["PKIX_ECDSA_P256_SHA_256"].raw},
	} {
		raw := keyedRoot(t, public, "", misnamed.details, misnamed.raw)

		_, readErr := sigstore.ReadRoot(raw)
		_, theirErr := root.NewTrustedRootFromJSON(raw)

		if readErr == nil || theirErr != nil {
			t.Errorf("%s: read with %v, and by sigstore-go with %v", name, readErr, theirErr)
		}
	}

	lattice, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}

	larger, err := x509.MarshalPKIXPublicKey(lattice.Public())
	if err != nil {
		t.Fatal(err)
	}

	raw := keyedRoot(t, public, "", "ML_DSA_44", larger)

	_, err = sigstore.ReadRoot(raw)
	_, theirErr := root.NewTrustedRootFromJSON(raw)

	if err == nil || theirErr == nil {
		t.Errorf("a key of ML-DSA-65 said of ML-DSA-44: read with %v, and by sigstore-go with %v", err, theirErr)
	}
}

// signs is a log's signature of a text: over the hash that goes with its
// key, or over the text itself by an Ed25519 or an ML-DSA key.
func signs(t *testing.T, key crypto.Signer, text string) []byte {
	t.Helper()

	var (
		digest = []byte(text)
		hash   crypto.Hash
	)

	switch held := key.(type) {
	case *ecdsa.PrivateKey:
		switch held.Curve {
		case elliptic.P256():
			sum := sha256.Sum256(digest)
			digest, hash = sum[:], crypto.SHA256
		case elliptic.P384():
			sum := sha512.Sum384(digest)
			digest, hash = sum[:], crypto.SHA384
		default:
			sum := sha512.Sum512(digest)
			digest, hash = sum[:], crypto.SHA512
		}
	case *rsa.PrivateKey:
		sum := sha256.Sum256(digest)
		digest, hash = sum[:], crypto.SHA256
	}

	signature, err := key.Sign(rand.Reader, digest, hash)
	if err != nil {
		t.Fatal(err)
	}

	return signature
}

// told is what tells a key under a checkpoint: of the first Rekor the hash
// of the key as X.509 writes it, and of the second the same for a key on a
// curve, and for another a hash of the name, the kind and the key.
func told(t *testing.T, name string, key crypto.PublicKey) uint32 {
	t.Helper()

	written, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}

	hashed := written

	if name != "" {
		switch held := key.(type) {
		case ed25519.PublicKey:
			hashed = append([]byte(name+"\n\x01"), held...)
		case *rsa.PublicKey:
			hashed = append([]byte(name+"\n\xffPKIX-RSA-PKCS#1v1.5"), written...)
		}
	}

	hash := sha256.Sum256(hashed)

	return binary.BigEndian.Uint32(hash[:])
}

// firstEntry is a bundle as JSON has it, and its first log entry.
func firstEntry(t *testing.T, raw []byte) (whole, entry tree) {
	t.Helper()

	if err := json.Unmarshal(raw, &whole); err != nil {
		t.Fatal(err)
	}

	_, entries := entriesOf(t, whole)
	if len(entries) == 0 {
		t.Fatal("the bundle has no log entry")
	}

	entry, known := entries[0].(tree)
	if !known {
		t.Fatal("the bundle's log entry is no object")
	}

	return whole, entry
}

// relogged is a bundle whose first log entry is signed anew by another key:
// its promise and its checkpoint, each when it has one, the checkpoint under
// the name the log's own signature is under. The entry, its place and its
// proof stay.
func relogged(t *testing.T, raw []byte, key crypto.Signer, named bool) []byte {
	t.Helper()

	whole, entry := firstEntry(t, raw)

	text := func(names ...string) string {
		value, said := in(entry, names...).(string)
		if !said {
			t.Fatalf("the entry has no %s", strings.Join(names, " of "))
		}

		return value
	}

	if promise, promised := entry["inclusionPromise"].(tree); promised {
		id, err := base64.StdEncoding.DecodeString(text("logId", "keyId"))
		if err != nil {
			t.Fatal(err)
		}

		promise["signedEntryTimestamp"] = signs(t, key, `{"body":"`+text("canonicalizedBody")+
			`","integratedTime":`+text("integratedTime")+
			`,"logID":"`+hex.EncodeToString(id)+
			`","logIndex":`+text("logIndex")+`}`)
	}

	if checkpoint, proven := in(entry, "inclusionProof", "checkpoint").(tree); proven {
		tree, under, _ := strings.Cut(text("inclusionProof", "checkpoint", "envelope"), "\n\n")
		name, _, _ := strings.Cut(strings.TrimPrefix(under, "— "), " ")

		tells := told(t, "", key.Public())
		if named {
			tells = told(t, name, key.Public())
		}

		checkpoint["envelope"] = tree + "\n\n— " + name + " " + base64.StdEncoding.EncodeToString(
			append(binary.BigEndian.AppendUint32(nil, tells), signs(t, key, tree+"\n")...),
		) + "\n"
	}

	written, err := json.Marshal(whole)
	if err != nil {
		t.Fatal(err)
	}

	return written
}

// without is a bundle whose first log entry has not one of its members: its
// promise, or its proof.
func without(t *testing.T, raw []byte, member string) []byte {
	t.Helper()

	whole, entry := firstEntry(t, raw)

	delete(entry, member)

	written, err := json.Marshal(whole)
	if err != nil {
		t.Fatal(err)
	}

	return written
}

// An entry of a log whose key is of each kind is counted as sigstore-go
// counts it. Bundles of the first Rekor and one of the second are each
// given a trusted root that lists their log under a new key, and the log's
// signatures made anew by that key: the two agree on whether the bundle is
// refused, on how many logs hold it and on the times. Under an ML-DSA-44
// key a promise counts for both, and a proof refuses the bundle for both.
func TestAnEntryUnderALogsKeyOfEachKindIsCountedAsSigstoreGoCountsIt(t *testing.T) {
	t.Parallel()

	// Bundles to sign anew: one of the first Rekor promised and proven, one
	// of version 0.1, which a promise alone is enough for, and one of the
	// second Rekor, proven under the name its log is served at.
	var first, oldest, second struct {
		raw, root []byte
		id        string
	}

	for _, path := range on(t, filepath.Join("testdata", "bundle-verify", "*", "bundle.sigstore.json")) {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}

		rawRoot := optional(t, filepath.Join(filepath.Dir(path), "trusted_root.json"), publicRoot)

		read, err := sigstore.ReadBundle(raw)
		trusted, rootErr := sigstore.ReadRoot(rawRoot)

		if err != nil || rootErr != nil || len(read.Entries) != 1 || read.Entries[0].Proof == nil {
			continue
		}

		if logs, _, err := sigstore.Entered(trusted, read); err != nil || logs != 1 {
			continue
		}

		entry := read.Entries[0]
		id := base64.StdEncoding.EncodeToString(entry.LogID)

		switch {
		case entry.Version == "0.0.2" && second.raw == nil:
			second.raw, second.root, second.id = raw, rawRoot, id
		case entry.Version != "0.0.1" || entry.Promise == nil:
		case strings.Contains(string(raw), `bundle+json;version=0.1"`):
			if oldest.raw == nil {
				oldest.raw, oldest.root, oldest.id = raw, rawRoot, id
			}
		case first.raw == nil:
			first.raw, first.root, first.id = raw, rawRoot, id
		}
	}

	if first.raw == nil || oldest.raw == nil || second.raw == nil {
		t.Fatal("the suite no longer has a bundle of each Rekor to sign anew")
	}

	var held, refused int

	for name, each := range logKeys(t) {
		for of, made := range map[string]struct {
			raw, root []byte
		}{
			"the first Rekor, promised and proven": {
				relogged(t, first.raw, each.key, false), keyedRoot(t, first.root, first.id, each.details, each.raw),
			},
			"the first Rekor, proven": {
				without(t, relogged(t, first.raw, each.key, false), "inclusionPromise"),
				keyedRoot(t, first.root, first.id, each.details, each.raw),
			},
			"the first Rekor, promised": {
				relogged(t, without(t, oldest.raw, "inclusionProof"), each.key, false),
				keyedRoot(t, oldest.root, oldest.id, each.details, each.raw),
			},
			"the second Rekor": {
				relogged(t, second.raw, each.key, true), keyedRoot(t, second.root, second.id, each.details, each.raw),
			},
		} {
			where := name + ", " + of

			trusted, err := sigstore.ReadRoot(made.root)
			if err != nil {
				t.Fatalf("%s: %v", where, err)
			}

			theirRoot, err := root.NewTrustedRootFromJSON(made.root)
			if err != nil {
				t.Fatalf("%s: %v", where, err)
			}

			read, err := sigstore.ReadBundle(made.raw)
			if err != nil {
				t.Fatalf("%s: %v", where, err)
			}

			count, times, err := sigstore.Entered(trusted, read)
			theirCount, theirTimes, theirErr := counted(made.raw, theirRoot)

			// An ML-DSA key holds a promise, and no checkpoint.
			proves := each.details != "ML_DSA_44" || of == "the first Rekor, promised"

			switch {
			case (err == nil) != (theirErr == nil):
				t.Errorf("%s: held with %v, and by sigstore-go with %v", where, err, theirErr)
			case err == nil && (count != theirCount || !slices.EqualFunc(times, theirTimes, time.Time.Equal)):
				t.Errorf("%s: %d logs at %v, and for sigstore-go %d at %v", where, count, times, theirCount, theirTimes)
			case !proves && err == nil:
				t.Errorf("%s: %d logs, where the bundle is refused", where, count)
			case proves && (err != nil || count != 1):
				t.Errorf("%s: %d logs with %v, where the log holds it", where, count, err)
			case err != nil:
				refused++
			default:
				held++
			}
		}
	}

	t.Logf("%d held by a log, %d refused", held, refused)
}
