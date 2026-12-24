package sigstore_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"go.farcloser.world/trust/internal/sigstore"
)

type object = map[string]any

// fixture is a file the library's package sigstore is tested with.
func fixture(tb testing.TB, name string) []byte {
	tb.Helper()

	raw, err := os.ReadFile(filepath.Join("..", "..", "sigstore", "testdata", name))
	if err != nil {
		tb.Fatal(err)
	}

	return raw
}

// edited is a JSON object with a change made to it.
func edited(t *testing.T, raw []byte, change func(object)) []byte {
	t.Helper()

	var read object

	if err := json.Unmarshal(raw, &read); err != nil {
		t.Fatal(err)
	}

	change(read)

	written, err := json.Marshal(read)
	if err != nil {
		t.Fatal(err)
	}

	return written
}

// in is the member of an object that is itself one, or the one at an index
// of the member that is a list of them. One that is not there fails the test
// that asks for it.
func in(t *testing.T, from object, member string, index ...int) object {
	t.Helper()

	held := from[member]

	if len(index) > 0 {
		list, listed := held.([]any)
		if !listed || len(list) <= index[0] {
			t.Fatalf("%q is no list of %d", member, index[0]+1)
		}

		held = list[index[0]]
	}

	within, there := held.(object)
	if !there {
		t.Fatalf("%q is no object", member)
	}

	return within
}

// replaced is text with the first of some part of it changed, which has to
// be there.
func replaced(t *testing.T, raw []byte, old, with string) []byte {
	t.Helper()

	if !strings.Contains(string(raw), old) {
		t.Fatalf("%q is not there to change", old)
	}

	return []byte(strings.Replace(string(raw), old, with, 1))
}

// The trusted root of the public sigstore is read: its two certificate
// authorities, its timestamp authority, its logs, each with its key and the
// time it is trusted for.
func TestTheTrustedRootOfThePublicSigstoreIsRead(t *testing.T) {
	t.Parallel()

	read, err := sigstore.ReadRoot(fixture(t, "trusted_root.json"))
	if err != nil {
		t.Fatal(err)
	}

	if len(read.Certifiers) != 2 || len(read.Timestampers) != 1 || len(read.CertificateLogs) != 2 ||
		len(read.Logs) != 2 {
		t.Fatalf("read %d certificate authorities, %d timestamp authorities, %d certificate logs and %d logs",
			len(read.Certifiers), len(read.Timestampers), len(read.CertificateLogs), len(read.Logs))
	}

	first, second := read.Logs[0], read.Logs[1]

	if hex.EncodeToString(first.ID) != "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d" ||
		first.BaseURL != "https://rekor.sigstore.dev" ||
		!first.Valid.Start.Equal(time.Date(2021, time.January, 12, 11, 53, 27, 0, time.UTC)) ||
		!first.Valid.End.IsZero() {
		t.Errorf("the first log is read as %x at %q for %v", first.ID, first.BaseURL, first.Valid)
	}

	if key, held := first.Key.(*ecdsa.PublicKey); !held || key.Curve != elliptic.P256() {
		t.Errorf("the first log's key is read as a %T", first.Key)
	}

	if _, held := second.Key.(ed25519.PublicKey); !held || second.BaseURL != "https://log2025-1.rekor.sigstore.dev" {
		t.Errorf("the second log is read as %q with a %T", second.BaseURL, second.Key)
	}

	if log := read.CertificateLogs[0]; hex.EncodeToString(
		log.ID,
	) != "086092f02852ff6845d1d16b27849c456718ac163dc338d26de6bc2206366f72" ||
		!log.Valid.End.Equal(time.Date(2022, time.October, 31, 23, 59, 59, 999000000, time.UTC)) {
		t.Errorf("the first certificate log is read as %x until %v", log.ID, log.Valid.End)
	}

	if certifier := read.Certifiers[1]; len(certifier.Chain) != 2 ||
		certifier.Chain[0].Subject.CommonName != "sigstore-intermediate" ||
		certifier.Chain[1].Subject.CommonName != "sigstore" ||
		!certifier.Valid.Start.Equal(time.Date(2022, time.April, 13, 20, 6, 15, 0, time.UTC)) ||
		!certifier.Valid.End.IsZero() {
		t.Errorf(
			"the second certificate authority is read as %d certificates for %v",
			len(certifier.Chain),
			certifier.Valid,
		)
	}

	if stamper := read.Timestampers[0]; len(stamper.Chain) != 2 ||
		!stamper.Valid.Start.Equal(time.Date(2025, time.July, 4, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("the timestamp authority is read as %d certificates from %v", len(stamper.Chain), stamper.Valid.Start)
	}
}

// A trusted root may say less and still be one: a member that is null, an
// authority with no time, a list that is not there.
func TestATrustedRootThatSaysLessIsRead(t *testing.T) {
	t.Parallel()

	read, err := sigstore.ReadRoot(edited(t, fixture(t, "trusted_root.json"), func(root object) {
		delete(root, "ctlogs")
		delete(root, "timestampAuthorities")
		in(t, root, "tlogs", 0)["operator"] = nil
		in(t, root, "tlogs", 0)["checkpointKeyId"] = nil
		in(t, in(t, in(t, root, "tlogs", 0), "publicKey"), "validFor")["end"] = nil
		delete(in(t, root, "certificateAuthorities", 0), "validFor")
	}))
	if err != nil {
		t.Fatal(err)
	}

	if len(read.CertificateLogs) != 0 || len(read.Timestampers) != 0 || len(read.Logs) != 2 {
		t.Errorf("read %d certificate logs, %d timestamp authorities and %d logs",
			len(read.CertificateLogs), len(read.Timestampers), len(read.Logs))
	}

	if valid := read.Certifiers[0].Valid; !valid.Start.IsZero() || !valid.End.IsZero() {
		t.Errorf("an authority with no time is read as trusted for %v", valid)
	}
}

// A log's key is read in each kind there is one of, for a log of signatures
// and for one of certificates: on each curve, an Ed25519 key, an RSA key in
// the encoding of PKCS #1 and in that of X.509 under the name of its size,
// and an ML-DSA-44 key.
func TestALogsKeyIsReadInEachKind(t *testing.T) {
	t.Parallel()

	pkix := func(key crypto.PublicKey) []byte {
		written, err := x509.MarshalPKIXPublicKey(key)
		if err != nil {
			t.Fatal(err)
		}

		return written
	}

	curved := func(curve elliptic.Curve) crypto.PublicKey {
		made, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}

		return &made.PublicKey
	}

	edwards, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	lattice, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}

	type kind struct {
		details string
		key     crypto.PublicKey
		raw     []byte
	}

	kinds := map[string]kind{}

	for details, key := range map[string]crypto.PublicKey{
		"PKIX_ECDSA_P256_SHA_256": curved(elliptic.P256()),
		"PKIX_ECDSA_P384_SHA_384": curved(elliptic.P384()),
		"PKIX_ECDSA_P521_SHA_512": curved(elliptic.P521()),
		"PKIX_ED25519":            edwards,
		"ML_DSA_44":               lattice.Public(),
	} {
		kinds[details] = kind{details, key, pkix(key)}
	}

	for bits, details := range map[int]string{
		2048: "PKIX_RSA_PKCS1V15_2048_SHA256",
		3072: "PKIX_RSA_PKCS1V15_3072_SHA256",
		4096: "PKIX_RSA_PKCS1V15_4096_SHA256",
	} {
		made, known := sized(t, bits).Public().(*rsa.PublicKey)
		if !known {
			t.Fatal("the key made is no RSA key")
		}

		kinds[details] = kind{details, made, pkix(made)}
		kinds[fmt.Sprintf("PKCS1_RSA_PKCS1V5 of %d bits", bits)] = kind{
			"PKCS1_RSA_PKCS1V5", made, x509.MarshalPKCS1PublicKey(made),
		}
	}

	for name, each := range kinds {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			read, err := sigstore.ReadRoot(edited(t, fixture(t, "trusted_root.json"), func(root object) {
				for _, logs := range []string{"tlogs", "ctlogs"} {
					key := in(t, in(t, root, logs, 0), "publicKey")
					key["keyDetails"] = each.details
					key["rawBytes"] = each.raw
				}
			}))
			if err != nil {
				t.Fatal(err)
			}

			for of, log := range map[string]sigstore.Log{
				"signatures": read.Logs[0], "certificates": read.CertificateLogs[0],
			} {
				key, compared := log.Key.(interface {
					Equal(other crypto.PublicKey) bool
				})
				if !compared || !key.Equal(each.key) {
					t.Errorf("the key of the log of %s is read as a %T, and is not the one given", of, log.Key)
				}
			}
		})
	}
}

// A time is read to the nanosecond, the nine digits the protocol buffers
// write at most, and an RSA key at each size the sigstore projects sign
// with.
func TestATimeToTheNanosecondAndAnRSAKeyOfEachSizeAreRead(t *testing.T) {
	t.Parallel()

	for _, bits := range []int{2048, 3072, 4096} {
		made, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}

		read, err := sigstore.ReadRoot(edited(t, fixture(t, "trusted_root.json"), func(root object) {
			key := in(t, in(t, root, "tlogs", 0), "publicKey")
			key["keyDetails"] = "PKCS1_RSA_PKCS1V5"
			key["rawBytes"] = x509.MarshalPKCS1PublicKey(&made.PublicKey)
			in(t, key, "validFor")["start"] = "2021-01-12T11:53:27.123456789Z"
		}))
		if err != nil {
			t.Fatalf("a key of %d bits: %v", bits, err)
		}

		if key, held := read.Logs[0].Key.(*rsa.PublicKey); !held || !key.Equal(&made.PublicKey) {
			t.Errorf("a key of %d bits is read as a %T", bits, read.Logs[0].Key)
		}

		if at := time.Date(
			2021,
			time.January,
			12,
			11,
			53,
			27,
			123456789,
			time.UTC,
		); !read.Logs[0].Valid.Start.Equal(
			at,
		) {
			t.Errorf("a start to the nanosecond is read as %s", read.Logs[0].Valid.Start)
		}
	}
}

// A time is bounded as an instant: one written in a zone of its own is read
// when the instant is of the years 1 to 9999, whatever year is written.
func TestATimeAtEachBoundIsReadInAnyZone(t *testing.T) {
	t.Parallel()

	read, err := sigstore.ReadRoot(edited(t, fixture(t, "trusted_root.json"), func(root object) {
		valid := in(t, in(t, in(t, root, "tlogs", 0), "publicKey"), "validFor")
		valid["start"] = "0000-12-31T23:00:01-01:00"
		valid["end"] = "9999-12-31T22:59:59-01:00"
	}))
	if err != nil {
		t.Fatal(err)
	}

	first := time.Date(1, time.January, 1, 0, 0, 1, 0, time.UTC)
	last := time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC)

	if valid := read.Logs[0].Valid; !valid.Start.Equal(first) || !valid.End.Equal(last) {
		t.Errorf("read from %s until %s, want from %s until %s", valid.Start, valid.End, first, last)
	}
}

// What is no trusted root is refused: another media type, a member that is
// not known, or named twice, or in another case, an authority with no
// certificate, a log with no identifier, no key, no time its key is good
// from, or a key that is not what its details say.
func TestWhatIsNoTrustedRootIsRefused(t *testing.T) {
	t.Parallel()

	whole := fixture(t, "trusted_root.json")

	edit := func(change func(object)) []byte { return edited(t, whole, change) }
	log := func(root object) object { return in(t, root, "tlogs", 0) }
	key := func(root object) object { return in(t, log(root), "publicKey") }
	start := func(root object, at string) { in(t, key(root), "validFor")["start"] = at }
	end := func(root object, at string) { in(t, key(root), "validFor")["end"] = at }
	trusted := func(root object) object { return in(t, in(t, root, "certificateAuthorities", 0), "validFor") }

	// A key on a curve that has no details of its own, as PKIX has it.
	curved := func(curve elliptic.Curve) []byte {
		made, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}

		pkix, err := x509.MarshalPKIXPublicKey(&made.PublicKey)
		if err != nil {
			t.Fatal(err)
		}

		return pkix
	}

	// An RSA key of some size, and as PKCS #1 has it.
	factoredKey := func(bits int) *rsa.PublicKey {
		made, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}

		return &made.PublicKey
	}
	factored := func(bits int) []byte { return x509.MarshalPKCS1PublicKey(factoredKey(bits)) }

	// A key as X.509 has it.
	pkix := func(key crypto.PublicKey) []byte {
		written, err := x509.MarshalPKIXPublicKey(key)
		if err != nil {
			t.Fatal(err)
		}

		return written
	}

	// An ML-DSA key of some parameters.
	lattice := func(of mldsa.Parameters) crypto.PublicKey {
		made, err := mldsa.GenerateKey(of)
		if err != nil {
			t.Fatal(err)
		}

		return made.Public()
	}

	keyed := func(raw []byte, details any) []byte {
		return edit(func(root object) {
			key(root)["rawBytes"] = raw

			if details == nil {
				delete(key(root), "keyDetails")
			} else {
				key(root)["keyDetails"] = details
			}
		})
	}

	for name, refused := range map[string]struct {
		root  []byte
		wants string
	}{
		"nothing":                  {nil, "not read"},
		"another media type":       {edit(func(root object) { root["mediaType"] = "application/vnd.dev.sigstore.trustedroot+json;version=0.2" }), "version 0.1"},
		"no media type":            {edit(func(root object) { delete(root, "mediaType") }), "version 0.1"},
		"an unknown member":        {edit(func(root object) { root["other"] = 1 }), `"other"`},
		"an unknown member within": {edit(func(root object) { key(root)["other"] = 1 }), `"other"`},
		"a member in another case": {replaced(t, whole, `"tlogs"`, `"Tlogs"`), `"Tlogs"`},
		"a member twice":           {replaced(t, whole, `"mediaType"`, `"mediaType": "", "mediaType"`), "duplicate"},
		"something after it":       {append(slices.Clone(whole), "{}"...), "not read"},
		"a key that is no base64":  {edit(func(root object) { key(root)["rawBytes"] = "A-_=" }), "not read"},
		"a time that is none":      {edit(func(root object) { in(t, key(root), "validFor")["start"] = "2021-01-12 11:53:27" }), "not read"},

		"an authority with no certificate": {edit(func(root object) {
			in(t, in(t, root, "certificateAuthorities", 0), "certChain")["certificates"] = []any{}
		}), "has no certificate"},
		"an authority with no chain": {edit(func(root object) {
			delete(in(t, root, "certificateAuthorities", 0), "certChain")
		}), "has no certificate"},
		"a timestamp authority with no certificate": {edit(func(root object) {
			in(t, in(t, root, "timestampAuthorities", 0), "certChain")["certificates"] = []any{}
		}), "has no certificate"},
		"a certificate that is none": {edit(func(root object) {
			in(t, in(t, in(t, root, "certificateAuthorities", 1), "certChain"), "certificates", 1)["rawBytes"] = []byte("none")
		}), "a certificate of"},

		"a log of another hash":   {edit(func(root object) { log(root)["hashAlgorithm"] = "SHA2_512" }), "another hash"},
		"a log of no hash":        {edit(func(root object) { delete(log(root), "hashAlgorithm") }), "another hash"},
		"a log with no id":        {edit(func(root object) { delete(log(root), "logId") }), "no identifier"},
		"a log with an empty id":  {edit(func(root object) { in(t, log(root), "logId")["keyId"] = "" }), "no identifier"},
		"a log with no key":       {edit(func(root object) { delete(log(root), "publicKey") }), "no key"},
		"a log with an empty key": {edit(func(root object) { key(root)["rawBytes"] = "" }), "no key"},
		"a log with no time":      {edit(func(root object) { delete(key(root), "validFor") }), "good from"},
		"a log with no start":     {edit(func(root object) { delete(in(t, key(root), "validFor"), "start") }), "good from"},
		"a certificate log with no id": {edit(func(root object) {
			delete(in(t, root, "ctlogs", 1), "logId")
		}), "no identifier"},

		"a key that is none":     {edit(func(root object) { key(root)["rawBytes"] = []byte("none") }), "PKIX_ECDSA_P256_SHA_256"},
		"a key of another curve": {edit(func(root object) { key(root)["keyDetails"] = "PKIX_ECDSA_P384_SHA_384" }), "not of the kind"},
		"a key on no curve said on one": {edit(func(root object) {
			in(t, in(t, root, "tlogs", 1), "publicKey")["keyDetails"] = "PKIX_ECDSA_P256_SHA_256"
		}), "not of the kind"},
		"a key on no curve said on the other": {edit(func(root object) {
			in(t, in(t, root, "tlogs", 1), "publicKey")["keyDetails"] = "PKIX_ECDSA_P384_SHA_384"
		}), "not of the kind"},
		"a key on a curve said on none": {edit(func(root object) { key(root)["keyDetails"] = "PKIX_ED25519" }), "not of the kind"},
		"a key on P-256 said on P-521":  {edit(func(root object) { key(root)["keyDetails"] = "PKIX_ECDSA_P521_SHA_512" }), "not of the kind"},
		"a key on P-256 said ML-DSA-44": {edit(func(root object) { key(root)["keyDetails"] = "ML_DSA_44" }), "not of the kind"},
		"a key of a kind not read":      {edit(func(root object) { key(root)["keyDetails"] = "PKIX_RSA_PSS_2048_SHA256" }), "not of the kind"},
		"a key of no kind":              {edit(func(root object) { delete(key(root), "keyDetails") }), "not of the kind"},
		"a key in another encoding":     {edit(func(root object) { key(root)["keyDetails"] = "PKCS1_RSA_PKCS1V5" }), "PKCS1_RSA_PKCS1V5"},
		"a key's kind as its number":    {edit(func(root object) { key(root)["keyDetails"] = 5 }), "not read"},
		"a log's hash in another case":  {edit(func(root object) { log(root)["hashAlgorithm"] = "sha2_256" }), "another hash"},

		"a key on P-521 of no kind":       {keyed(curved(elliptic.P521()), nil), "not of the kind"},
		"a key on P-521 of an empty kind": {keyed(curved(elliptic.P521()), ""), "not of the kind"},
		"a key on P-224 of no kind":       {keyed(curved(elliptic.P224()), nil), "not of the kind"},
		"a key on P-224 of an empty kind": {keyed(curved(elliptic.P224()), ""), "not of the kind"},
		"an RSA key of 1024 bits":         {keyed(factored(1024), "PKCS1_RSA_PKCS1V5"), "2048, 3072 or 4096"},
		"an RSA key of 2040 bits":         {keyed(factored(2040), "PKCS1_RSA_PKCS1V5"), "2048, 3072 or 4096"},

		"an RSA key of 2040 bits, as X.509 has it": {
			keyed(pkix(factoredKey(2040)), "PKIX_RSA_PKCS1V15_2048_SHA256"), "2048, 3072 or 4096",
		},
		"an RSA key of 2048 bits said of 3072": {
			keyed(pkix(factoredKey(2048)), "PKIX_RSA_PKCS1V15_3072_SHA256"), "not of the kind",
		},
		"an RSA key as X.509 has it, of no kind": {keyed(pkix(factoredKey(2048)), nil), "not of the kind"},
		"an RSA key as X.509 has it, said as PKCS #1 has it": {
			keyed(pkix(factoredKey(2048)), "PKCS1_RSA_PKCS1V5"), "PKCS1_RSA_PKCS1V5",
		},
		"an RSA key as PKCS #1 has it, said as X.509 has it": {
			keyed(factored(2048), "PKIX_RSA_PKCS1V15_2048_SHA256"), "PKIX_RSA_PKCS1V15_2048_SHA256",
		},
		"a key of ML-DSA-65 said of ML-DSA-44": {keyed(pkix(lattice(mldsa.MLDSA65())), "ML_DSA_44"), "not of the kind"},
		"a key of ML-DSA-44 of no kind":        {keyed(pkix(lattice(mldsa.MLDSA44())), nil), "not of the kind"},
		"a key of ML-DSA-44 said on P-256": {
			keyed(pkix(lattice(mldsa.MLDSA44())), "PKIX_ECDSA_P256_SHA_256"), "not of the kind",
		},

		"a key good from the first instant": {edit(func(root object) { start(root, "0001-01-01T00:00:00Z") }), "no time"},
		"a time before year 1":              {edit(func(root object) { start(root, "0000-06-01T00:00:00Z") }), "not read"},
		"a time to a tenth digit":           {edit(func(root object) { start(root, "2021-01-12T11:53:27.0000000001Z") }), "not read"},

		// The instant is what is bounded, and not the year its zone writes.
		"a key good from an hour before year 1": {
			edit(func(root object) { start(root, "0001-01-01T00:00:00+01:00") }), "not read",
		},
		"a key good from a second before year 1": {
			edit(func(root object) { start(root, "0001-01-01T00:59:59+01:00") }), "not read",
		},
		"a key good from an hour after year 9999": {
			edit(func(root object) { start(root, "9999-12-31T23:59:59-01:00") }), "not read",
		},
		"a key good until an hour before year 1": {
			edit(func(root object) { end(root, "0001-01-01T00:00:00+01:00") }), "not read",
		},
		"a key good until an hour after year 9999": {
			edit(func(root object) { end(root, "9999-12-31T23:59:59-01:00") }), "not read",
		},
		"an authority trusted from an hour before year 1": {
			edit(func(root object) { trusted(root)["start"] = "0001-01-01T00:00:00+01:00" }), "not read",
		},
		"an authority trusted from an hour after year 9999": {
			edit(func(root object) { trusted(root)["start"] = "9999-12-31T23:59:59-01:00" }), "not read",
		},
		"a key good from the first instant, written in year 0": {
			edit(func(root object) { start(root, "0000-12-31T23:00:00-01:00") }), "no time",
		},

		"a key good until the first instant": {
			edit(func(root object) { end(root, "0001-01-01T00:00:00Z") }), "reads as none",
		},
		"a key good until the first instant, written in year 0": {
			edit(func(root object) { end(root, "0000-12-31T23:00:00-01:00") }), "reads as none",
		},
		"an authority trusted until the first instant": {
			edit(func(root object) { trusted(root)["end"] = "0001-01-01T00:00:00Z" }), "reads as none",
		},
		"a timestamp authority trusted until the first instant": {edit(func(root object) {
			in(t, in(t, root, "timestampAuthorities", 0), "validFor")["end"] = "0001-01-01T00:00:00Z"
		}), "reads as none"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := sigstore.ReadRoot(refused.root)
			if err == nil || !strings.Contains(err.Error(), refused.wants) {
				t.Errorf("read with %v, where it is refused with %q", err, refused.wants)
			}
		})
	}
}
