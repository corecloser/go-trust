package sigstore_test

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"

	"go.farcloser.world/trust/internal/sigstore"
)

// The name the log under test is served at, and so signs under.
const logName = "log.example"

// treeText is what a checkpoint says of a tree.
func treeText(origin string, size uint64, root []byte) string {
	return fmt.Sprintf("%s\n%d\n%s\n", origin, size, base64.StdEncoding.EncodeToString(root))
}

// signedBy is the signature of a text by a key, as a log signs: over the
// hash that goes with its key, or over the text itself by an Ed25519 key.
func signedBy(t *testing.T, key crypto.Signer, text string) []byte {
	t.Helper()

	var (
		digest []byte
		hash   crypto.Hash
	)

	switch held := key.(type) {
	case *ecdsa.PrivateKey:
		switch held.Curve {
		case elliptic.P256():
			sum := sha256.Sum256([]byte(text))
			digest, hash = sum[:], crypto.SHA256
		case elliptic.P384():
			sum := sha512.Sum384([]byte(text))
			digest, hash = sum[:], crypto.SHA384
		default:
			sum := sha512.Sum512([]byte(text))
			digest, hash = sum[:], crypto.SHA512
		}
	case *rsa.PrivateKey:
		sum := sha256.Sum256([]byte(text))
		digest, hash = sum[:], crypto.SHA256
	default:
		digest = []byte(text)
	}

	signature, err := key.Sign(rand.Reader, digest, hash)
	if err != nil {
		t.Fatal(err)
	}

	return signature
}

// written is a key as it is written apart from a certificate.
func written(t *testing.T, key crypto.PublicKey) []byte {
	t.Helper()

	raw, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}

	return raw
}

// plainHash tells a key as the first Rekor does: by the hash of the key as
// it is written.
func plainHash(t *testing.T, key crypto.PublicKey) uint32 {
	t.Helper()

	hash := sha256.Sum256(written(t, key))

	return binary.BigEndian.Uint32(hash[:])
}

// namedHash tells a key as the second Rekor does: a key on a curve the same
// way, another by the name it signs under, its kind, and itself.
func namedHash(t *testing.T, name string, key crypto.PublicKey) uint32 {
	t.Helper()

	var hashed []byte

	switch held := key.(type) {
	case ed25519.PublicKey:
		hashed = append([]byte(name+"\n\x01"), held...)
	case *rsa.PublicKey:
		hashed = append([]byte(name+"\n\xffPKIX-RSA-PKCS#1v1.5"), written(t, key)...)
	default:
		return plainHash(t, key)
	}

	hash := sha256.Sum256(hashed)

	return binary.BigEndian.Uint32(hash[:])
}

// under is a line under a checkpoint: a name, what tells the key, and a
// signature.
func under(name string, key uint32, signature []byte) string {
	return "— " + name + " " +
		base64.StdEncoding.EncodeToString(append(binary.BigEndian.AppendUint32(nil, key), signature...)) + "\n"
}

// A checkpoint of the first Rekor is read when every signature under it is
// the log's, by a key of each kind: the tree's name as the log has it, its
// size and the hash at its root.
func TestACheckpointOfTheFirstRekorIsRead(t *testing.T) {
	t.Parallel()

	root := sha256.Sum256([]byte("a tree"))
	text := treeText("rekor.example - 1234", 42, root[:])

	for _, kind := range []string{"P-256", "P-384", "P-521", "RSA", "EdDSA"} {
		key := held(t, kind).key
		log := sigstore.Log{Key: key.Public()}
		own := under("rekor.example", plainHash(t, key.Public()), signedBy(t, key, text))
		more := text + "Timestamp: 1700000000\n"
		apart := text + "\nafter an empty line\n"
		largest := treeText("rekor.example - 1234", 1<<64-1, root[:])

		// The largest size there is, which is also the longest written, is
		// read: only the size differs from the others.
		tree, err := sigstore.ReadCheckpoint(
			log,
			largest+"\n"+under("rekor.example", plainHash(t, key.Public()), signedBy(t, key, largest)),
		)
		if err != nil || tree.Size != 1<<64-1 {
			t.Fatalf("the largest tree is read as %+v with %v", tree, err)
		}

		for name, signed := range map[string]string{
			"saying more after an empty line": apart + "\n" +
				under("rekor.example", plainHash(t, key.Public()), signedBy(t, key, apart)),
			"signed once":  text + "\n" + own,
			"signed twice": text + "\n" + own + under("another.name", plainHash(t, key.Public()), signedBy(t, key, text)),
			"saying more of its own": more + "\n" +
				under("rekor.example", plainHash(t, key.Public()), signedBy(t, key, more)),
		} {
			t.Run(kind+" "+name, func(t *testing.T) {
				t.Parallel()

				read, err := sigstore.ReadCheckpoint(log, signed)
				if err != nil {
					t.Fatal(err)
				}

				if read.Origin != "rekor.example - 1234" || read.Size != 42 || !bytes.Equal(read.Hash, root[:]) {
					t.Fatalf("read as %+v", read)
				}
			})
		}
	}
}

// What is no checkpoint with signatures under it, one that is not the log's
// alone, and one that does not say a tree, are each refused.
func TestWhatIsNoCheckpointOfTheFirstRekorIsRefused(t *testing.T) {
	t.Parallel()

	root := sha256.Sum256([]byte("a tree"))
	text := treeText("rekor.example - 1234", 42, root[:])

	key, other := keyed(t), keyed(t)
	log := sigstore.Log{Key: key.Public()}
	told := plainHash(t, key.Public())
	own := under("rekor.example", told, signedBy(t, key, text))

	// by is a text signed by the log.
	by := func(text string) string {
		return text + "\n" + under("rekor.example", told, signedBy(t, key, text))
	}

	if _, err := sigstore.ReadCheckpoint(log, text+"\n"+own); err != nil {
		t.Fatal(err)
	}

	exchange, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	for name, refused := range map[string]struct {
		log    sigstore.Log
		signed string
		why    string
	}{
		"signed by another beside": {
			log,
			text + "\n" + own + under("witness.example", plainHash(t, other.Public()), signedBy(t, other, text)),
			"not signed by the log",
		},
		"signed by another alone": {
			log,
			text + "\n" + under("rekor.example", plainHash(t, other.Public()), signedBy(t, other, text)),
			"not signed by the log",
		},
		"signed by another, told as the log's key": {
			log,
			text + "\n" + under("rekor.example", told, signedBy(t, other, text)),
			"not signed by the log",
		},
		"signed by the log, told as another key": {
			log,
			text + "\n" + under("rekor.example", told+1, signedBy(t, key, text)),
			"not signed by the log",
		},
		"changed after it was signed": {
			log,
			treeText("rekor.example - 1234", 43, root[:]) + "\n" + own,
			"not signed by the log",
		},
		"of a log whose key signs nothing": {
			sigstore.Log{Key: exchange.Public()},
			text + "\n" + under("rekor.example", plainHash(t, exchange.Public()), signedBy(t, key, text)),
			"not signed by the log",
		},
		"of a log with what is no key": {sigstore.Log{Key: "a key"}, text + "\n" + own, "kind that signs no checkpoint"},

		"nothing":                       {log, "", "no checkpoint"},
		"with no line between":          {log, text + own, "no checkpoint"},
		"with nothing under":            {log, text + "\n", "no checkpoint"},
		"with a line that does not end": {log, strings.TrimSuffix(text+"\n"+own, "\n"), "no checkpoint"},
		"with a line that is no signature": {
			log,
			text + "\n" + own + "- " + strings.TrimPrefix(own, "— "),
			"no checkpoint",
		},
		"with a signature under no name": {
			log,
			text + "\n" + strings.Replace(own, "rekor.example", "", 1),
			"no checkpoint",
		},
		"with a signature under a name with a plus": {
			log,
			text + "\n" + strings.Replace(own, "rekor.example", "rekor+example", 1),
			"no checkpoint",
		},
		"with a name and nothing after": {log, text + "\n— rekor.example\n", "no checkpoint"},
		"with a name and a space":       {log, text + "\n— rekor.example \n", "no checkpoint"},
		"with what is no base64":        {log, text + "\n— rekor.example !!!!\n", "no checkpoint"},
		"with a signature of nothing": {
			log,
			text + "\n" + under("rekor.example", told, nil),
			"no checkpoint",
		},
		"with a signature too many": {
			log,
			text + "\n" + strings.Repeat(own, 101),
			"no checkpoint",
		},
		"with a tab in it": {log, by(text + "Note:\tthis\n"), "no checkpoint"},
		"with a line ended as on Windows": {
			log,
			by(strings.ReplaceAll(text, "\n", "\r\n")),
			"no checkpoint",
		},
		"with what is no text": {log, by(text + "\xff\n"), "no checkpoint"},

		"of a tree with no name":             {log, by("\n42\n" + strings.SplitN(text, "\n", 3)[2]), "no checkpoint"},
		"of a tree of a size that is none":   {log, by(strings.Replace(text, "\n42\n", "\nmany\n", 1)), "no checkpoint"},
		"of a tree of a size below nothing":  {log, by(strings.Replace(text, "\n42\n", "\n-42\n", 1)), "no checkpoint"},
		"of a tree of a size with a sign":    {log, by(strings.Replace(text, "\n42\n", "\n+42\n", 1)), "no checkpoint"},
		"of a tree of no size":               {log, by(strings.Replace(text, "\n42\n", "\n\n", 1)), "no checkpoint"},
		"of a tree of a size too large":      {log, by(strings.Replace(text, "\n42\n", "\n99999999999999999999\n", 1)), "no checkpoint"},
		"of a tree of a size written longer": {log, by(strings.Replace(text, "\n42\n", "\n000000000000000000042\n", 1)), "no checkpoint"},
		"of a tree with what is no hash":     {log, by("rekor.example - 1234\n42\n!!!!\n"), "no checkpoint"},
		"of a tree with no hash":             {log, by("rekor.example - 1234\n42\n"), "no checkpoint"},
		"of a name alone":                    {log, by("rekor.example - 1234\n"), "no checkpoint"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			read, err := sigstore.ReadCheckpoint(refused.log, refused.signed)
			if err == nil || !strings.Contains(err.Error(), refused.why) {
				t.Fatalf("read as %+v with %v", read, err)
			}
		})
	}

	// The most signatures a checkpoint is read with are read.
	if _, err := sigstore.ReadCheckpoint(log, text+"\n"+strings.Repeat(own, 100)); err != nil {
		t.Fatal(err)
	}
}

// A checkpoint signed by an RSA key of a size the sigstore projects do not
// sign with is the log's by no reading, of either Rekor: at 2048 bits it
// is, as the tests of each have it.
func TestACheckpointSignedByAnRSAKeyOfAnotherSizeIsRefused(t *testing.T) {
	t.Parallel()

	root := sha256.Sum256([]byte("a tree"))

	for _, bits := range []int{1024, 2040} {
		key := factored(t, bits).key

		text := treeText("rekor.example - 1234", 42, root[:])
		signed := text + "\n" + under("rekor.example", plainHash(t, key.Public()), signedBy(t, key, text))

		if read, err := sigstore.ReadCheckpoint(sigstore.Log{Key: key.Public()}, signed); err == nil {
			t.Errorf("a key of %d bits: read as %+v", bits, read)
		}

		text = treeText(logName, 42, root[:])
		signed = text + "\n" + under(logName, namedHash(t, logName, key.Public()), signedBy(t, key, text))

		if read, err := sigstore.ReadNamedCheckpoint(
			sigstore.Log{Key: key.Public(), BaseURL: "https://" + logName}, signed,
		); err == nil {
			t.Errorf("a key of %d bits, under the log's name: read as %+v", bits, read)
		}
	}
}

// A checkpoint of the second Rekor is read when it is of the tree named by
// the host the log is served at, and the log signed it under that name,
// whoever else signed beside.
func TestACheckpointOfTheSecondRekorIsRead(t *testing.T) {
	t.Parallel()

	root := sha256.Sum256([]byte("a tree"))
	text := treeText(logName, 42, root[:])

	witness := keyed(t)
	beside := under("witness.example", plainHash(t, witness.Public()), signedBy(t, witness, text))

	for _, kind := range []string{"P-256", "P-384", "P-521", "RSA", "EdDSA"} {
		key := held(t, kind).key
		log := sigstore.Log{Key: key.Public(), BaseURL: "https://" + logName}
		told := namedHash(t, logName, key.Public())
		own := under(logName, told, signedBy(t, key, text))
		more := text + "something of its own\n"

		elsewhere := log
		elsewhere.BaseURL = "https://" + logName + ":8443/api/v2/"

		for name, read := range map[string]struct {
			log    sigstore.Log
			signed string
		}{
			"signed by the log":           {log, text + "\n" + own},
			"signed by another before":    {log, text + "\n" + beside + own},
			"signed by another after":     {log, text + "\n" + own + beside},
			"served at a port and a path": {elsewhere, text + "\n" + own},
			"with a second line of the log's that is no signature": {
				log,
				text + "\n" + own + under(logName, told, []byte("nothing signed")),
			},
			"with the log's key under another name beside": {
				log,
				text + "\n" + under("another.name", told, []byte("nothing signed")) + own,
			},
			"with another key under the log's name beside": {
				log,
				text + "\n" + under(logName, told+1, []byte("nothing signed")) + own,
			},
			"saying more of its own": {
				log,
				more + "\n" + under(logName, told, signedBy(t, key, more)),
			},
		} {
			t.Run(kind+" "+name, func(t *testing.T) {
				t.Parallel()

				tree, err := sigstore.ReadNamedCheckpoint(read.log, read.signed)
				if err != nil {
					t.Fatal(err)
				}

				if tree.Origin != logName || tree.Size != 42 || !bytes.Equal(tree.Hash, root[:]) {
					t.Fatalf("read as %+v", tree)
				}
			})
		}
	}
}

// A checkpoint the log did not sign under its name, one of a tree of another
// name, and one of a log the trusted root does not say where is served, are
// each refused.
func TestWhatIsNoCheckpointOfTheSecondRekorIsRefused(t *testing.T) {
	t.Parallel()

	root := sha256.Sum256([]byte("a tree"))
	text := treeText(logName, 42, root[:])
	stranger := treeText("another.example", 42, root[:])

	key := twisted(t)
	witness := keyed(t)
	log := sigstore.Log{Key: key.Public(), BaseURL: "https://" + logName}
	told := namedHash(t, logName, key.Public())
	own := under(logName, told, signedBy(t, key, text))
	beside := under("witness.example", plainHash(t, witness.Public()), signedBy(t, witness, text))

	if _, err := sigstore.ReadNamedCheckpoint(log, text+"\n"+own); err != nil {
		t.Fatal(err)
	}

	at := func(address string) sigstore.Log {
		moved := log
		moved.BaseURL = address

		return moved
	}

	exchange, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	for name, refused := range map[string]struct {
		log    sigstore.Log
		signed string
		why    string
	}{
		"of a tree of another name": {
			log,
			stranger + "\n" + under(logName, told, signedBy(t, key, stranger)),
			"of a log of another name",
		},
		"signed by another alone": {log, text + "\n" + beside, "not signed by the log"},
		"signed by the log under another name": {
			log,
			text + "\n" + under("another.example", told, signedBy(t, key, text)),
			"not signed by the log",
		},
		"signed by the log, its key told as the first Rekor tells it": {
			log,
			text + "\n" + under(logName, plainHash(t, key.Public()), signedBy(t, key, text)),
			"not signed by the log",
		},
		"signed by the log, its key told for another name": {
			log,
			text + "\n" + under(logName, namedHash(t, "another.example", key.Public()), signedBy(t, key, text)),
			"not signed by the log",
		},
		"with a line of the log's that is no signature before one that is": {
			log,
			text + "\n" + under(logName, told, []byte("nothing signed")) + own,
			"not signed by the log",
		},
		"changed after it was signed": {
			log,
			treeText(logName, 43, root[:]) + "\n" + own,
			"not signed by the log",
		},
		"of a log served nowhere":           {at(""), text + "\n" + own, "does not say where the log is served"},
		"of a log served at no address":     {at("https://log example/"), text + "\n" + own, "does not say where"},
		"of a log served at a path alone":   {at("/api/v2"), text + "\n" + own, "does not say where"},
		"of a log served at an odd name":    {at("https://log+1.example/"), text + "\n" + own, "does not say where"},
		"of a log with a key of no kind":    {sigstore.Log{Key: exchange.Public(), BaseURL: log.BaseURL}, text + "\n" + own, "kind that signs no checkpoint"},
		"with nothing under":                {log, text + "\n", "no checkpoint"},
		"of a tree with no hash, signed":    {log, logName + "\n42\n\n" + under(logName, told, signedBy(t, key, logName+"\n42\n")), "no checkpoint"},
		"with a signature too many, signed": {log, text + "\n" + own + strings.Repeat(beside, 100), "no checkpoint"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			read, err := sigstore.ReadNamedCheckpoint(refused.log, refused.signed)
			if err == nil || !strings.Contains(err.Error(), refused.why) {
				t.Fatalf("read as %+v with %v", read, err)
			}
		})
	}
}
