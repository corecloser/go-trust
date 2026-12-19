package minisign_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/blake2b"

	"go.farcloser.world/trust/internal/minisign"
)

// signer is a key pair, and signs as minisign does.
type signer struct {
	number  [8]byte
	public  ed25519.PublicKey
	private ed25519.PrivateKey
}

func newSigner(t *testing.T, number byte) signer {
	t.Helper()

	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	return signer{number: [8]byte{number, 2, 3, 4, 5, 6, 7, 8}, public: public, private: private}
}

func (s signer) key() string {
	return base64.StdEncoding.EncodeToString(append(append([]byte("Ed"), s.number[:]...), s.public...))
}

func sum(content string) []byte {
	hashed := blake2b.Sum512([]byte(content))

	return hashed[:]
}

// sign writes a signature file for content, naming an algorithm.
func (s signer) sign(algorithm, content, comment string) string {
	message := sum(content)
	if algorithm == "Ed" {
		message = []byte(content)
	}

	over := ed25519.Sign(s.private, message)
	global := ed25519.Sign(s.private, slices.Concat(over, []byte(comment)))

	return "untrusted comment: anything\n" +
		base64.StdEncoding.EncodeToString(append(append([]byte(algorithm), s.number[:]...), over...)) + "\n" +
		"trusted comment: " + comment + "\n" +
		base64.StdEncoding.EncodeToString(global) + "\n"
}

func TestVerify(t *testing.T) {
	t.Parallel()

	publisher, other := newSigner(t, 1), newSigner(t, 9)

	key, err := minisign.ParseKey(publisher.key())
	if err != nil {
		t.Fatal(err)
	}

	const content, comment = "the file", "timestamp:1700000000\tfile:the file"

	signature := publisher.sign("ED", content, comment)

	if said, err := key.Verify([]byte(signature), sum(content)); err != nil || said != comment {
		t.Errorf("a signature that holds: %q, %v; want %q", said, err, comment)
	}

	if said, err := key.Verify(
		[]byte(strings.ReplaceAll(signature, "\n", "\r\n")),
		sum(content),
	); err != nil ||
		said != comment {
		t.Errorf("a signature with Windows line ends: %q, %v", said, err)
	}

	sameNumber := other
	sameNumber.number = publisher.number

	lines := strings.Split(signature, "\n")
	commentChanged := strings.Join([]string{lines[0], lines[1], "trusted comment: another", lines[3], ""}, "\n")

	for name, refused := range map[string]struct {
		signature, content, says string
	}{
		"another file":             {signature, "another file", "not the key's signature of this file"},
		"a signature of another":   {publisher.sign("ED", "another file", comment), content, "not the key's signature of this file"},
		"another key":              {other.sign("ED", content, comment), content, "is by key 0807060504030209"},
		"another key, same number": {sameNumber.sign("ED", content, comment), content, "not the key's signature"},
		"a comment changed":        {commentChanged, content, "trusted comment is not signed"},
		"the file itself signed":   {publisher.sign("Ed", content, comment), content, "not its digest"},
		"an unknown algorithm":     {publisher.sign("XX", content, comment), content, "not minisign's"},
		"three lines":              {strings.Join(lines[:3], "\n"), content, "four lines"},
		"an SLH-DSA signature":     {string(released(t, ".minisig2")), content, "four lines"},
		"no signature":             {"untrusted comment: x\n!!\ntrusted comment: y\n!!\n", content, "second line"},
		"nothing":                  {"", content, "four lines"},
	} {
		said, err := key.Verify([]byte(refused.signature), sum(refused.content))
		if !errors.Is(err, minisign.ErrSignature) || said != "" || !strings.Contains(err.Error(), refused.says) {
			t.Errorf("%s: %q, %v; want refused, saying %q", name, said, err, refused.says)
		}
	}
}

func TestParseKey(t *testing.T) {
	t.Parallel()

	publisher := newSigner(t, 1)

	for name, text := range map[string]string{
		"not base64":        "RW!",
		"too short":         publisher.key()[:40],
		"another algorithm": base64.StdEncoding.EncodeToString(append([]byte("XX"), make([]byte, 40)...)),
		"a secret key":      base64.StdEncoding.EncodeToString(append([]byte("Ed"), make([]byte, 100)...)),
		"empty":             "",
	} {
		if _, err := minisign.ParseKey(text); !errors.Is(err, minisign.ErrKey) {
			t.Errorf("%s: %v; want not a key", name, err)
		}
	}
}

func FuzzVerify(f *testing.F) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		f.Fatal(err)
	}

	publisher := signer{number: [8]byte{1}, public: public, private: private}

	key, err := minisign.ParseKey(publisher.key())
	if err != nil {
		f.Fatal(err)
	}

	f.Add([]byte(publisher.sign("ED", "the file", "a comment")))
	f.Add([]byte("untrusted comment: \n\ntrusted comment: \n\n"))

	released, err := os.ReadFile(filepath.Join("testdata", "minisign-2.0.1.tar.gz.minisig2"))
	if err != nil {
		f.Fatal(err)
	}

	f.Add(released)

	slh, err := minisign.ParseKey(releasedSLH)
	if err != nil {
		f.Fatal(err)
	}

	digest := sum("another file")

	f.Fuzz(func(t *testing.T, signature []byte) {
		// Nothing the fuzzer writes is this key's signature of that file.
		if said, err := key.Verify(signature, digest); err == nil {
			t.Fatalf("a signature nobody made holds, saying %q", said)
		}

		if said, err := slh.Verify(signature, digest[:32]); err == nil {
			t.Fatalf("a signature nobody made holds for the SLH-DSA key, saying %q", said)
		}
	})
}

// What minisign's own release 2.0.1 publishes: the SHA-256 and the BLAKE2b-512
// of its source archive, and the two keys its README gives. The signatures are
// in testdata, as released.
const (
	releasedSHA256  = "31feace446573e600b9306149728decccdcbc7557c768327e2796323a8661b9e"
	releasedBLAKE2b = "3a4d9709f0b0263c602f690ccb29ba1935109481f12a44410962e998a6cdadfca3555250235b2c9423a9fec19244f4be72523e85e901460b772a3ef935327a1f"
	releasedEd      = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3"
	releasedSLH     = "U0ydTozIP3s57PgrY/1q9ZDA1h28+6Yg2Omth5KCXI18cSA/YcLZe3ks"
	releasedComment = "timestamp:1796762708\tfile:minisign-2.0.1.tar.gz\thashed"
)

func released(t *testing.T, extension string) []byte {
	t.Helper()

	content, err := os.ReadFile(filepath.Join("testdata", "minisign-2.0.1.tar.gz"+extension))
	if err != nil {
		t.Fatal(err)
	}

	return content
}

func TestVerifyAnSLHDSASignatureMinisignReleased(t *testing.T) {
	t.Parallel()

	key, err := minisign.ParseKey(releasedSLH)
	if err != nil {
		t.Fatal(err)
	}

	digest, err := hex.DecodeString(releasedSHA256)
	if err != nil {
		t.Fatal(err)
	}

	if size := key.Hash().Size(); size != len(digest) {
		t.Fatalf("an SLH-DSA key signs a digest of %d bytes; want SHA-256's", size)
	}

	signature := released(t, ".minisig2")

	if said, failed := key.Verify(signature, digest); failed != nil || said != releasedComment {
		t.Fatalf("the released signature: %q, %v; want %q", said, failed, releasedComment)
	}

	lines := strings.Split(string(signature), "\n")

	// Any byte of the signature takes part: one changed in each of its parts.
	decoded, err := base64.StdEncoding.DecodeString(lines[1])
	if err != nil {
		t.Fatal(err)
	}

	for name, at := range map[string]int{
		"the randomizer": 10, "a FORS tree": 10 + 16 + 100, "the last FORS tree": 10 + 16 + 2900,
		"the first layer": 10 + 16 + 2912 + 5, "an authentication path": 10 + 16 + 2912 + 600, "the last byte": len(decoded) - 1,
	} {
		changed := bytes.Clone(decoded)
		changed[at] ^= 1

		file := lines[0] + "\n" + base64.StdEncoding.EncodeToString(changed) + "\n" + lines[2] + "\n"

		if said, failed := key.Verify([]byte(file), digest); !errors.Is(failed, minisign.ErrSignature) || said != "" {
			t.Errorf("a signature with %s changed: %q, %v; want refused", name, said, failed)
		}
	}

	other := bytes.Clone(digest)
	other[0] ^= 1

	ed, err := minisign.ParseKey(releasedEd)
	if err != nil {
		t.Fatal(err)
	}

	for name, refused := range map[string]struct {
		key       minisign.Key
		signature string
		digest    []byte
		says      string
	}{
		"another file":         {key, string(signature), other, "not the key's signature of this file and its comment"},
		"a comment changed":    {key, strings.Replace(string(signature), "hashed", "edited", 1), digest, "not the key's signature"},
		"an Ed25519 key":       {ed, string(signature), digest, "four lines"},
		"an Ed25519 signature": {key, string(released(t, ".minisig")), digest, "three lines"},
		"a shorter signature":  {key, lines[0] + "\n" + base64.StdEncoding.EncodeToString(decoded[:len(decoded)-16]) + "\n" + lines[2] + "\n", digest, "not the key's signature"},
	} {
		said, err := refused.key.Verify([]byte(refused.signature), refused.digest)
		if !errors.Is(err, minisign.ErrSignature) || said != "" || !strings.Contains(fmt.Sprint(err), refused.says) {
			t.Errorf("%s: %q, %v; want refused, saying %q", name, said, err, refused.says)
		}
	}
}

func TestVerifyAnEd25519SignatureMinisignReleased(t *testing.T) {
	t.Parallel()

	key, err := minisign.ParseKey(releasedEd)
	if err != nil {
		t.Fatal(err)
	}

	// The archive is not kept here: only what this key signed of it.
	digest, err := hex.DecodeString(releasedBLAKE2b)
	if err != nil {
		t.Fatal(err)
	}

	if said, err := key.Verify(
		released(t, ".minisig"),
		digest,
	); err != nil ||
		!strings.Contains(said, "minisign-2.0.1.tar.gz") {
		t.Errorf("the released signature: %q, %v", said, err)
	}
}
