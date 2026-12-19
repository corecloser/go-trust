package openpgp_test

import (
	"bytes"
	"crypto/sha1"
	sha512sum "crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"go.farcloser.world/trust"
	"go.farcloser.world/trust/openpgp"
	"go.farcloser.world/trust/openpgp/openpgptest"
)

// What a publisher serves is not the publisher's until verified, and may be
// anything: these tests write it octet by octet.

const (
	tagSignature = 2
	tagPublicKey = 6
	tagUserID    = 13

	rsa    = 1
	eddsa  = 22
	sha512 = 10

	// most is how many signatures a file may hold.
	most = 256

	// The two types of signature: of a document as it is, and of text.
	binary = 0
	text   = 1
)

// armored is packets as an armored block of a kind, as a publisher serves it.
func armored(kind string, packets []byte) []byte {
	return []byte("-----BEGIN PGP " + kind + "-----\n\n" +
		base64.StdEncoding.EncodeToString(packets) + "\n-----END PGP " + kind + "-----\n")
}

// unarmored is the packets of the one armored block in served.
func unarmored(tb testing.TB, served []byte) []byte {
	tb.Helper()

	_, body, found := strings.Cut(string(served), "\n\n")
	body, _, ended := strings.Cut(body, "\n-----END")

	if at := strings.LastIndex(body, "\n="); at >= 0 {
		body = body[:at]
	}

	packets, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(body, "\n", ""))
	if !found || !ended || err != nil {
		tb.Fatalf("not an armored block: %v", err)
	}

	return packets
}

// framed is a packet: its tag and its body, under a new-format header, in a
// slice with no room after it.
func framed(tag byte, body []byte) []byte {
	header := []byte{0xC0 | tag}

	if len(body) < 192 {
		header = append(header, byte(len(body)))
	} else {
		header = append(header, 0xFF, byte(len(body)>>24), byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	}

	return slices.Concat(header, body)
}

// firstBody is the body of the first packet of packets, which a test
// publisher frames with a one-octet length.
func firstBody(tb testing.TB, packets []byte) []byte {
	tb.Helper()

	if len(packets) < 2 || int(packets[1]) >= 192 || len(packets) < 2+int(packets[1]) {
		tb.Fatal("not a packet with a one-octet length")
	}

	return packets[2 : 2+int(packets[1])]
}

// fingerprintOf is the version 4 fingerprint of a key packet's body.
func fingerprintOf(body []byte) string {
	hashed := sha1.New()
	_, _ = hashed.Write([]byte{0x99, byte(len(body) >> 8), byte(len(body))})
	_, _ = hashed.Write(body)

	return strings.ToUpper(hex.EncodeToString(hashed.Sum(nil)))
}

// TestAKeyPacketCutAnywhereIsRefused: a key packet that ends before its key
// does is a block refused, wherever it ends and whatever is around it.
func TestAKeyPacketCutAnywhereIsRefused(t *testing.T) {
	t.Parallel()

	signs := openpgptest.New(t)
	whole := unarmored(t, signs.KeyBlock())
	key := firstBody(t, whole)

	publisher, err := openpgp.ParsePublisher(signs.Fingerprint())
	if err != nil {
		t.Fatal(err)
	}

	for cut := range key {
		short := framed(tagPublicKey, key[:cut])

		for name, packets := range map[string][]byte{
			"alone":                slices.Clone(short),
			"after the whole key":  slices.Concat(whole, short),
			"before the whole key": slices.Concat(short, whole),
			"under the old header": slices.Concat([]byte{0x80 | tagPublicKey<<2, byte(cut)}, key[:cut]),
		} {
			_, err := publisher.Keys(armored("PUBLIC KEY BLOCK", packets))
			refused(t, err, false)

			if t.Failed() {
				t.Fatalf("a key packet of %d octets of %d, %s", cut, len(key), name)
			}
		}
	}

	// The whole of it is read, framed the same way.
	if _, err := publisher.Keys(armored("PUBLIC KEY BLOCK", framed(tagPublicKey, key))); err != nil {
		t.Errorf("the key packet whole: %v", err)
	}
}

// TestASignaturePacketCutAnywhereIsRefused: likewise for a signature.
func TestASignaturePacketCutAnywhereIsRefused(t *testing.T) {
	t.Parallel()

	signs := openpgptest.New(t)
	content := []byte("what the publisher released")
	keys := pinned(t, signs, signs.KeyBlock())
	signature := firstBody(t, unarmored(t, signs.Sign(content)))

	for cut := range signature {
		short := framed(tagSignature, signature[:cut])

		refused(t, keys.Signed(trust.Bytes(content), short), false)
		refused(t, keys.Signed(trust.Bytes(content), armored("SIGNATURE", short)), false)

		if t.Failed() {
			t.Fatalf("a signature packet of %d octets of %d", cut, len(signature))
		}
	}

	if err := keys.Signed(trust.Bytes(content), framed(tagSignature, signature)); err != nil {
		t.Errorf("the signature packet whole, not armored: %v", err)
	}
}

// claim is a signature packet that says "of this type, by a key of this
// algorithm, under this digest", names no key, and so is tried against every
// key it is checked with.
func claim(kind, algorithm, digest byte, check ...byte) []byte {
	body := []byte{4, kind, algorithm, digest, 0, 0, 0, 0, 0xAB, 0xCD}

	if len(check) != 0 {
		// The two octets of the digest it must open with, then an integer of
		// one bit: all a signature needs to reach its key.
		body = slices.Concat(body[:8], check, []byte{0, 1, 1})
	}

	return framed(tagSignature, body)
}

// TestContentIsNotReadForEachSignatureServed: a signature file is as many
// packets as it may hold, and content may be gigabytes. It is hashed once
// for each digest the packets name, at most.
func TestContentIsNotReadForEachSignatureServed(t *testing.T) {
	t.Parallel()

	signs := openpgptest.New(t)
	content := []byte("what the publisher released")
	own := unarmored(t, signs.Sign(content))

	// With the publisher's own after them, as many as a file may hold.
	const packets = most - 4

	for name, block := range map[string][]byte{
		"its own key": signs.KeyBlock(),
		"a block of five": openpgptest.KeyBlock(
			openpgptest.New(t),
			openpgptest.New(t),
			signs,
			openpgptest.New(t),
			openpgptest.New(t),
		),
	} {
		keys := pinned(t, signs, block)

		asked := 0
		refused(t, keys.Signed(pieces(content, &asked), bytes.Repeat(claim(binary, eddsa, sha512), packets)), false)

		if asked > 1 {
			t.Errorf("%s: content read %d times for %d packets under one digest; want once", name, asked, packets)
		}

		var mixed []byte
		for range packets / 4 {
			mixed = slices.Concat(mixed,
				claim(binary, eddsa, 8), claim(binary, eddsa, 9), claim(binary, eddsa, 10), claim(binary, eddsa, 11))
		}

		asked = 0
		refused(t, keys.Signed(pieces(content, &asked), mixed), false)

		if asked > 4 {
			t.Errorf(
				"%s: content read %d times for %d packets under four digests; want four at most",
				name,
				asked,
				packets,
			)
		}

		// Each digest has a state of its own: the publisher's signature holds
		// after packets under the three others, on a read for each of four.
		asked = 0
		if err := keys.Signed(pieces(content, &asked), slices.Concat(mixed, own)); err != nil || asked != 4 {
			t.Errorf(
				"%s: the publisher's signature after packets under four digests: %v, content read %d times, want 4",
				name,
				err,
				asked,
			)
		}

		// Content that cannot be read is asked for once, and no more.
		asked = 0
		failing := func(io.Writer) error {
			asked++

			return errStore
		}

		err := keys.Signed(failing, bytes.Repeat(claim(binary, eddsa, sha512), packets))
		if !errors.Is(err, errStore) || asked != 1 {
			t.Errorf("%s: %v, content that fails read %d times; want its error, and once", name, err, asked)
		}

		// The publisher's own signature, last of them all, holds on one read.
		asked = 0
		if err := keys.Signed(
			pieces(content, &asked),
			slices.Concat(bytes.Repeat(claim(binary, eddsa, sha512), packets), own),
		); err != nil ||
			asked != 1 {
			t.Errorf(
				"%s: the publisher's signature after %d others: %v, content read %d times, want once",
				name,
				packets,
				err,
				asked,
			)
		}
	}
}

// TestAFileHoldsOnlySoManySignatures: each signature served may cost its
// reader an operation with the key, so a file of more than it may hold is
// refused, the publisher's own among them or not, before anything is read.
func TestAFileHoldsOnlySoManySignatures(t *testing.T) {
	t.Parallel()

	signs := openpgptest.New(t)
	content := []byte("what the publisher released")
	keys := pinned(t, signs, signs.KeyBlock())
	own := unarmored(t, signs.Sign(content))
	others := bytes.Repeat(claim(binary, eddsa, sha512), most)

	if err := keys.Signed(
		trust.Bytes(content),
		slices.Concat(others[len(claim(binary, eddsa, sha512)):], own),
	); err != nil {
		t.Errorf("the publisher's signature, last of %d: %v", most, err)
	}

	// Only signatures count: a packet of another kind costs nothing.
	uids := bytes.Repeat(framed(tagUserID, []byte("someone")), most+1)
	if err := keys.Signed(trust.Bytes(content), slices.Concat(uids, own, uids)); err != nil {
		t.Errorf("the publisher's signature among %d packets that are none: %v", 2*(most+1), err)
	}

	for name, signature := range map[string][]byte{
		"last, not armored":                slices.Concat(others, own),
		"first, not armored":               slices.Concat(own, others),
		"last, armored":                    armored("SIGNATURE", slices.Concat(others, own)),
		"in a block of its own after them": slices.Concat(armored("SIGNATURE", others), signs.Sign(content)),
	} {
		asked := 0
		refused(t, keys.Signed(pieces(content, &asked), signature), false, "signatures")

		if asked != 0 {
			t.Errorf("%s: content read %d times for a file refused whole", name, asked)
		}
	}

	// A clearsigned message likewise.
	message := signs.Clearsign(sums)
	head, tail, found := bytes.Cut(message, []byte("-----BEGIN PGP SIGNATURE-----"))

	if !found {
		t.Fatal("no signature in the clearsigned message")
	}

	filler := claim(text, eddsa, sha512)
	signed := unarmored(t, slices.Concat([]byte("-----BEGIN PGP SIGNATURE-----"), tail))

	got, err := keys.Clearsigned(
		slices.Concat(head, armored("SIGNATURE", slices.Concat(bytes.Repeat(filler, most-1), signed))),
	)
	if err != nil || string(got) != sums {
		t.Errorf("a message with the publisher's signature, last of %d: %q, %v", most, got, err)
	}

	got, err = keys.Clearsigned(
		slices.Concat(head, armored("SIGNATURE", slices.Concat(bytes.Repeat(filler, most), signed))),
	)
	refused(t, err, false, "signatures")

	if got != nil {
		t.Errorf("%q came back with a refusal", got)
	}
}

// TestNoKeyButTheOnePinnedIsUsed: a key block is served by whoever answers,
// and a key costs whoever uses it what its maker chose: an RSA modulus of
// 65,535 bits, a tenth of a second for each signature tried against it. A
// file full of signatures that name no key is checked with the key pinned,
// and with no other of the block.
func TestNoKeyButTheOnePinnedIsUsed(t *testing.T) {
	t.Parallel()

	signs := openpgptest.New(t)
	content := []byte("what the publisher released")

	// Version 4, made at second 1, RSA: a modulus of 65,535 bits, odd, and
	// the largest exponent read.
	modulus := bytes.Repeat([]byte{0xC1}, 8192)
	modulus[0] = 0x7F
	costly := slices.Concat(
		[]byte{4, 0, 0, 0, 1, rsa},
		[]byte{0xFF, 0xFF},
		modulus,
		[]byte{0x00, 0x1F, 0x7F, 0xFF, 0xFF, 0xFF},
	)

	block := armored("PUBLIC KEY BLOCK", slices.Concat(framed(tagPublicKey, costly), unarmored(t, signs.KeyBlock())))
	keys := pinned(t, signs, block)

	// What each packet's digest opens with, so that it reaches a key: the
	// content, then the trailer of a signature with nothing hashed.
	summed := sha512sum.New()
	_, _ = summed.Write(content)
	_, _ = summed.Write([]byte{4, binary, rsa, sha512, 0, 0, 4, 0xFF, 0, 0, 0, 6})
	check := summed.Sum(nil)[:2]

	began := time.Now()

	refused(t, keys.Signed(trust.Bytes(content), bytes.Repeat(claim(binary, rsa, sha512, check...), most)), false)

	if took := time.Since(began); took > 5*time.Second {
		t.Errorf("%d signatures naming no key, beside a costly key in the block, took %s to refuse", most, took)
	}

	if err := keys.Signed(trust.Bytes(content), signs.Sign(content)); err != nil {
		t.Errorf("the publisher's signature, with a costly key in its block: %v", err)
	}
}

// TestAKeyThatIsNotReadDoesNotRefuseItsBlock: a publisher's block may hold
// keys of kinds this does not read, beside the one pinned.
func TestAKeyThatIsNotReadDoesNotRefuseItsBlock(t *testing.T) {
	t.Parallel()

	signs := openpgptest.New(t)
	content := []byte("what the publisher released")
	whole := unarmored(t, signs.KeyBlock())
	uid := framed(tagUserID, []byte("someone"))

	// Version 4, made at second 1, then the algorithm and its material.
	otherCurve := slices.Concat(
		[]byte{4, 0, 0, 0, 1, eddsa, 3, 0x2B, 0x65, 0x71},
		[]byte{0x01, 0xC7},
		bytes.Repeat([]byte{0x7F}, 57),
	)
	weakRSA := slices.Concat(
		[]byte{4, 0, 0, 0, 1, 1},
		[]byte{0x04, 0x00},
		bytes.Repeat([]byte{0xC1}, 128),
		[]byte{0x00, 0x11, 0x01, 0x00, 0x01},
	)
	laterVersion := slices.Concat([]byte{6, 0, 0, 0, 1, 27, 0, 0, 0, 32}, bytes.Repeat([]byte{0x11}, 32))
	otherAlgorithm := slices.Concat(
		[]byte{4, 0, 0, 0, 1, 19, 5, 0x2B, 0x81, 0x04, 0x00, 0x22},
		[]byte{0x00, 0x08, 0x04},
	)

	// Why a signature that names the key is refused, when the key is pinned.
	why := map[string]string{
		"an EdDSA key of another curve": "curve other than Ed25519",
		"an RSA key of 1024 bits":       "RSA modulus of 1024 bits",
		"a key of another algorithm":    "key algorithm 19",
	}

	for name, key := range map[string][]byte{
		"an EdDSA key of another curve": otherCurve,
		"an RSA key of 1024 bits":       weakRSA,
		"a key of a later version":      laterVersion,
		"a key of another algorithm":    otherAlgorithm,
	} {
		for order, packets := range map[string][]byte{
			"after the publisher's":  slices.Concat(whole, framed(tagPublicKey, key), uid),
			"before the publisher's": slices.Concat(framed(tagPublicKey, key), uid, whole),
			"as its subkey":          slices.Concat(whole, framed(14, key)),
		} {
			keys := pinned(t, signs, armored("PUBLIC KEY BLOCK", packets))
			if err := keys.Signed(trust.Bytes(content), signs.Sign(content)); err != nil {
				t.Errorf("%s, %s: %v", name, order, err)
			}
		}

		// Pinned, a key that is not read has signed nothing, and its block,
		// alone, holds no key to say who did.
		if key[0] != 4 {
			continue
		}

		unread, err := openpgp.ParsePublisher(fingerprintOf(key))
		if err != nil {
			t.Fatal(err)
		}

		for order, packets := range map[string][]byte{
			"alone":                framed(tagPublicKey, key),
			"with the publisher's": slices.Concat(whole, framed(tagPublicKey, key)),
		} {
			keys, err := unread.Keys(armored("PUBLIC KEY BLOCK", packets))
			if err != nil {
				t.Errorf("%s, pinned, %s: its block refused: %v", name, order, err)

				continue
			}

			refused(t, keys.Signed(trust.Bytes(content), signs.Sign(content)), false)

			// A signature that says the key made it, under the key's own
			// algorithm: refused for what the key is, and said so.
			issuer, _ := hex.DecodeString(fingerprintOf(key))
			named := slices.Concat(
				[]byte{4, binary, key[5], sha512, 0, 23, 22, 33, 4},
				issuer,
				[]byte{0, 0, 0xAB, 0xCD},
			)

			refused(t, keys.Signed(trust.Bytes(content), framed(tagSignature, named)), false, why[name])
		}
	}

	// A block of nothing this reads is no key block.
	publisher, err := openpgp.ParsePublisher(signs.Fingerprint())
	if err != nil {
		t.Fatal(err)
	}

	_, err = publisher.Keys(armored("PUBLIC KEY BLOCK", slices.Concat(framed(tagPublicKey, laterVersion), uid)))
	refused(t, err, false, "version")
}

// TestACriticalSubpacketNothingActsOnRefusesItsSignature: what a signer
// marks critical is its word that the signature means nothing to who cannot
// act on it, and nothing here acts on more than who signed. Whoever serves
// the signature can add one where nothing is signed, and gains a refusal.
func TestACriticalSubpacketNothingActsOnRefusesItsSignature(t *testing.T) {
	t.Parallel()

	signs := openpgptest.New(t)
	content := []byte("what the publisher released")
	keys := pinned(t, signs, signs.KeyBlock())
	signature := firstBody(t, unarmored(t, signs.Sign(content)))

	// A signature's body: four octets, the hashed subpackets behind their
	// length, then the unhashed ones behind theirs, which is where one more
	// goes.
	unhashedAt := 6 + int(signature[4])<<8 + int(signature[5])
	unhashed := int(signature[unhashedAt])<<8 + int(signature[unhashedAt+1])

	with := func(subpacket ...byte) []byte {
		length := unhashed + len(subpacket)

		return framed(tagSignature, slices.Concat(
			signature[:unhashedAt],
			[]byte{byte(length >> 8), byte(length)},
			signature[unhashedAt+2:unhashedAt+2+unhashed],
			subpacket,
			signature[unhashedAt+2+unhashed:],
		))
	}

	const (
		creationTime = 2
		private      = 100
		critical     = 0x80
	)

	for name, served := range map[string][]byte{
		"nothing more":                    with(),
		"a private subpacket":             with(2, private, 1),
		"when it was made, critical":      with(5, creationTime|critical, 0, 0, 0x0E, 0x10),
		"a private subpacket of no data":  with(1, private),
		"a private one that says 100|128": with(2, private, private|critical),
	} {
		if err := keys.Signed(trust.Bytes(content), served); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	for name, served := range map[string][]byte{
		"a private subpacket, critical":          with(2, private|critical, 1),
		"an expiry, critical":                    with(5, 3|critical, 0, 0, 0x0E, 0x10),
		"a critical one after one that is not":   with(2, private, 1, 2, private|critical, 1),
		"a critical subpacket of no data at all": with(1, private|critical),
	} {
		refused(t, keys.Signed(trust.Bytes(content), served), false, "critical subpacket")
		t.Log(name)
	}
}
