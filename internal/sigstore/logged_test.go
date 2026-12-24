package sigstore_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"

	"go.farcloser.world/trust/internal/sigstore"
)

// witness is a certificate log: the key it signs with, and what a trusted
// root has of it, good from a year before the certificate under test.
type witness struct {
	key crypto.Signer
	log sigstore.Log
}

func witnessed(t *testing.T, key crypto.Signer) witness {
	t.Helper()

	public, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}

	id := sha256.Sum256(public)

	return witness{key: key, log: sigstore.Log{
		ID:    id[:],
		Key:   key.Public(),
		Valid: sigstore.Span{Start: born().AddDate(-1, 0, 0)},
	}}
}

// timestamp is what a log says of a certificate, as a certificate carries
// it.
type timestamp struct {
	version    uint8
	log        []byte
	time       uint64
	extensions []byte
	hash       uint8
	kind       uint8
	signature  []byte
}

func (s timestamp) written() []byte {
	var into cryptobyte.Builder

	into.AddUint8(s.version)
	into.AddBytes(s.log)
	into.AddUint64(s.time)
	into.AddUint16LengthPrefixed(func(into *cryptobyte.Builder) { into.AddBytes(s.extensions) })
	into.AddUint8(s.hash)
	into.AddUint8(s.kind)
	into.AddUint16LengthPrefixed(func(into *cryptobyte.Builder) { into.AddBytes(s.signature) })

	return into.BytesOrPanic()
}

// milliseconds is a time as a log timestamp says one.
func milliseconds(at time.Time) uint64 { return uint64(at.UnixMilli()) }

// stamped is a log's timestamp of a certificate's body, for the certificate
// that is to issue it, signed over a hash: at the time the certificate
// under test starts, unless changed before it is signed.
func stamped(
	t *testing.T,
	by witness,
	issuer *x509.Certificate,
	body []byte,
	hash crypto.Hash,
	change func(*timestamp),
) timestamp {
	t.Helper()

	stamp := timestamp{log: by.log.ID, time: milliseconds(born())}
	if change != nil {
		change(&stamp)
	}

	stamp.hash = map[crypto.Hash]uint8{crypto.SHA256: 4, crypto.SHA384: 5, crypto.SHA512: 6}[hash]

	var (
		key     = sha256.Sum256(issuer.RawSubjectPublicKeyInfo)
		message cryptobyte.Builder
		err     error
	)

	message.AddUint8(0)
	message.AddUint8(0)
	message.AddUint64(stamp.time)
	message.AddUint16(1)
	message.AddBytes(key[:])
	message.AddUint24LengthPrefixed(func(message *cryptobyte.Builder) { message.AddBytes(body) })
	message.AddUint16LengthPrefixed(func(message *cryptobyte.Builder) { message.AddBytes(stamp.extensions) })

	digest := hash.New()
	digest.Write(message.BytesOrPanic())

	switch by.key.(type) {
	case *ecdsa.PrivateKey:
		stamp.kind = 3
		stamp.signature, err = by.key.Sign(rand.Reader, digest.Sum(nil), hash)
	case *rsa.PrivateKey:
		stamp.kind = 1
		stamp.signature, err = by.key.Sign(rand.Reader, digest.Sum(nil), hash)
	default:
		stamp.kind = 7
		stamp.signature, err = by.key.Sign(rand.Reader, message.BytesOrPanic(), crypto.Hash(0))
	}

	if err != nil {
		t.Fatal(err)
	}

	return stamp
}

// changed is a timestamp changed after it was signed.
func (s timestamp) changed(change func(*timestamp)) timestamp {
	change(&s)

	return s
}

// said is the extension of a certificate its log timestamps are in, with a
// value.
func said(value []byte) pkix.Extension {
	return pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}, Value: value}
}

// carried is that extension with timestamps, as a list of them is written.
func carried(t *testing.T, stamps ...timestamp) pkix.Extension {
	t.Helper()

	var list cryptobyte.Builder

	list.AddUint16LengthPrefixed(func(list *cryptobyte.Builder) {
		for _, stamp := range stamps {
			list.AddUint16LengthPrefixed(func(list *cryptobyte.Builder) { list.AddBytes(stamp.written()) })
		}
	})

	value, err := asn1.Marshal(list.BytesOrPanic())
	if err != nil {
		t.Fatal(err)
	}

	return said(value)
}

// logged is a certificate issued with what logs say of it: once without, for
// the body the logs sign, then with their timestamps and nothing else
// changed.
func logged(
	t *testing.T,
	by *issuer,
	template *x509.Certificate,
	stamps func(body []byte) []timestamp,
) *x509.Certificate {
	t.Helper()

	return loggedFor(t, by, template, keyed(t), stamps)
}

// loggedFor is logged, for a key that is given.
func loggedFor(
	t *testing.T,
	by *issuer,
	template *x509.Certificate,
	key *ecdsa.PrivateKey,
	stamps func(body []byte) []timestamp,
) *x509.Certificate {
	t.Helper()

	template.SerialNumber = big.NewInt(time.Now().UnixNano())

	// issued is the certificate as the template has it now.
	issued := func() *x509.Certificate {
		raw, err := x509.CreateCertificate(rand.Reader, template, by.certificate, key.Public(), by.key)
		if err != nil {
			t.Fatal(err)
		}

		certificate, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatal(err)
		}

		return certificate
	}

	template.ExtraExtensions = []pkix.Extension{carried(t, stamps(issued().RawTBSCertificate)...)}

	return issued()
}

// The logs that signed for a certificate are counted, each once: by the
// timestamps it carries, for its body before it carried them and the key
// that issued it, each by a key the trusted root has for the log at the time
// the timestamp says.
func TestTheLogsOfACertificateAreCounted(t *testing.T) {
	t.Parallel()

	far := born().AddDate(10, 0, 0)
	top := authority(t, nil, "a root", far)
	middle := authority(t, top, "an intermediate", far)
	other := authority(t, nil, "another root", far)

	// The intermediate, as one that does not say which key it has: what it
	// issues does not say which key issued it.
	silent := *middle.certificate
	silent.SubjectKeyId = nil
	quiet := &issuer{key: middle.key, certificate: &silent}

	first := witnessed(t, keyed(t))
	second := witnessed(t, keyed(t))
	large := witnessed(t, sized(t, 2048))
	small := witnessed(t, sized(t, 1024))
	steep := witnessed(t, curved(t))
	edwards := witnessed(t, twisted(t))
	unknown := witnessed(t, keyed(t))

	whole := sigstore.Certifier{Chain: []*x509.Certificate{middle.certificate, top.certificate}}
	logs := []sigstore.Log{first.log, second.log, large.log, small.log, steep.log, edwards.log}
	trusted := sigstore.Root{Certifiers: []sigstore.Certifier{whole}, CertificateLogs: logs}

	bounded := first.log
	bounded.Valid = sigstore.Span{Start: born(), End: born().Add(time.Minute)}
	narrow := sigstore.Root{Certifiers: []sigstore.Certifier{whole}, CertificateLogs: []sigstore.Log{bounded}}

	rekeyed := first.log
	rekeyed.Key = second.log.Key

	// sure is a log's timestamp as it should be, of a certificate the
	// intermediate issues.
	sure := func(by witness, body []byte) timestamp {
		return stamped(t, by, middle.certificate, body, crypto.SHA256, nil)
	}
	// one is a certificate the intermediate issues, with one timestamp.
	one := func(stamp func(body []byte) timestamp) *x509.Certificate {
		return logged(t, middle, signing(), func(body []byte) []timestamp { return []timestamp{stamp(body)} })
	}
	at := func(when time.Time) func(body []byte) timestamp {
		return func(body []byte) timestamp {
			return stamped(t, first, middle.certificate, body, crypto.SHA256, func(stamp *timestamp) {
				stamp.time = milliseconds(when)
			})
		}
	}
	over := func(hash crypto.Hash) func(body []byte) timestamp {
		return func(body []byte) timestamp { return stamped(t, first, middle.certificate, body, hash, nil) }
	}
	by := func(log witness) func(body []byte) timestamp {
		return func(body []byte) timestamp { return sure(log, body) }
	}
	wrong := func(change func(*timestamp)) func(body []byte) timestamp {
		return func(body []byte) timestamp { return sure(first, body).changed(change) }
	}

	alone := logged(t, quiet, &x509.Certificate{
		Subject:   pkix.Name{CommonName: "a signer"},
		NotBefore: born(),
		NotAfter:  born().Add(10 * time.Minute),
	}, func(body []byte) []timestamp { return []timestamp{sure(first, body)} })
	if len(alone.Extensions) != 1 {
		t.Fatalf("the certificate that is to say nothing else has %d extensions", len(alone.Extensions))
	}

	for name, counted := range map[string]struct {
		root        sigstore.Root
		certificate *x509.Certificate
		logs        int
	}{
		"one log": {trusted, one(by(first)), 1},
		"two logs": {trusted, logged(t, middle, signing(), func(body []byte) []timestamp {
			return []timestamp{sure(first, body), sure(second, body)}
		}), 2},
		"one log listed under two keys, by the key listed last": {
			sigstore.Root{Certifiers: []sigstore.Certifier{whole}, CertificateLogs: []sigstore.Log{rekeyed, first.log}},
			one(by(first)), 1,
		},
		"one log listed under two keys, by the key listed first": {
			sigstore.Root{Certifiers: []sigstore.Certifier{whole}, CertificateLogs: []sigstore.Log{rekeyed, first.log}},
			one(by(witness{key: second.key, log: first.log})), 1,
		},
		"one log listed under two keys, by each": {
			sigstore.Root{Certifiers: []sigstore.Certifier{whole}, CertificateLogs: []sigstore.Log{rekeyed, first.log}},
			logged(t, middle, signing(), func(body []byte) []timestamp {
				return []timestamp{sure(first, body), sure(witness{key: second.key, log: first.log}, body)}
			}), 1,
		},
		"one log that says it twice": {trusted, logged(t, middle, signing(), func(body []byte) []timestamp {
			return []timestamp{sure(first, body), sure(first, body)}
		}), 1},
		"one log after a timestamp of its own that is not signed": {
			trusted,
			logged(t, middle, signing(), func(body []byte) []timestamp {
				return []timestamp{
					sure(first, body).changed(func(stamp *timestamp) { stamp.signature[8] ^= 1 }),
					sure(first, body),
				}
			}),
			1,
		},
		"one log beside one the trusted root has not": {
			trusted,
			logged(t, middle, signing(), func(body []byte) []timestamp {
				return []timestamp{sure(unknown, body), sure(first, body)}
			}),
			1,
		},
		"a log with an RSA key":         {trusted, one(by(large)), 1},
		"a log that signs over SHA-384": {trusted, one(over(crypto.SHA384)), 1},
		"a log that signs over SHA-512": {trusted, one(over(crypto.SHA512)), 1},
		"a log that says something of its own": {
			trusted,
			one(func(body []byte) timestamp {
				return stamped(t, first, middle.certificate, body, crypto.SHA256, func(stamp *timestamp) {
					stamp.extensions = []byte("its own")
				})
			}),
			1,
		},
		"a log at the time it starts": {narrow, one(at(born())), 1},
		"a log at the time it ends":   {narrow, one(at(born().Add(time.Minute))), 1},
		"a log the trusted root has two keys for": {
			sigstore.Root{Certifiers: []sigstore.Certifier{whole}, CertificateLogs: []sigstore.Log{rekeyed, first.log}},
			one(by(first)),
			1,
		},
		"a log of a certificate the root issued": {
			trusted,
			logged(t, top, signing(), func(body []byte) []timestamp {
				return []timestamp{stamped(t, first, top.certificate, body, crypto.SHA256, nil)}
			}),
			1,
		},
		"a log of a certificate an authority listed after another issued": {
			sigstore.Root{
				Certifiers:      []sigstore.Certifier{{Chain: []*x509.Certificate{other.certificate}}, whole},
				CertificateLogs: logs,
			},
			one(by(first)),
			1,
		},
		"a log of a certificate that says nothing else": {trusted, alone, 1},

		"no log, of a certificate with no timestamp": {trusted, issue(t, middle, signing(), keyed(t)), 0},
		"no log, the signature altered": {
			trusted,
			one(wrong(func(stamp *timestamp) { stamp.signature[8] ^= 1 })),
			0,
		},
		"no log, the signature of an RSA key altered": {
			trusted,
			one(func(body []byte) timestamp {
				return sure(large, body).changed(func(stamp *timestamp) { stamp.signature[8] ^= 1 })
			}),
			0,
		},
		"no log, the time altered": {trusted, one(wrong(func(stamp *timestamp) { stamp.time++ })), 0},
		"no log, what the log says of its own altered": {
			trusted,
			one(wrong(func(stamp *timestamp) { stamp.extensions = []byte("another's") })),
			0,
		},
		"no log, the timestamp of a later version": {
			trusted,
			one(wrong(func(stamp *timestamp) { stamp.version = 1 })),
			0,
		},
		"no log, the timestamp said to be signed with an RSA key": {
			trusted,
			one(wrong(func(stamp *timestamp) { stamp.kind = 1 })),
			0,
		},
		"no log, the timestamp said to be signed over SHA-1": {
			trusted,
			one(wrong(func(stamp *timestamp) { stamp.hash = 2 })),
			0,
		},
		"no log, the timestamp said to be signed over another hash": {
			trusted,
			one(wrong(func(stamp *timestamp) { stamp.hash = 5 })),
			0,
		},
		"no log, an RSA key's timestamp said to be signed with another kind": {
			trusted,
			one(func(body []byte) timestamp {
				return sure(large, body).changed(func(stamp *timestamp) { stamp.kind = 3 })
			}),
			0,
		},
		"no log, the timestamp for another issuer": {
			trusted,
			one(func(body []byte) timestamp {
				return stamped(t, first, top.certificate, body, crypto.SHA256, nil)
			}),
			0,
		},
		"no log, the timestamp for another certificate": {
			trusted,
			one(func([]byte) timestamp {
				return sure(first, issue(t, middle, signing(), keyed(t)).RawTBSCertificate)
			}),
			0,
		},
		"no log, the timestamp for the certificate as it is": {
			trusted,
			func() *x509.Certificate {
				// The body that is signed is the one with a timestamp in it.
				inner := one(by(first))

				return logged(t, middle, signing(), func([]byte) []timestamp {
					return []timestamp{sure(first, inner.RawTBSCertificate)}
				})
			}(),
			0,
		},
		"no log, a millisecond before it starts": {narrow, one(at(born().Add(-time.Millisecond))), 0},
		"no log, a millisecond after it ends": {
			narrow,
			one(at(born().Add(time.Minute + time.Millisecond))),
			0,
		},
		"no log, the timestamp naming another log than signed it": {
			trusted,
			one(func(body []byte) timestamp {
				return stamped(t, second, middle.certificate, body, crypto.SHA256, func(stamp *timestamp) {
					stamp.log = first.log.ID
				})
			}),
			0,
		},
		"no log, the one that signed not in the trusted root": {trusted, one(by(unknown)), 0},
		"no log, the trusted root with another key for it": {
			sigstore.Root{Certifiers: []sigstore.Certifier{whole}, CertificateLogs: []sigstore.Log{rekeyed}},
			one(by(first)),
			0,
		},
		"no log, its key on P-384":         {trusted, one(by(steep)), 0},
		"no log, its RSA key of 1024 bits": {trusted, one(by(small)), 0},
		"no log, its key an Ed25519 one":   {trusted, one(by(edwards)), 0},
		"no log, the issuer not an authority": {
			sigstore.Root{Certifiers: []sigstore.Certifier{{Chain: []*x509.Certificate{other.certificate}}}, CertificateLogs: logs},
			one(by(first)),
			0,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			logs, err := sigstore.Logged(counted.root, counted.certificate)
			if err != nil || logs != counted.logs {
				t.Fatalf("%d logs are counted with %v, where there are %d", logs, err, counted.logs)
			}
		})
	}
}

// sized is an RSA key of a size.
func sized(t *testing.T, bits int) crypto.Signer {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}

	return key
}

// curved is a key on P-384.
func curved(t *testing.T) crypto.Signer {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	return key
}

// twisted is an Ed25519 key.
func twisted(t *testing.T) crypto.Signer {
	t.Helper()

	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	return key
}

// The certificate of a signature made under the public sigstore is logged by
// the one certificate log its trusted root has.
func TestACertificateOfThePublicSigstoreIsLogged(t *testing.T) {
	t.Parallel()

	trusted, err := sigstore.ReadRoot(fixture(t, "trusted_root.json"))
	if err != nil {
		t.Fatal(err)
	}

	bundle, err := sigstore.ReadBundle(fixture(t, "checksums.txt.sigstore.json"))
	if err != nil {
		t.Fatal(err)
	}

	logs, err := sigstore.Logged(trusted, bundle.Certificate)
	if err != nil || logs != 1 {
		t.Fatalf("%d logs are counted with %v, where there is one", logs, err)
	}
}

// What a certificate carries where its log timestamps go, and is no list of
// them, refuses the certificate: it is not read as a certificate no log
// signed for.
func TestWhatIsNoListOfLogTimestampsIsRefused(t *testing.T) {
	t.Parallel()

	far := born().AddDate(10, 0, 0)
	top := authority(t, nil, "a root", far)
	log := witnessed(t, keyed(t))
	trusted := sigstore.Root{
		Certifiers:      []sigstore.Certifier{{Chain: []*x509.Certificate{top.certificate}}},
		CertificateLogs: []sigstore.Log{log.log},
	}

	// The body a timestamp is of does not matter here: none is looked at.
	good := stamped(t, log, top.certificate, []byte("a body"), crypto.SHA256, nil).written()

	// framed is bytes after the length they are said to have.
	framed := func(length int, content ...byte) []byte {
		return append([]byte{byte(length >> 8), byte(length)}, content...)
	}
	// whole is bytes after the length they have.
	whole := func(content ...byte) []byte { return framed(len(content), content...) }
	// carrying is a certificate with the extension as a string of DER, and
	// bytes after it.
	carrying := func(content []byte, after ...byte) *x509.Certificate {
		value, err := asn1.Marshal(content)
		if err != nil {
			t.Fatal(err)
		}

		template := signing()
		template.ExtraExtensions = []pkix.Extension{said(append(value, after...))}

		return issue(t, top, template, keyed(t))
	}

	// The list is read when it is one: what is refused below is refused for
	// what is changed in it.
	if _, err := sigstore.Logged(trusted, carrying(whole(whole(good...)...))); err != nil {
		t.Fatal(err)
	}

	number := signing()
	number.ExtraExtensions = []pkix.Extension{said([]byte{0x02, 0x01, 0x00})}

	for name, certificate := range map[string]*x509.Certificate{
		"what is no string of DER":           issue(t, top, number, keyed(t)),
		"a string of DER and more":           carrying(whole(whole(good...)...), 0),
		"a string of DER with nothing in it": carrying(nil),
		"a list of nothing":                  carrying(whole()),
		"a list and more":                    carrying(append(whole(whole(good...)...), 0)),
		"a list shorter than it says":        carrying(framed(len(good)+3, whole(good...)...)),
		"a timestamp shorter than it says":   carrying(whole(framed(len(good)+1, good...)...)),
		"a timestamp with more after its signature": carrying(
			whole(whole(append(slices.Clip(good), 0)...)...),
		),
		"a timestamp that stops before its signature": carrying(whole(whole(good[:50]...)...)),
		"a timestamp of nothing after one that is one": carrying(
			whole(append(whole(good...), whole()...)...),
		),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			logs, err := sigstore.Logged(trusted, certificate)
			if err == nil || logs != 0 || !strings.Contains(err.Error(), "no list of their timestamps") {
				t.Fatalf("%d logs are counted with %v", logs, err)
			}
		})
	}

	t.Run("no certificate", func(t *testing.T) {
		t.Parallel()

		logs, err := sigstore.Logged(trusted, nil)
		if err == nil || logs != 0 || !strings.Contains(err.Error(), "has no certificate") {
			t.Fatalf("%d logs are counted with %v", logs, err)
		}
	})
}
