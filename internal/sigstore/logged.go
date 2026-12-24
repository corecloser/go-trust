package sigstore

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"slices"
	"time"

	"golang.org/x/crypto/cryptobyte"
	der "golang.org/x/crypto/cryptobyte/asn1"
)

var errLogTimestamps = errors.New("what the certificate has of certificate logs is no list of their timestamps")

// logTimestamps is the certificate extension the timestamps of certificate
// logs are in.
func logTimestamps() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}
}

// How a log timestamp says it is signed, in the numbers TLS gives a hash and
// a kind of key.
const (
	overSHA256 = 4
	overSHA384 = 5
	overSHA512 = 6
	byRSA      = 1
	byECDSA    = 3
)

// What a log signs beside the certificate: that it is a timestamp of the
// first version, of a certificate, seen before it was issued.
const (
	firstVersion         = 0
	certificateTimestamp = 0
	beforeIssued         = 1
)

// extensionsTag is what the extensions of a certificate are written under in
// its body.
const extensionsTag = der.Tag(3 | 0x80 | 0x20)

// fewestBits is the size of the smallest RSA key a certificate log signs
// with.
const fewestBits = 2048

// logTimestamp is the word of a certificate log that it logged a certificate
// before it was issued, as the certificate carries it.
type logTimestamp struct {
	version    uint8
	log        []byte
	time       uint64
	extensions []byte
	hash       uint8
	kind       uint8
	signature  []byte
}

// Logged tells how many certificate logs of a trusted root signed that they
// logged a certificate before it was issued, by the timestamps the
// certificate carries. A log counts once, and by a key the trusted root
// trusts at the time its timestamp says. A certificate that carries no
// timestamp is logged by none; one that carries what is no list of them is
// refused.
func Logged(root Root, certificate *x509.Certificate) (int, error) {
	if certificate == nil {
		return 0, errNoCertificate
	}

	stamps, err := readLogTimestamps(certificate)
	if err != nil {
		return 0, err
	}

	body, err := asLogged(certificate.RawTBSCertificate)
	if err != nil {
		return 0, err
	}

	var (
		issuers = issuersOf(root, certificate)
		counted [][]byte
	)

	for _, stamp := range stamps {
		again := slices.ContainsFunc(counted, func(log []byte) bool { return bytes.Equal(log, stamp.log) })
		if !again && stamp.vouched(root.CertificateLogs, issuers, body) {
			counted = append(counted, stamp.log)
		}
	}

	return len(counted), nil
}

// readLogTimestamps reads the timestamps a certificate carries: a string of
// DER that holds a list, as TLS writes one, of timestamps each written the
// same way.
func readLogTimestamps(certificate *x509.Certificate) ([]logTimestamp, error) {
	extension := slices.IndexFunc(certificate.Extensions, func(extension pkix.Extension) bool {
		return extension.Id.Equal(logTimestamps())
	})
	if extension < 0 {
		return nil, nil
	}

	var (
		whole cryptobyte.String
		list  cryptobyte.String
		read  []logTimestamp
	)

	rest, err := asn1.Unmarshal(certificate.Extensions[extension].Value, (*[]byte)(&whole))
	if err != nil || len(rest) != 0 {
		return nil, errLogTimestamps
	}

	if !whole.ReadUint16LengthPrefixed(&list) || list.Empty() || !whole.Empty() {
		return nil, errLogTimestamps
	}

	for !list.Empty() {
		var (
			one   cryptobyte.String
			stamp logTimestamp
		)

		if !list.ReadUint16LengthPrefixed(&one) || !stamp.read(one) {
			return nil, errLogTimestamps
		}

		read = append(read, stamp)
	}

	return read, nil
}

// read reads a timestamp, whole: nothing may follow its signature.
func (s *logTimestamp) read(from cryptobyte.String) bool {
	return from.ReadUint8(&s.version) &&
		from.ReadBytes(&s.log, sha256.Size) &&
		from.ReadUint64(&s.time) &&
		from.ReadUint16LengthPrefixed((*cryptobyte.String)(&s.extensions)) &&
		from.ReadUint8(&s.hash) &&
		from.ReadUint8(&s.kind) &&
		from.ReadUint16LengthPrefixed((*cryptobyte.String)(&s.signature)) &&
		from.Empty()
}

// asLogged is the body of a certificate as a log signed it: before its
// timestamps were put in, and everything else byte for byte.
func asLogged(body []byte) ([]byte, error) {
	var (
		from   = cryptobyte.String(body)
		fields cryptobyte.String
		kept   []byte
		into   cryptobyte.Builder
	)

	if !from.ReadASN1(&fields, der.SEQUENCE) || !from.Empty() {
		return nil, errLogTimestamps
	}

	for !fields.Empty() {
		var (
			field cryptobyte.String
			tag   der.Tag
		)

		if !fields.ReadAnyASN1Element(&field, &tag) {
			return nil, errLogTimestamps
		}

		if tag == extensionsTag {
			var ok bool

			if field, ok = otherExtensions(field); !ok {
				return nil, errLogTimestamps
			}
		}

		kept = append(kept, field...)
	}

	into.AddASN1(der.SEQUENCE, func(into *cryptobyte.Builder) { into.AddBytes(kept) })

	logged, err := into.Bytes()
	if err != nil {
		return nil, errLogTimestamps
	}

	return logged, nil
}

// otherExtensions is the extensions of a certificate, the field whole, but
// the one its log timestamps are in, each as it is written.
func otherExtensions(field cryptobyte.String) ([]byte, bool) {
	var (
		inner  cryptobyte.String
		all    cryptobyte.String
		others []byte
		into   cryptobyte.Builder
	)

	if !field.ReadASN1(&inner, extensionsTag) || !inner.ReadASN1(&all, der.SEQUENCE) {
		return nil, false
	}

	for !all.Empty() {
		var (
			whole      cryptobyte.String
			said       cryptobyte.String
			identifier asn1.ObjectIdentifier
		)

		if !all.ReadASN1Element(&whole, der.SEQUENCE) {
			return nil, false
		}

		// Read from a copy: whole is kept as it is written.
		if written := whole; !written.ReadASN1(&said, der.SEQUENCE) || !said.ReadASN1ObjectIdentifier(&identifier) {
			return nil, false
		}

		if !identifier.Equal(logTimestamps()) {
			others = append(others, whole...)
		}
	}

	// A certificate says its extensions only when it has some: one that had
	// none but its timestamps was logged without the field.
	if len(others) == 0 {
		return nil, true
	}

	into.AddASN1(extensionsTag, func(into *cryptobyte.Builder) {
		into.AddASN1(der.SEQUENCE, func(into *cryptobyte.Builder) { into.AddBytes(others) })
	})

	rebuilt, err := into.Bytes()

	return rebuilt, err == nil
}

// issuersOf is the keys, each by its hash, of the certificates of a trusted
// root's authorities that signed a certificate: a log signs for a
// certificate and for the key that is to issue it.
func issuersOf(root Root, certificate *x509.Certificate) [][sha256.Size]byte {
	var issuers [][sha256.Size]byte

	for _, certifier := range root.Certifiers {
		for _, each := range certifier.Chain {
			if certificate.CheckSignatureFrom(each) == nil {
				issuers = append(issuers, sha256.Sum256(each.RawSubjectPublicKeyInfo))
			}
		}
	}

	return issuers
}

// vouched tells whether a log among those given signed the timestamp, for a
// certificate's body and one of the keys that may have issued it, with a key
// trusted at the time the timestamp says.
func (s *logTimestamp) vouched(logs []Log, issuers [][sha256.Size]byte, body []byte) bool {
	// The time is in milliseconds, and may be of more of them than
	// time.UnixMilli takes: the seconds are taken apart.
	const thousand = 1000

	when := time.Unix(
		int64(s.time/thousand),                         // #nosec G115 -- a thousandth of any uint64 fits.
		int64(s.time%thousand)*int64(time.Millisecond), // #nosec G115 -- under a thousand.
	)

	// A trusted root may list one log under two keys: each is tried, and a
	// timestamp either signed counts, where sigstore-go keeps one of them.
	for _, log := range logs {
		if !bytes.Equal(log.ID, s.log) || !log.Valid.Holds(when) {
			continue
		}

		for _, issuer := range issuers {
			if s.signedBy(log.Key, issuer, body) {
				return true
			}
		}
	}

	return false
}

// signedBy tells whether a key signed the timestamp for a certificate's body
// and the key that is to issue it: a key on P-256, or an RSA key of 2048
// bits at least, of the kind the timestamp says, over the hash it says.
func (s *logTimestamp) signedBy(key crypto.PublicKey, issuer [sha256.Size]byte, body []byte) bool {
	if s.version != firstVersion {
		return false
	}

	var (
		hash   crypto.Hash
		signed cryptobyte.Builder
	)

	switch s.hash {
	case overSHA256:
		hash = crypto.SHA256
	case overSHA384:
		hash = crypto.SHA384
	case overSHA512:
		hash = crypto.SHA512
	default:
		return false
	}

	signed.AddUint8(firstVersion)
	signed.AddUint8(certificateTimestamp)
	signed.AddUint64(s.time)
	signed.AddUint16(beforeIssued)
	signed.AddBytes(issuer[:])
	signed.AddUint24LengthPrefixed(func(signed *cryptobyte.Builder) { signed.AddBytes(body) })
	signed.AddUint16LengthPrefixed(func(signed *cryptobyte.Builder) { signed.AddBytes(s.extensions) })

	message, err := signed.Bytes()
	if err != nil {
		return false
	}

	digest := hash.New()
	digest.Write(message)

	switch key := key.(type) {
	case *ecdsa.PublicKey:
		return s.kind == byECDSA && key.Curve == elliptic.P256() &&
			ecdsa.VerifyASN1(key, digest.Sum(nil), s.signature)
	case *rsa.PublicKey:
		return s.kind == byRSA && key.N.BitLen() >= fewestBits &&
			rsa.VerifyPKCS1v15(key, hash, digest.Sum(nil), s.signature) == nil
	default:
		return false
	}
}
