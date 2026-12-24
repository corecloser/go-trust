package sigstore_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.farcloser.world/trust/internal/sigstore"
)

const workflow = "https://github.com/an-owner/a-repository/.github/workflows/release.yml@refs/tags/v1"

// born is when the certificate under test starts being good, for ten
// minutes.
func born() time.Time { return time.Date(2026, time.March, 1, 12, 0, 0, 0, time.UTC) }

// issuer is a key that issues certificates, and its own.
type issuer struct {
	key         *ecdsa.PrivateKey
	certificate *x509.Certificate
}

func keyed(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	return key
}

// issue is a certificate from a template, for a key, signed by an issuer, or
// by the key itself with none.
func issue(t *testing.T, by *issuer, template *x509.Certificate, key *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()

	parent, signer := template, crypto.Signer(key)
	if by != nil {
		parent, signer = by.certificate, by.key
	}

	template.SerialNumber = big.NewInt(time.Now().UnixNano())

	raw, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}

	certificate, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}

	return certificate
}

// authority is a certificate authority good from a year before the
// certificate under test until some time, under another authority or its own
// root.
func authority(t *testing.T, by *issuer, name string, until time.Time) *issuer {
	t.Helper()

	key := keyed(t)

	return &issuer{key: key, certificate: issue(t, by, &x509.Certificate{
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             born().AddDate(-1, 0, 0),
		NotAfter:              until,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}, key)}
}

// signing is the template of a signer's certificate: good for ten minutes,
// to sign code with, for a workflow.
func signing() *x509.Certificate {
	subject, _ := url.Parse(workflow)

	return &x509.Certificate{
		NotBefore:   born(),
		NotAfter:    born().Add(10 * time.Minute),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		URIs:        []*url.URL{subject},
	}
}

// username is the name of a certificate as Fulcio writes one that is no URI
// and no email address: an OtherName, alone and critical.
func username(t *testing.T) pkix.Extension {
	t.Helper()

	name, err := asn1.MarshalWithParams(struct {
		ID    asn1.ObjectIdentifier
		Value string `asn1:"utf8,explicit,tag:0"`
	}{asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 7}, "someone!example.org"}, "tag:0")
	if err != nil {
		t.Fatal(err)
	}

	names, err := asn1.Marshal(
		asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: name},
	)
	if err != nil {
		t.Fatal(err)
	}

	return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Critical: true, Value: names}
}

// A certificate is held when a certificate authority of the trusted root
// issued it, at any time it and the authority are both good, the bounds
// included.
func TestACertificateIssuedIsHeld(t *testing.T) {
	t.Parallel()

	far := born().AddDate(10, 0, 0)
	top := authority(t, nil, "a root", far)
	middle := authority(t, top, "an intermediate", far)
	other := authority(t, nil, "another root", far)

	chained := issue(t, middle, signing(), keyed(t))
	direct := issue(t, top, signing(), keyed(t))

	whole := sigstore.Certifier{Chain: []*x509.Certificate{middle.certificate, top.certificate}}
	alone := sigstore.Certifier{Chain: []*x509.Certificate{top.certificate}}
	bounded := whole
	bounded.Valid = sigstore.Span{Start: born().Add(time.Minute), End: born().Add(2 * time.Minute)}

	for name, held := range map[string]struct {
		root        sigstore.Root
		certificate *x509.Certificate
		at          time.Time
	}{
		"within its minutes":        {sigstore.Root{Certifiers: []sigstore.Certifier{whole}}, chained, born().Add(time.Minute)},
		"at its first second":       {sigstore.Root{Certifiers: []sigstore.Certifier{whole}}, chained, born()},
		"at its last second":        {sigstore.Root{Certifiers: []sigstore.Certifier{whole}}, chained, born().Add(10 * time.Minute)},
		"issued by the root itself": {sigstore.Root{Certifiers: []sigstore.Certifier{alone}}, direct, born().Add(time.Minute)},
		"when the authority starts": {sigstore.Root{Certifiers: []sigstore.Certifier{bounded}}, chained, born().Add(time.Minute)},
		"when the authority ends":   {sigstore.Root{Certifiers: []sigstore.Certifier{bounded}}, chained, born().Add(2 * time.Minute)},
		"by the second of two":      {sigstore.Root{Certifiers: []sigstore.Certifier{{Chain: []*x509.Certificate{other.certificate}}, whole}}, chained, born().Add(time.Minute)},
		"by one good after another": {sigstore.Root{Certifiers: []sigstore.Certifier{bounded, whole}}, chained, born().Add(5 * time.Minute)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if err := sigstore.Certified(held.root, held.certificate, held.at); err != nil {
				t.Error(err)
			}
		})
	}
}

// The time a certificate is held to is one given: no time at all is not the
// present one, though the certificate be good now and its authority trusted
// from no start.
func TestACertificateIsHeldToNoTimeThatIsNotGiven(t *testing.T) {
	t.Parallel()

	top := authority(t, nil, "a root", time.Now().AddDate(10, 0, 0))

	template := signing()
	template.NotBefore, template.NotAfter = time.Now().Add(-time.Minute), time.Now().Add(time.Minute)

	present := issue(t, top, template, keyed(t))
	trusted := sigstore.Root{Certifiers: []sigstore.Certifier{{Chain: []*x509.Certificate{top.certificate}}}}

	if err := sigstore.Certified(trusted, present, time.Now()); err != nil {
		t.Fatalf("at the present time: %v", err)
	}

	if err := sigstore.Certified(trusted, present, time.Time{}); err == nil ||
		!strings.Contains(err.Error(), "held to no time") {
		t.Errorf("at no time: %v", err)
	}
}

// A certificate is refused outside its minutes, outside the time its
// authority is trusted for, when a certificate up to the root is not good
// then, when no authority of the trusted root issued it, when it is not to
// sign code with, and when it says something critical that is not read.
func TestACertificateNotIssuedIsRefused(t *testing.T) {
	t.Parallel()

	far := born().AddDate(10, 0, 0)
	top := authority(t, nil, "a root", far)
	middle := authority(t, top, "an intermediate", far)
	short := authority(t, top, "an intermediate for a minute", born().Add(time.Minute))
	other := authority(t, nil, "another root", far)
	aged := authority(t, nil, "a root for a minute", born().Add(time.Minute))
	under := authority(t, aged, "an intermediate under it", far)

	chained := issue(t, middle, signing(), keyed(t))
	whole := sigstore.Certifier{Chain: []*x509.Certificate{middle.certificate, top.certificate}}
	trusted := sigstore.Root{Certifiers: []sigstore.Certifier{whole}}

	during := func(start, end time.Duration) sigstore.Root {
		bounded := whole
		bounded.Valid = sigstore.Span{Start: born().Add(start), End: born().Add(end)}

		return sigstore.Root{Certifiers: []sigstore.Certifier{bounded}}
	}

	changed := func(change func(*x509.Certificate)) *x509.Certificate {
		template := signing()
		change(template)

		return issue(t, middle, template, keyed(t))
	}

	for name, refused := range map[string]struct {
		root        sigstore.Root
		certificate *x509.Certificate
		at          time.Time
		wants       string
	}{
		"a second before its minutes": {trusted, chained, born().Add(-time.Second), "no certificate authority"},
		"a second after its minutes":  {trusted, chained, born().Add(10*time.Minute + time.Second), "no certificate authority"},
		"a second before its authority starts": {
			during(time.Minute, 2*time.Minute), chained, born().Add(time.Minute - time.Second), "no certificate authority",
		},
		"a second after its authority ends": {
			during(time.Minute, 2*time.Minute), chained, born().Add(2*time.Minute + time.Second), "no certificate authority",
		},
		"after a certificate up to the root has ended": {
			sigstore.Root{Certifiers: []sigstore.Certifier{{Chain: []*x509.Certificate{short.certificate, top.certificate}}}},
			issue(t, short, signing(), keyed(t)), born().Add(2 * time.Minute), "no certificate authority",
		},
		"after the root's certificate has ended": {
			sigstore.Root{Certifiers: []sigstore.Certifier{{Chain: []*x509.Certificate{under.certificate, aged.certificate}}}},
			issue(t, under, signing(), keyed(t)), born().Add(2 * time.Minute), "no certificate authority",
		},
		"issued by another authority": {
			sigstore.Root{Certifiers: []sigstore.Certifier{{Chain: []*x509.Certificate{other.certificate}}}},
			chained, born().Add(time.Minute), "no certificate authority",
		},
		"issued by an intermediate the root does not list": {
			sigstore.Root{Certifiers: []sigstore.Certifier{{Chain: []*x509.Certificate{top.certificate}}}},
			chained, born().Add(time.Minute), "no certificate authority",
		},
		"signed by itself": {trusted, issue(t, nil, signing(), keyed(t)), born().Add(time.Minute), "no certificate authority"},
		"not to sign code with": {trusted, changed(func(template *x509.Certificate) {
			template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}), born().Add(time.Minute), "no certificate authority"},
		"saying something critical that is not read": {trusted, changed(func(template *x509.Certificate) {
			template.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Critical: true, Value: []byte{5, 0}}}
		}), born().Add(time.Minute), "no certificate authority"},
		"for a name of another kind": {trusted, changed(func(template *x509.Certificate) {
			template.URIs = nil
			template.ExtraExtensions = []pkix.Extension{username(t)}
		}), born().Add(time.Minute), "no certificate authority"},
		"no authority at all": {sigstore.Root{}, chained, born().Add(time.Minute), "no certificate authority"},
		"an authority with no certificate": {
			sigstore.Root{Certifiers: []sigstore.Certifier{{}}}, chained, born().Add(time.Minute), "no certificate authority",
		},
		"no certificate": {trusted, nil, born().Add(time.Minute), "has no certificate"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			err := sigstore.Certified(refused.root, refused.certificate, refused.at)
			if err == nil || !strings.Contains(err.Error(), refused.wants) {
				t.Errorf("held with %v, where it is refused with %q", err, refused.wants)
			}
		})
	}
}

// stated is an extension of Fulcio's, by its last number: a string of DER,
// or the text itself.
func stated(t *testing.T, last int, value string, asText bool) pkix.Extension {
	t.Helper()

	raw := []byte(value)

	if !asText {
		var err error

		if raw, err = asn1.MarshalWithParams(value, "utf8"); err != nil {
			t.Fatal(err)
		}
	}

	return pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, last}, Value: raw}
}

// What a certificate says of who signed is read: the one name it is for,
// and each thing Fulcio states, under its name.
func TestWhatACertificateSaysIsRead(t *testing.T) {
	t.Parallel()

	said := func(change func(*x509.Certificate)) *x509.Certificate {
		template := signing()
		change(template)

		return issue(t, nil, template, keyed(t))
	}

	everything := sigstore.Signer{
		Issuer: "8", Subject: workflow,
		BuildSignerURI: "9", BuildSignerDigest: "10", RunnerEnvironment: "11",
		SourceRepositoryURI: "12", SourceRepositoryDigest: "13", SourceRepositoryRef: "14",
		SourceRepositoryIdentifier: "15", SourceRepositoryOwnerURI: "16", SourceRepositoryOwnerIdentifier: "17",
		BuildConfigURI: "18", BuildConfigDigest: "19", BuildTrigger: "20",
		RunInvocationURI: "21", SourceRepositoryVisibilityAtSigning: "22",
	}

	for name, read := range map[string]struct {
		certificate *x509.Certificate
		signer      sigstore.Signer
	}{
		"a workflow and nothing else": {said(func(*x509.Certificate) {}), sigstore.Signer{Subject: workflow}},
		"an email address": {said(func(template *x509.Certificate) {
			template.URIs = nil
			template.EmailAddresses = []string{"someone@example.org"}
		}), sigstore.Signer{Subject: "someone@example.org"}},
		"everything Fulcio states": {said(func(template *x509.Certificate) {
			for last := 8; last <= 22; last++ {
				template.ExtraExtensions = append(template.ExtraExtensions, stated(t, last, big.NewInt(int64(last)).String(), false))
			}
		}), everything},
		"the issuer as text alone": {said(func(template *x509.Certificate) {
			template.ExtraExtensions = []pkix.Extension{stated(t, 1, "as text", true)}
		}), sigstore.Signer{Subject: workflow, Issuer: "as text"}},
		"the issuer both ways": {said(func(template *x509.Certificate) {
			template.ExtraExtensions = []pkix.Extension{stated(t, 8, "as a string", false), stated(t, 1, "as text", true)}
		}), sigstore.Signer{Subject: workflow, Issuer: "as a string"}},
		"the issuer both ways, the text first": {said(func(template *x509.Certificate) {
			template.ExtraExtensions = []pkix.Extension{stated(t, 1, "as text", true), stated(t, 8, "as a string", false)}
		}), sigstore.Signer{Subject: workflow, Issuer: "as a string"}},
		"the issuer as text, and as a string that is empty": {said(func(template *x509.Certificate) {
			template.ExtraExtensions = []pkix.Extension{stated(t, 8, "", false), stated(t, 1, "as text", true)}
		}), sigstore.Signer{Subject: workflow, Issuer: "as text"}},
		"what is not read of Fulcio's, and another's": {said(func(template *x509.Certificate) {
			template.ExtraExtensions = []pkix.Extension{
				stated(t, 2, "push", true),
				stated(t, 99, "later", true),
				{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 2, 9}, Value: []byte("another arc")},
				{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 9, 1}, Value: []byte("one deeper")},
			}
		}), sigstore.Signer{Subject: workflow}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			signer, err := sigstore.ReadSigner(read.certificate)
			if err != nil || signer != read.signer {
				t.Errorf("read as %+v with %v, where it says %+v", signer, err, read.signer)
			}
		})
	}

	for name, refused := range map[string]struct {
		certificate *x509.Certificate
		wants       string
	}{
		"no certificate": {nil, "has no certificate"},
		"no name":        {said(func(template *x509.Certificate) { template.URIs = nil }), "not exactly one subject"},
		"a name of another kind": {said(func(template *x509.Certificate) {
			template.URIs = nil
			template.ExtraExtensions = []pkix.Extension{username(t)}
		}), "not exactly one subject"},
		"two names": {said(func(template *x509.Certificate) {
			template.URIs = append(template.URIs, template.URIs[0])
		}), "not exactly one subject"},
		"a workflow and an email address": {said(func(template *x509.Certificate) {
			template.EmailAddresses = []string{"someone@example.org"}
		}), "not exactly one subject"},
		"a host beside": {said(func(template *x509.Certificate) {
			template.DNSNames = []string{"example.org"}
		}), "not exactly one subject"},
		"an address beside": {said(func(template *x509.Certificate) {
			template.IPAddresses = []net.IP{net.IPv4(192, 0, 2, 1)}
		}), "not exactly one subject"},
		"text where a string is": {said(func(template *x509.Certificate) {
			template.ExtraExtensions = []pkix.Extension{stated(t, 9, "as text", true)}
		}), "no string"},
		"a string and more": {said(func(template *x509.Certificate) {
			extension := stated(t, 9, "a string", false)
			extension.Value = append(extension.Value, 0)
			template.ExtraExtensions = []pkix.Extension{extension}
		}), "no string"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			signer, err := sigstore.ReadSigner(refused.certificate)
			if err == nil || !strings.Contains(err.Error(), refused.wants) || signer != (sigstore.Signer{}) {
				t.Errorf("read as %+v with %v, where it is refused with %q", signer, err, refused.wants)
			}
		})
	}
}
