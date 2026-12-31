// Copyright 2018 The mkcert Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// keyTypes are the three kinds of key mkcert can make, with a check that a
// public key is exactly that kind.
var keyTypes = []struct {
	name string
	new  func() *mkcert
	is   func(pub any) bool
}{
	{"default", func() *mkcert { return &mkcert{} }, func(pub any) bool {
		k, ok := pub.(*ecdsa.PublicKey)
		return ok && k.Curve == elliptic.P384()
	}},
	{"-rsa", func() *mkcert { return &mkcert{rsa: true} }, func(pub any) bool {
		k, ok := pub.(*rsa.PublicKey)
		return ok && k.N.BitLen() == 3072
	}},
	{"-mldsa", func() *mkcert { return &mkcert{mldsa: true} }, func(pub any) bool {
		k, ok := pub.(*mldsa.PublicKey)
		return ok && k.Parameters() == mldsa.MLDSA87()
	}},
}

func TestKeyTypes(t *testing.T) {
	for _, c := range keyTypes {
		t.Run(c.name, func(t *testing.T) {
			m := newTestCA(t, c.new())
			m.certFile = filepath.Join(t.TempDir(), "c.pem")
			m.keyFile = filepath.Join(t.TempDir(), "k.pem")
			captureLog(t, func() { m.makeCert([]string{"localhost"}) })
			leaf := readCert(t, m.certFile)
			if !c.is(m.caCert.PublicKey) {
				t.Errorf("wrong CA key: %T", m.caCert.PublicKey)
			}
			if !c.is(leaf.PublicKey) {
				t.Errorf("wrong certificate key: %T", leaf.PublicKey)
			}
			if _, err := tls.LoadX509KeyPair(m.certFile, m.keyFile); err != nil {
				t.Errorf("a TLS server can't load the certificate and key: %v", err)
			}
			pool := x509.NewCertPool()
			pool.AddCert(m.caCert)
			if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "localhost"}); err != nil {
				t.Errorf("the certificate does not verify: %v", err)
			}
		})
	}
}

func TestClassicalCAsEndBy2032(t *testing.T) {
	date := func(y, m, d int) time.Time { return time.Date(y, time.Month(m), d, 12, 0, 0, 0, time.UTC) }
	end := time.Date(2032, 12, 31, 23, 59, 59, 0, time.UTC)
	for _, c := range []struct {
		name        string
		now         time.Time
		quantumSafe bool
		want        time.Time
	}{
		{"ten years fit", date(2022, 12, 1), false, date(2032, 12, 1)},
		{"capped", date(2026, 12, 24), false, end},
		{"capped on the last day", date(2032, 12, 31), false, end},
		{"ML-DSA is not capped", date(2026, 12, 24), true, date(2036, 12, 24)},
		{"ML-DSA works after 2032", date(2033, 1, 1), true, date(2043, 1, 1)},
		// 1 March in UTC, which is what a certificate holds.
		{"leap day west of UTC", time.Date(2028, 2, 29, 22, 0, 0, 0, time.FixedZone("", -5*60*60)), true,
			time.Date(2038, 3, 1, 3, 0, 0, 0, time.UTC)},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got, err := caExpiration(c.now, c.quantumSafe); err != nil || !got.Equal(c.want) {
				t.Errorf("got %v, %v, want %v", got, err, c.want)
			}
		})
	}
	if _, err := caExpiration(date(2033, 1, 1), false); err == nil || !strings.Contains(err.Error(), "-mldsa") {
		t.Errorf("after 2032 a new RSA or ECDSA CA gave %v, want an error naming -mldsa", err)
	}

	// The CAs mkcert really makes: ten years, or the end date if that is
	// earlier and the key is not quantum-safe.
	for _, c := range keyTypes {
		m := newTestCA(t, c.new())
		want := m.caCert.NotBefore.AddDate(10, 0, 0)
		if !m.mldsa && want.After(end) {
			want = end
		}
		if !m.caCert.NotAfter.Equal(want) {
			t.Errorf("%s: the CA ends on %v, want %v", c.name, m.caCert.NotAfter, want)
		}
	}
}

// mkcert makes no key on a curve under 384 bits, but an older CA or a CSR can
// have one. It still works, with a note.
func TestSmallCurvesGetANote(t *testing.T) {
	ec := func(curve elliptic.Curve) crypto.Signer {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	encode := func(path, kind string, der []byte) {
		block := &pem.Block{Type: kind, Bytes: der}
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
			t.Fatal(err)
		}
	}

	for _, c := range []struct {
		name string // the name in the note, if there is to be one
		key  crypto.Signer
		note bool
	}{
		{"P-224", ec(elliptic.P224()), true},
		{"P-256", ec(elliptic.P256()), true},
		{"Ed25519", ed, true},
		{"P-384", ec(elliptic.P384()), false},
		{"P-521", ec(elliptic.P521()), false},
		{"RSA", rsaKey, false},
		{"ML-DSA", mldsaKey, false},
	} {
		check := func(t *testing.T, out string, code int, certFile, subject string) {
			t.Helper()
			if code != 0 {
				t.Fatalf("exit code %d, output %q", code, out)
			}
			readCert(t, certFile)
			want := 0
			if c.note {
				want = 1
			}
			if got := strings.Count(out, "NIST"); got != want {
				t.Errorf("%d notes, want %d: %q", got, want, out)
			}
			if c.note && !(strings.Contains(out, subject) && strings.Contains(out, "has a key of type "+c.name+",")) {
				t.Errorf("the note does not name %q and %s: %q", subject, c.name, out)
			}
		}

		t.Run("CA "+c.name, func(t *testing.T) {
			caRoot, dir := t.TempDir(), t.TempDir()
			tpl, err := (&mkcert{}).newCATemplate([]byte{1})
			if err != nil {
				t.Fatal(err)
			}
			der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, c.key.Public(), c.key)
			if err != nil {
				t.Fatal(err)
			}
			keyDER, err := x509.MarshalPKCS8PrivateKey(c.key)
			if err != nil {
				t.Fatal(err)
			}
			encode(filepath.Join(caRoot, rootName), "CERTIFICATE", der)
			encode(filepath.Join(caRoot, rootKeyName), "PRIVATE KEY", keyDER)

			certFile := filepath.Join(dir, "c.pem")
			out, code := runMkcert(t, caRoot, "-cert-file", certFile, "-key-file", filepath.Join(dir, "k.pem"), "a.test")
			check(t, out, code, certFile, "the CA in")
		})

		t.Run("CSR "+c.name, func(t *testing.T) {
			dir := t.TempDir()
			tpl := &x509.CertificateRequest{DNSNames: []string{"a.test"}}
			der, err := x509.CreateCertificateRequest(rand.Reader, tpl, c.key)
			if err != nil {
				t.Fatal(err)
			}
			csrFile, certFile := filepath.Join(dir, "in.csr"), filepath.Join(dir, "c.pem")
			encode(csrFile, "CERTIFICATE REQUEST", der)
			out, code := runMkcert(t, t.TempDir(), "-csr", csrFile, "-cert-file", certFile)
			check(t, out, code, certFile, "the CSR")
		})
	}
}

func TestPKCS12UsesAES256AndSHA256(t *testing.T) {
	oid := func(id ...int) []byte {
		der, err := asn1.Marshal(asn1.ObjectIdentifier(id))
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	for _, c := range keyTypes {
		t.Run(c.name, func(t *testing.T) {
			m := newTestCA(t, c.new())
			m.pkcs12 = true
			m.p12File = filepath.Join(t.TempDir(), "c.p12")
			captureLog(t, func() { m.makeCert([]string{"localhost"}) })
			data, err := os.ReadFile(m.p12File)
			if err != nil {
				t.Fatal(err)
			}
			for _, a := range []struct {
				name  string
				id    []byte
				count int
			}{
				{"AES-256-CBC", oid(2, 16, 840, 1, 101, 3, 4, 1, 42), 2}, // the certificates and the key
				{"HMAC-SHA-256", oid(1, 2, 840, 113549, 2, 9), 2},        // key derivation for both
				{"SHA-256", oid(2, 16, 840, 1, 101, 3, 4, 2, 1), 1},      // the MAC
				{"SHA-1", oid(1, 3, 14, 3, 2, 26), 0},
				{"RC2-40", oid(1, 2, 840, 113549, 1, 12, 1, 6), 0},
				{"triple DES", oid(1, 2, 840, 113549, 1, 12, 1, 3), 0},
				{"PBMAC1, which needs OpenSSL 3.4", oid(1, 2, 840, 113549, 1, 5, 14), 0},
			} {
				if got := bytes.Count(data, a.id); got != a.count {
					t.Errorf("%s appears %d times, want %d", a.name, got, a.count)
				}
			}
			key, cert, cas, err := pkcs12.DecodeChain(data, "changeit")
			if err != nil {
				t.Fatalf("the file can't be opened: %v", err)
			}
			if !c.is(cert.PublicKey) || len(cas) != 1 || !cas[0].Equal(m.caCert) {
				t.Errorf("wrong contents: certificate key %T, %d CAs", cert.PublicKey, len(cas))
			}
			pub := key.(crypto.Signer).Public().(interface{ Equal(crypto.PublicKey) bool })
			if !pub.Equal(cert.PublicKey) {
				t.Error("the private key does not belong to the certificate")
			}
		})
	}
}

func TestKeyTypeFlagsThatConflict(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"-ecdsa", "-rsa", "a.test"}, "only set one of"},
		{[]string{"-ecdsa", "-mldsa", "a.test"}, "only set one of"},
		{[]string{"-rsa", "-mldsa", "a.test"}, "only set one of"},
		{[]string{"-csr", "x.csr", "-rsa"}, "can only combine -csr"},
		{[]string{"-csr", "x.csr", "-mldsa"}, "can only combine -csr"},
	} {
		caRoot := t.TempDir()
		out, code := runMkcert(t, caRoot, c.args...)
		if code != 1 || !strings.Contains(out, c.want) {
			t.Errorf("%v: exit code %d, output %q, want an error with %q", c.args, code, out, c.want)
		}
		if pathExists(filepath.Join(caRoot, rootName)) {
			t.Errorf("%v: a CA was created anyway", c.args)
		}
	}
}

func TestKeyTypeFlagsAndNotes(t *testing.T) {
	const flagNote, caNote, otherCA = "ML-DSA is experimental", "uses ML-DSA, which is experimental", "signs with its own"
	allNotes := []string{flagNote, caNote, otherCA}

	isKeyOf := map[string]func(pub any) bool{"-ecdsa": keyTypes[0].is}
	for _, k := range keyTypes {
		isKeyOf[k.name] = k.is
	}

	for _, c := range []struct {
		create string // the key type flag of the run that makes the CA
		again  string // the flag of a second run on that CA
		notes  []string
	}{
		{"default", "-ecdsa", nil},
		{"-ecdsa", "-rsa", []string{otherCA}},
		{"-rsa", "default", nil}, // everyone who upgrades from v0.1.0
		{"-rsa", "-mldsa", []string{flagNote, otherCA}},
		{"-mldsa", "default", []string{caNote}},
		{"-mldsa", "-mldsa", []string{flagNote}},
	} {
		t.Run("CA "+c.create+", then "+c.again, func(t *testing.T) {
			caRoot, dir := t.TempDir(), t.TempDir()
			certFile, keyFile := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
			run := func(flag string, notes []string) {
				args := []string{"-cert-file", certFile, "-key-file", keyFile, "a.test"}
				if flag != "default" {
					args = append([]string{flag}, args...)
				}
				out, code := runMkcert(t, caRoot, args...)
				if code != 0 || strings.Contains(out, "Warning:") {
					t.Fatalf("%s: exit code %d, output %q", flag, code, out)
				}
				for _, note := range allNotes {
					if strings.Contains(out, note) != slices.Contains(notes, note) {
						t.Errorf("%s: note %q is wrongly there or missing: %q", flag, note, out)
					}
				}

				ca, leaf := readCert(t, filepath.Join(caRoot, rootName)), readCert(t, certFile)
				if !isKeyOf[c.create](ca.PublicKey) {
					t.Errorf("%s: the CA has a %v key", flag, ca.PublicKeyAlgorithm)
				}
				if !isKeyOf[flag](leaf.PublicKey) {
					t.Errorf("%s: the certificate has a %v key", flag, leaf.PublicKeyAlgorithm)
				}
				if err := leaf.CheckSignatureFrom(ca); err != nil {
					t.Errorf("%s: the CA did not sign the certificate: %v", flag, err)
				}
				if _, err := tls.LoadX509KeyPair(certFile, keyFile); err != nil {
					t.Errorf("%s: the key does not fit the certificate: %v", flag, err)
				}
			}
			var onCreate []string
			if c.create == "-mldsa" {
				onCreate = []string{flagNote}
			}
			run(c.create, onCreate)
			run(c.again, c.notes)
		})
	}
}
