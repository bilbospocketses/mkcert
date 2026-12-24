// Copyright 2018 The mkcert Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// These tests cover the findings of the 2026-12-24 review. Every one of them
// was reproduced with the released v0.1.0 binary first.

// newTestCA creates a CA in a temporary CAROOT. It never touches a trust store.
func newTestCA(t *testing.T, m *mkcert) *mkcert {
	t.Helper()
	m.CAROOT = t.TempDir()
	captureLog(t, m.loadCA)
	return m
}

// captureLog runs f and returns what it logged.
func captureLog(t *testing.T, f func()) string {
	t.Helper()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	f()
	return buf.String()
}

func readCert(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("%s holds no PEM block", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// signCSR writes a CSR built from tpl, runs it through makeCertFromCSR and
// returns the certificate and the log output.
func signCSR(t *testing.T, m *mkcert, tpl *x509.CertificateRequest) (*x509.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tpl, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	m.csrPath = filepath.Join(dir, "in.csr")
	m.certFile = filepath.Join(dir, "out.pem")
	block := &pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}
	if err := os.WriteFile(m.csrPath, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}
	out := captureLog(t, m.makeCertFromCSR)
	return readCert(t, m.certFile), out
}

// keyEncipherment describes RSA key transport. An ECDSA key cannot do it, and
// RFC 8813 forbids the bit on an EC certificate.
func TestLeafKeyUsageMatchesTheKeyType(t *testing.T) {
	const signOnly = x509.KeyUsageDigitalSignature
	const signAndEncipher = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment

	for _, c := range []struct {
		name string
		m    *mkcert
		want x509.KeyUsage
	}{{"RSA", &mkcert{rsa: true}, signAndEncipher}, {"ECDSA", &mkcert{}, signOnly}, {"ML-DSA", &mkcert{mldsa: true}, signOnly}} {
		t.Run(c.name, func(t *testing.T) {
			m := newTestCA(t, c.m)
			m.certFile = filepath.Join(t.TempDir(), "c.pem")
			m.keyFile = filepath.Join(t.TempDir(), "k.pem")
			captureLog(t, func() { m.makeCert([]string{"localhost"}) })
			if got := readCert(t, m.certFile).KeyUsage; got != c.want {
				t.Errorf("key usage = %b, want %b", got, c.want)
			}
		})
	}

	t.Run("ECDSA CSR", func(t *testing.T) {
		m := newTestCA(t, &mkcert{})
		cert, _ := signCSR(t, m, &x509.CertificateRequest{DNSNames: []string{"localhost"}})
		if cert.KeyUsage != signOnly {
			t.Errorf("key usage = %b, want %b", cert.KeyUsage, signOnly)
		}
	})
}

// The .p12 holds the private key under a published password, so its file mode
// is the only thing protecting it.
func TestPKCS12FileIsNotWorldReadable(t *testing.T) {
	m := newTestCA(t, &mkcert{pkcs12: true})
	m.p12File = filepath.Join(t.TempDir(), "c.p12")
	captureLog(t, func() { m.makeCert([]string{"localhost"}) })
	info, err := os.Stat(m.p12File)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() == 0 {
		t.Error("the .p12 file is empty")
	}
	// Windows has no Unix modes: Go reports 0666 for any writable file.
	want := os.FileMode(0600)
	if runtime.GOOS == "windows" {
		want = 0666
	}
	if got := info.Mode().Perm(); got != want {
		t.Errorf("mode = %o, want %o", got, want)
	}
}

// A CSR with no SAN has its Common Name moved into one. The name was always
// written as a DNS name, so an IP address became a SAN no client matches and an
// empty or free-text name became a malformed one.
func TestCSRCommonNameFallback(t *testing.T) {
	m := newTestCA(t, &mkcert{})

	t.Run("hostname", func(t *testing.T) {
		cert, _ := signCSR(t, m, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "app.test"}})
		if len(cert.DNSNames) != 1 || cert.DNSNames[0] != "app.test" {
			t.Errorf("DNS names = %q, want app.test", cert.DNSNames)
		}
	})
	t.Run("IP address", func(t *testing.T) {
		cert, _ := signCSR(t, m, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "192.168.1.5"}})
		if len(cert.DNSNames) != 0 || len(cert.IPAddresses) != 1 || !cert.IPAddresses[0].Equal(net.ParseIP("192.168.1.5")) {
			t.Errorf("DNS names = %q, IPs = %v, want only the IP", cert.DNSNames, cert.IPAddresses)
		}
	})
	for _, cn := range []string{"", "Jane Doe"} {
		t.Run("not a name: "+cn, func(t *testing.T) {
			cert, out := signCSR(t, m, &x509.CertificateRequest{Subject: pkix.Name{Organization: []string{"x"}, CommonName: cn}})
			if len(cert.DNSNames) != 0 {
				t.Errorf("DNS names = %q, want none", cert.DNSNames)
			}
			if !strings.Contains(out, "Warning: ") {
				t.Errorf("no warning about a certificate without names: %q", out)
			}
		})
	}
	t.Run("a requested SAN wins", func(t *testing.T) {
		cert, _ := signCSR(t, m, &x509.CertificateRequest{
			Subject: pkix.Name{CommonName: "ignored.test"}, DNSNames: []string{"asked.test"}})
		if len(cert.DNSNames) != 1 || cert.DNSNames[0] != "asked.test" {
			t.Errorf("DNS names = %q, want asked.test", cert.DNSNames)
		}
	})
}

// -name-constraints only applies when the CA is created. Asking for it on an
// existing CA used to succeed silently, so an unconstrained CA looked limited.
func TestCAFlagsOnAnExistingCAWarn(t *testing.T) {
	m := newTestCA(t, &mkcert{})

	quiet := &mkcert{CAROOT: m.CAROOT}
	if out := captureLog(t, quiet.loadCA); out != "" {
		t.Errorf("loading a CA with no CA flags logged %q", out)
	}
	for name, again := range map[string]*mkcert{
		"-name-constraints": {CAROOT: m.CAROOT, nameConstraints: "example.test,10.0.0.0/8"},
		"-ca-name":          {CAROOT: m.CAROOT, caName: "x"},
	} {
		if out := captureLog(t, again.loadCA); !strings.Contains(out, "Warning: ") || !strings.Contains(out, name) {
			t.Errorf("%s on an existing CA gave no warning naming it: %q", name, out)
		}
	}
}

// ws-scrcpy-web runs mkcert this way and treats a line starting "Warning:" as
// a failure, so a fresh CA with both constraint types must print none.
func TestFreshConstrainedCAPrintsNoWarning(t *testing.T) {
	m := &mkcert{CAROOT: t.TempDir(), caName: "ws-scrcpy-web local CA", nameConstraints: "192.168.1.5,192.168.1.5/32"}
	m.certFile = filepath.Join(t.TempDir(), "c.pem")
	m.keyFile = filepath.Join(t.TempDir(), "k.pem")
	out := captureLog(t, func() {
		m.loadCA()
		m.makeCert([]string{"192.168.1.5"})
	})
	if strings.Contains(out, "Warning:") {
		t.Errorf("unexpected warning: %q", out)
	}
	pool := x509.NewCertPool()
	pool.AddCert(m.caCert)
	leaf := readCert(t, m.certFile)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "192.168.1.5"}); err != nil {
		t.Errorf("the certificate does not verify: %v", err)
	}
}

func TestLeafExpirationStopsAtTheCA(t *testing.T) {
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	ca := &x509.Certificate{NotAfter: now.AddDate(1, 0, 0)}

	got, capped, err := leafExpiration(now, 30, ca)
	if err != nil || capped || !got.Equal(now.AddDate(0, 0, 30)) {
		t.Errorf("30 days: got %v capped=%v err=%v", got, capped, err)
	}
	got, capped, err = leafExpiration(now, 0, ca)
	if err != nil || !capped || !got.Equal(ca.NotAfter) {
		t.Errorf("default validity past the CA: got %v capped=%v err=%v", got, capped, err)
	}
	if _, _, err = leafExpiration(ca.NotAfter.Add(time.Second), 30, ca); err == nil {
		t.Error("an expired CA was accepted")
	}
}

// An orphaned key means the CA certificate was lost. Generating a new CA would
// overwrite that key where the user may write it, and fail obscurely elsewhere.
func TestOrphanedCAKeyIsReported(t *testing.T) {
	dir := t.TempDir()
	if err := checkNoOrphanedKey(dir); err != nil {
		t.Errorf("an empty CAROOT was refused: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, rootKeyName), []byte("key"), 0400); err != nil {
		t.Fatal(err)
	}
	if err := checkNoOrphanedKey(dir); err == nil {
		t.Error("a CA key without its certificate was not reported")
	}
}

func TestSubjectKeyIDIsTruncatedSHA256(t *testing.T) {
	m := newTestCA(t, &mkcert{rsa: true})
	pub := x509.MarshalPKCS1PublicKey(m.caCert.PublicKey.(*rsa.PublicKey))
	want := sha256.Sum256(pub)
	if !bytes.Equal(m.caCert.SubjectKeyId, want[:20]) {
		t.Errorf("subject key id = %x, want %x", m.caCert.SubjectKeyId, want[:20])
	}
}

func TestTrustStoresListMayHaveSpaces(t *testing.T) {
	t.Setenv("TRUST_STORES", "system, nss")
	if !storeEnabled("system") || !storeEnabled("nss") || storeEnabled("java") {
		t.Error(`TRUST_STORES="system, nss" did not enable exactly system and nss`)
	}
}
