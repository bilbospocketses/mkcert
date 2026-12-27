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
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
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
	// What an elliptic curve key needs to receive encrypted mail.
	const signAndAgree = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyAgreement

	for _, c := range []struct {
		name string
		m    *mkcert
		host string
		want x509.KeyUsage
	}{
		{"RSA", &mkcert{rsa: true}, "localhost", signAndEncipher},
		{"ECDSA", &mkcert{}, "localhost", signOnly},
		{"ML-DSA", &mkcert{mldsa: true}, "localhost", signOnly},
		{"RSA email", &mkcert{rsa: true}, "jane@example.test", signAndEncipher},
		{"ECDSA email", &mkcert{}, "jane@example.test", signAndAgree},
		{"ML-DSA email", &mkcert{mldsa: true}, "jane@example.test", signOnly},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := newTestCA(t, c.m)
			m.certFile = filepath.Join(t.TempDir(), "c.pem")
			m.keyFile = filepath.Join(t.TempDir(), "k.pem")
			captureLog(t, func() { m.makeCert([]string{c.host}) })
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
	t.Run("ECDSA CSR email", func(t *testing.T) {
		m := newTestCA(t, &mkcert{})
		cert, _ := signCSR(t, m, &x509.CertificateRequest{EmailAddresses: []string{"jane@example.test"}})
		if cert.KeyUsage != signAndAgree {
			t.Errorf("key usage = %b, want %b", cert.KeyUsage, signAndAgree)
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
	for name, tpl := range map[string]*x509.CertificateRequest{
		"email address":     {Subject: pkix.Name{CommonName: "jane@example.test"}},
		"requested address": {EmailAddresses: []string{"jane@example.test"}},
	} {
		t.Run(name, func(t *testing.T) {
			cert, _ := signCSR(t, m, tpl)
			if len(cert.DNSNames) != 0 || !slices.Equal(cert.EmailAddresses, []string{"jane@example.test"}) {
				t.Errorf("DNS names = %q, emails = %q, want only the email", cert.DNSNames, cert.EmailAddresses)
			}
			if !slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageEmailProtection) {
				t.Errorf("extended key usage = %v, which does not allow email", cert.ExtKeyUsage)
			}
		})
	}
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
	t.Run("a URL with a forbidden character", func(t *testing.T) {
		cert, out := signCSR(t, m, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "https://a.test/?q=a|b"}})
		if len(cert.URIs) != 0 || !strings.Contains(out, "not allowed in a URL") {
			t.Errorf("URIs = %v, want none and the reason, output %q", cert.URIs, out)
		}
	})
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

// runMkcert starts this test binary again with mainEnv set, and TestMain then
// becomes mkcert instead of running tests.
const mainEnv = "MKCERT_TEST_RUN_MAIN"

// keytoolEnv makes this test binary a keytool that always succeeds. Its value is
// the file that gets the arguments, one per line.
const keytoolEnv = "MKCERT_TEST_RUN_KEYTOOL"

// keytoolAbsentEnv makes that keytool answer that the store has no such alias.
const keytoolAbsentEnv = "MKCERT_TEST_KEYTOOL_ABSENT"

// certutilEnv makes this test binary a certutil: see fakeCertutil.
const certutilEnv = "MKCERT_TEST_RUN_CERTUTIL"

// nssEnv is the list of the only browser profiles that mkcert then has. Its
// certutil is this test binary, so certutilEnv has to be set as well.
const nssEnv = "MKCERT_TEST_NSS_PROFILES"

func TestMain(m *testing.M) {
	if strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe") == "keytool" {
		os.Exit(fakeKeytool(os.Args[1:]))
	}
	if os.Getenv(certutilEnv) != "" && len(os.Args) > 2 && os.Args[2] == "-d" {
		os.Exit(fakeCertutil(os.Args[1:]))
	}
	if path := os.Getenv(keytoolEnv); path != "" {
		if err := os.WriteFile(path, []byte(strings.Join(os.Args[1:], "\n")+"\n"), 0600); err != nil {
			log.Fatalln(err)
		}
		if os.Getenv(keytoolAbsentEnv) != "" {
			fmt.Println("keytool error: java.lang.Exception: Alias <the CA> does not exist")
			os.Exit(1)
		}
		os.Exit(0)
	}
	if os.Getenv(mainEnv) != "" {
		uninstallSystem = func(*mkcert) bool { return true } // never the real store
		if profiles := os.Getenv(nssEnv); profiles != "" {
			nssDBs, firefoxPaths, FirefoxProfiles = nil, nil, filepath.SplitList(profiles)
			hasCertutil, certutilPath = true, os.Args[0]
		}
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// runMkcert runs mkcert's main with args in its own process, since main exits
// on an error. It works in a temporary directory and touches no trust store.
func runMkcert(t *testing.T, caRoot string, args ...string) (output string, exitCode int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], args...)
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), mainEnv+"=1", "TRUST_STORES=none", "CAROOT="+caRoot)
	out, err := cmd.CombinedOutput()
	if cmd.ProcessState == nil {
		t.Fatalf("mkcert did not start: %v", err)
	}
	return string(out), cmd.ProcessState.ExitCode()
}

// -csr makes no key and no .p12 file, so a path for one was silently ignored.
func TestCSRRefusesKeyAndP12Paths(t *testing.T) {
	for _, name := range []string{"-key-file", "-p12-file"} {
		caRoot := t.TempDir()
		out, code := runMkcert(t, caRoot, "-csr", "in.csr", name, "out")
		if code != 1 || !strings.Contains(out, "can only combine -csr with") {
			t.Errorf("%s: exit code %d, output %q", name, code, out)
		}
		if pathExists(filepath.Join(caRoot, rootName)) {
			t.Errorf("%s: a CA was created anyway", name)
		}
	}
}

func TestLoadCAKeepsAnOrphanedKey(t *testing.T) {
	caRoot := t.TempDir()
	keyPath := filepath.Join(caRoot, rootKeyName)
	if err := os.WriteFile(keyPath, []byte("sentinel"), 0600); err != nil {
		t.Fatal(err)
	}
	out, code := runMkcert(t, caRoot, "localhost")
	if code != 1 || !strings.Contains(out, "restore the certificate") {
		t.Errorf("exit code %d, output %q", code, out)
	}
	if key, err := os.ReadFile(keyPath); err != nil || string(key) != "sentinel" {
		t.Errorf("the key was changed: %q, %v", key, err)
	}
}

// SSL_CERT_FILE names the roots on Linux. On Windows and macOS mkcert has to go
// on asking the system store, where it installs the CA: see checkPlatform.
func TestSSLCertFileReplacesTheSystemStoreOnlyOnUnix(t *testing.T) {
	caRoot := t.TempDir()
	if out, code := runMkcert(t, caRoot, "localhost"); code != 0 {
		t.Fatalf("exit code %d, output %q", code, out)
	}
	cmd := exec.Command(os.Args[0], "localhost") // a plain run only reads the store
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), mainEnv+"=1", "TRUST_STORES=system", "CAROOT="+caRoot,
		"SSL_CERT_FILE="+filepath.Join(caRoot, rootName))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	want := runtime.GOOS == "windows" || runtime.GOOS == "darwin"
	if got := strings.Contains(string(out), "not installed in the system trust store"); got != want {
		t.Errorf("reported as not installed = %v, want %v: %s", got, want, out)
	}
}

// Both ways of issuing a certificate have to apply the cap.
func TestIssuedCertificatesStopAtTheCA(t *testing.T) {
	m := newTestCA(t, &mkcert{days: 5000}) // past the end of any CA
	m.certFile = filepath.Join(t.TempDir(), "c.pem")
	m.keyFile = filepath.Join(t.TempDir(), "k.pem")
	captureLog(t, func() { m.makeCert([]string{"localhost"}) })
	if got := readCert(t, m.certFile).NotAfter; !got.Equal(m.caCert.NotAfter) {
		t.Errorf("the certificate ends on %v, the CA on %v", got, m.caCert.NotAfter)
	}
	cert, _ := signCSR(t, m, &x509.CertificateRequest{DNSNames: []string{"localhost"}})
	if !cert.NotAfter.Equal(m.caCert.NotAfter) {
		t.Errorf("the certificate from a CSR ends on %v, the CA on %v", cert.NotAfter, m.caCert.NotAfter)
	}
}

// A Firefox that is not in one of firefoxPaths was never noticed, so -install
// skipped its profiles without a word. With no certutil, every path that finds
// the profile only prints a message naming the browsers, and changes nothing.
func TestAFirefoxProfileAloneIsNoticed(t *testing.T) {
	dbs, paths, profiles, browsers := nssDBs, firefoxPaths, FirefoxProfiles, NSSBrowsers
	certutil, help, uses := hasCertutil, CertutilInstallHelp, nssUsesSystemStore
	defer func() {
		nssDBs, firefoxPaths, FirefoxProfiles, NSSBrowsers = dbs, paths, profiles, browsers
		hasCertutil, CertutilInstallHelp, nssUsesSystemStore = certutil, help, uses
	}()
	nssUsesSystemStore = false // the certutil path, on Windows too

	dir := t.TempDir()
	nssDBs, firefoxPaths, FirefoxProfiles = nil, nil, []string{filepath.Join(dir, "*")}
	hasCertutil, CertutilInstallHelp = false, "get certutil"
	NSSBrowsers = "the browsers under test" // "Firefox" alone is also in the temporary paths
	t.Setenv("TRUST_STORES", "nss")
	t.Setenv("CAROOT", t.TempDir())
	out := t.TempDir()
	m := &mkcert{certFile: filepath.Join(out, "c.pem"), keyFile: filepath.Join(out, "k.pem")}

	check := func(want bool) {
		t.Helper()
		for name, f := range map[string]func(){
			"a plain run": func() { m.Run([]string{"a.test"}) }, "-install": m.install, "-uninstall": m.uninstall,
		} {
			if out := captureLog(t, f); strings.Contains(out, NSSBrowsers) != want {
				t.Errorf("%s: noticed = %v, want %v: %q", name, !want, want, out)
			}
		}
	}

	profile := filepath.Join(dir, "abc.default")
	if err := os.Mkdir(profile, 0700); err != nil {
		t.Fatal(err)
	}
	check(false) // a profile without a certificate store
	if err := os.WriteFile(filepath.Join(profile, "cert9.db"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	check(true)
}

// Firefox 120 and later uses the Windows store, unless that is turned off. So
// -install must not call it unsupported, must name those conditions, and must
// say so when TRUST_STORES keeps the CA out of that store. It must not say that
// Firefox trusts the CA: it does not accept an ML-DSA one.
func TestInstallKnowsFirefoxUsesTheWindowsStore(t *testing.T) {
	if want := runtime.GOOS == "windows"; nssUsesSystemStore != want {
		t.Errorf("nssUsesSystemStore = %v on %s", nssUsesSystemStore, runtime.GOOS)
	}
	uses, dbs, help := nssUsesSystemStore, nssDBs, CertutilInstallHelp
	defer func() { nssUsesSystemStore, nssDBs, CertutilInstallHelp = uses, dbs, help }()
	nssUsesSystemStore, nssDBs, CertutilInstallHelp = true, []string{t.TempDir()}, ""

	const uses120 = "Firefox 120 and later also uses the system trust store, unless its settings or a policy turn that off."
	const byDefault, leftOut = "Firefox 120 and later uses the system trust store on your platform by default", `Add "system" to TRUST_STORES`
	for stores, c := range map[string]struct{ want, not string }{
		"nss":        {byDefault, uses120},
		"system,nss": {uses120, leftOut},
	} {
		t.Setenv("TRUST_STORES", stores)
		// ignoreCheckFailure makes install take the system store as done, so it
		// changes nothing here.
		out := captureLog(t, (&mkcert{ignoreCheckFailure: true}).install)
		if !strings.Contains(out, c.want) || strings.Contains(out, c.not) || strings.Contains(out, "not available") || strings.Contains(out, "trusts the CA") {
			t.Errorf("%s: %q", stores, out)
		}
		if stores == "nss" && !strings.Contains(out, leftOut) {
			t.Errorf("%s: no word of the missing store: %q", stores, out)
		}
	}
}
