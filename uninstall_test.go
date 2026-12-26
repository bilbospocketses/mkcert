// Copyright 2018 The mkcert Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// -install returned as soon as the CA was installed, so together with -csr it
// ended well and made no certificate.
func TestInstallWithCSRSignsTheCSR(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"a.test"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	caRoot, dir := t.TempDir(), t.TempDir()
	csrPath, certFile := filepath.Join(dir, "in.csr"), filepath.Join(dir, "out.pem")
	block := &pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}
	if err := os.WriteFile(csrPath, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}

	out, code := runMkcert(t, caRoot, "-install", "-csr", csrPath, "-cert-file", certFile)
	if code != 0 || !pathExists(certFile) {
		t.Fatalf("exit code %d, certificate made = %v, output %q", code, pathExists(certFile), out)
	}
	cert := readCert(t, certFile)
	if err := cert.CheckSignatureFrom(readCert(t, filepath.Join(caRoot, rootName))); err != nil {
		t.Errorf("the CA did not sign the certificate: %v", err)
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		t.Error("the certificate is not for the key of the CSR")
	}
}

// -install alone still ends after installing, without the usage text.
func TestInstallAloneOnlyInstalls(t *testing.T) {
	out, code := runMkcert(t, t.TempDir(), "-install")
	if code != 0 || strings.Contains(out, "Usage of mkcert") {
		t.Errorf("exit code %d, output %q", code, out)
	}
}

// These flags never sign anything, and used to drop the CSR without a word.
func TestCSRRefusesFlagsThatSignNothing(t *testing.T) {
	for _, name := range []string{"-uninstall", "-CAROOT", "-version"} {
		caRoot := t.TempDir()
		out, code := runMkcert(t, caRoot, name, "-csr", "in.csr")
		if code != 1 || !strings.Contains(out, "can only combine -csr with") {
			t.Errorf("%s: exit code %d, output %q", name, code, out)
		}
		if pathExists(filepath.Join(caRoot, rootName)) {
			t.Errorf("%s: a CA was created anyway", name)
		}
	}
}

// -uninstall used to create a CA where it found none, and then to uninstall
// that one. With a mistyped CAROOT the real CA stayed trusted.
func TestUninstallWithoutACAMakesNothing(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	for name, caRoot := range map[string]string{"empty folder": t.TempDir(), "no folder": missing} {
		out, code := runMkcert(t, caRoot, "-uninstall")
		if code != 1 || !strings.Contains(out, "ERROR: ") || !strings.Contains(out, "in "+caRoot) {
			t.Errorf("%s: exit code %d, output %q", name, code, out)
		}
		if files, _ := filepath.Glob(filepath.Join(caRoot, "*")); len(files) != 0 {
			t.Errorf("%s: -uninstall made %q", name, files)
		}
	}
	if pathExists(missing) {
		t.Error("-uninstall made the CAROOT")
	}
}

func TestUninstallKeepsTheCA(t *testing.T) {
	m := newTestCA(t, &mkcert{})
	out, code := runMkcert(t, m.CAROOT, "-uninstall")
	if code != 0 {
		t.Errorf("exit code %d, output %q", code, out)
	}
	for _, name := range []string{rootName, rootKeyName} {
		if !pathExists(filepath.Join(m.CAROOT, name)) {
			t.Errorf("%s is gone", name)
		}
	}
}

// -uninstall said that the browsers' stores were done even where it had found
// none to look in.
func TestUninstallNamesOnlyTheNSSStoresItLookedIn(t *testing.T) {
	dbs, paths, profiles, browsers := nssDBs, firefoxPaths, FirefoxProfiles, NSSBrowsers
	certutil, path := hasCertutil, certutilPath
	defer func() {
		nssDBs, firefoxPaths, FirefoxProfiles, NSSBrowsers = dbs, paths, profiles, browsers
		hasCertutil, certutilPath = certutil, path
	}()
	t.Setenv("TRUST_STORES", "nss")
	NSSBrowsers = "test browser"
	// A certutil that does not start: the CA counts as absent from the profile.
	hasCertutil, certutilPath = true, filepath.Join(t.TempDir(), "certutil")
	m := newTestCA(t, &mkcert{})

	browser, profile := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(profile, "cert9.db"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name     string
		browsers []string
		profiles []string
		want     bool
	}{
		{"no browser", nil, nil, false},
		{"a browser without a profile", []string{browser}, nil, false},
		{"a profile", nil, []string{profile}, true},
	} {
		nssDBs, firefoxPaths, FirefoxProfiles = nil, c.browsers, c.profiles
		out := captureLog(t, m.uninstall)
		if got := strings.Contains(out, "now uninstalled from the test browser trust store(s)"); got != c.want {
			t.Errorf("%s: reported = %v, want %v: %q", c.name, got, c.want, out)
		}
	}
}

// setUpKeytool makes this test binary the keytool. It answers every call with
// success and only writes its arguments to the file argsFile: see TestMain.
func setUpKeytool(t *testing.T, cacerts string) (argsFile string) {
	t.Helper()
	java, keytool, path, store, run := hasJava, hasKeytool, keytoolPath, cacertsPath, runKeytool
	t.Cleanup(func() {
		hasJava, hasKeytool, keytoolPath, cacertsPath, runKeytool = java, keytool, path, store, run
	})
	hasJava, hasKeytool, keytoolPath, cacertsPath = true, true, os.Args[0], cacerts
	runKeytool = func(...string) ([]byte, error) { return nil, nil } // the CA is not listed
	t.Setenv("TRUST_STORES", "java")
	argsFile = filepath.Join(t.TempDir(), "keytool-args")
	t.Setenv(keytoolEnv, argsFile)
	return argsFile
}

func TestUninstallReportsJava(t *testing.T) {
	argsFile := setUpKeytool(t, "cacerts")
	m := newTestCA(t, &mkcert{})
	if out := captureLog(t, m.uninstall); !strings.Contains(out, "now uninstalled from Java's trust store") {
		t.Errorf("no word of the Java store: %q", out)
	}
	args, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("keytool was not called: %v", err)
	}
	if want := "-delete\n-alias\n" + m.caUniqueName() + "\n"; !strings.HasPrefix(string(args), want) {
		t.Errorf("keytool was called with %q, want it to start with %q", args, want)
	}
}

// With a keytool and no cacerts under JAVA_HOME, -install and -uninstall ran
// keytool on an empty path, and -install ended with its error.
func TestJavaWithoutCacertsIsSkipped(t *testing.T) {
	setUpKeytool(t, "")
	m := newTestCA(t, &mkcert{})
	for name, f := range map[string]func(){"-install": m.install, "-uninstall": m.uninstall} {
		out := captureLog(t, f)
		if !strings.Contains(out, `no "cacerts" file`) || strings.Contains(out, "is now") {
			t.Errorf("%s: %q", name, out)
		}
	}
}

// The warning starts at 825 days, which does not exceed 825.
func TestAppleLimitWarningIsTrueAtTheLimit(t *testing.T) {
	out, code := runMkcert(t, t.TempDir(), "-days", "825", "a.test")
	if code != 0 || !strings.Contains(out, "825 days reaches or exceeds the 825-day limit") {
		t.Errorf("exit code %d, output %q", code, out)
	}
}
