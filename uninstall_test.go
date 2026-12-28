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
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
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

// RFC 5280 wants a URL as RFC 3986 defines it, which has none of these four
// characters. In a query or a host they used to go into the certificate as they
// were.
func TestURLWithForbiddenCharactersIsRefused(t *testing.T) {
	for _, name := range []string{`https://a.test/?q="b"`, "https://a.test/<", "https://a.test/?q=>", "https://a.test/?q=a|b"} {
		if got, err := normalizeName(name); err == nil || !strings.Contains(err.Error(), "not allowed in a URL") {
			t.Errorf("%s: got %q, error %v", name, got, err)
		}
	}
	for _, name := range []string{"https://a.test/app?id=1", "https://a.test/a%7Cb", "me|x@a.test"} {
		if got, err := normalizeName(name); err != nil || got != name {
			t.Errorf("%s: got %q, error %v", name, got, err)
		}
	}
}

// These flags never sign anything, and used to drop the CSR without a word.
func TestCSRRefusesFlagsThatSignNothing(t *testing.T) {
	for _, name := range []string{"-uninstall", "-CAROOT", "-version", "-licenses"} {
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

// -uninstall used to ignore a name and to uninstall the CA, so that no
// certificate was trusted any more, instead of the one that was meant.
func TestUninstallRefusesNames(t *testing.T) {
	// Without a CA, a refusal that comes too late gives another error first.
	out, code := runMkcert(t, t.TempDir(), "-uninstall", "a.test")
	if code != 1 || !strings.Contains(out, "ERROR: -uninstall takes no names") {
		t.Errorf("exit code %d, output %q", code, out)
	}
}

// Options end at the first name, so one after it could become a name in an
// ordinary certificate, and what it asked for was not done.
func TestOptionAfterANameIsRefused(t *testing.T) {
	for _, args := range [][]string{{"a.test", "b.test", "-rsa"}, {"a.test", "-uninstall"}, {"-install", "a.test", "--days=30"}} {
		caRoot := filepath.Join(t.TempDir(), "missing")
		out, code := runMkcert(t, caRoot, args...)
		if code != 1 || !strings.Contains(out, "options go before the names") {
			t.Errorf("%q: exit code %d, output %q", args, code, out)
		}
		if pathExists(caRoot) {
			t.Errorf("%q: the CAROOT was made anyway", args)
		}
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

// -uninstall said that the browsers' stores were done where it had found none to
// look in, where the CA was not there, and where it had left the CA behind
// because certutil calls it invalid, as it does once the CA has expired.
func TestUninstallSaysWhatItDidInTheNSSStores(t *testing.T) {
	dbs, paths, profiles, browsers := nssDBs, firefoxPaths, FirefoxProfiles, NSSBrowsers
	certutil, path := hasCertutil, certutilPath
	defer func() {
		nssDBs, firefoxPaths, FirefoxProfiles, NSSBrowsers = dbs, paths, profiles, browsers
		hasCertutil, certutilPath = certutil, path
	}()
	t.Setenv("TRUST_STORES", "nss")
	NSSBrowsers = "test browser"
	hasCertutil, certutilPath = true, os.Args[0]
	t.Setenv(certutilEnv, "1")
	m := newTestCA(t, &mkcert{})

	const removed = "The local CA is now uninstalled from the test browser trust store(s)!"
	const partly = "The local CA is now uninstalled from the test browser trust store(s) that could be read."
	const absent = "Note: the local CA was not installed in the test browser trust store(s)."
	const unknown = "Warning: could not look for the CA in "
	for _, c := range []struct {
		name    string
		browser bool
		stores  []string // what each profile's store holds: see fakeCertutil
		want    []string
	}{
		{"no browser", false, nil, nil},
		{"a browser without a profile", true, nil, nil},
		{"a profile without the browser's folder", false, []string{"valid"}, []string{removed}},
		{"the CA", true, []string{"valid"}, []string{removed}},
		{"an expired CA", true, []string{"expired"}, []string{removed}},
		{"a CA with certutil's answer in its name", true, []string{"odd"}, []string{removed}},
		{"no CA", true, []string{"absent"}, []string{absent}},
		{"a store that cannot be read", true, []string{"damaged"}, []string{unknown}},
		{"the CA in one of two", true, []string{"absent", "valid"}, []string{removed}},
		{"the CA beside a damaged store", true, []string{"damaged", "expired"}, []string{unknown, partly}},
		{"no CA beside a damaged store", true, []string{"damaged", "absent"}, []string{unknown}},
	} {
		nssDBs, firefoxPaths, FirefoxProfiles = nil, nil, nil
		if c.browser {
			firefoxPaths = []string{t.TempDir()}
		}
		for _, holds := range c.stores {
			FirefoxProfiles = append(FirefoxProfiles, fakeProfile(t, holds))
		}
		out := captureLog(t, m.uninstall)
		for _, text := range []string{removed, partly, absent, unknown} {
			if got, want := strings.Contains(out, text), slices.Contains(c.want, text); got != want {
				t.Errorf("%s: said %q = %v, want %v: %q", c.name, text, got, want, out)
			}
		}
		for i, profile := range FirefoxProfiles {
			holds, err := os.ReadFile(filepath.Join(profile, "holds"))
			if err != nil {
				t.Fatal(err)
			}
			if string(holds) == "valid" || string(holds) == "expired" || string(holds) == "odd" {
				t.Errorf("%s: store %d still has the CA", c.name, i)
			}
			if named := strings.Contains(out, "sql:"+profile); named != (c.stores[i] == "damaged") {
				t.Errorf("%s: store %d (%s) named = %v: %q", c.name, i, c.stores[i], named, out)
			}
		}
	}

	// A certutil that does not start gives an error and no output.
	certutilPath = filepath.Join(t.TempDir(), "missing")
	out := captureLog(t, m.uninstall)
	if strings.Count(out, unknown) != len(FirefoxProfiles) || strings.Contains(out, absent) || strings.Contains(out, "now uninstalled") {
		t.Errorf("a certutil that does not start: %q", out)
	}
}

// A removal that failed in Java's store or a browser's ended -uninstall there.
// The CA stayed in every store after it, the system's included, without a word.
func TestUninstallGoesOnAfterAFailedRemoval(t *testing.T) {
	java := "The local CA is now uninstalled from Java's trust store!"
	system := "The local CA is now uninstalled from the system trust store(s)!"
	all := "The local CA is now uninstalled from the " + NSSBrowsers + " trust store(s)!"
	partly := "The local CA is now uninstalled from the " + NSSBrowsers + " trust store(s) that could be read."
	some := "The local CA is now uninstalled from some of the " + NSSBrowsers + " trust stores, but not from all."
	const javaFailed = "Warning: could not remove the CA from Java's trust store, so it may still be there: "
	const javaSays = "Keystore file does not exist"
	const nssFailed = "Warning: could not remove the CA from sql:"
	const nssSays = "SEC_ERROR_IO"
	const last = "ERROR: at least one removal failed, so the CA may still be trusted. Look at the warnings above."
	m := newTestCA(t, &mkcert{})
	for _, c := range []struct {
		name  string
		nss   []string // what each profile's store holds: see fakeCertutil
		java  string   // what Java's store holds: see fakeKeytool
		after []string // what each profile's store holds in the end
		want  []string // besides the system store, which is always reached
	}{
		{"nothing fails", []string{"valid"}, "valid", []string{"absent"}, []string{all, java}},
		{"a store that cannot be read", []string{"damaged", "valid"}, "valid", []string{"damaged", "absent"}, []string{partly, java}},
		{"Java", []string{"valid"}, "gone", []string{"absent"}, []string{all, javaFailed, javaSays, last}},
		{"the first browser store", []string{"stuck", "valid"}, "valid", []string{"stuck", "absent"}, []string{nssFailed, nssSays, some, java, last}},
		{"the only browser store", []string{"stuck"}, "valid", []string{"stuck"}, []string{nssFailed, nssSays, java, last}},
		{"one, and one cannot be read", []string{"stuck", "damaged", "valid"}, "valid", []string{"stuck", "damaged", "absent"}, []string{nssFailed, nssSays, some, java, last}},
	} {
		var profiles []string
		for _, holds := range c.nss {
			profiles = append(profiles, fakeProfile(t, holds))
		}
		cmd := exec.Command(os.Args[0], "-uninstall")
		cmd.Env = append(os.Environ(), mainEnv+"=1", certutilEnv+"=1", nssEnv+"="+strings.Join(profiles, string(filepath.ListSeparator)),
			"TRUST_STORES=nss,java,system", "CAROOT="+m.CAROOT, "JAVA_HOME="+fakeJavaHome(t, c.java))
		output, _ := cmd.CombinedOutput()
		out, code := strings.TrimSpace(string(output)), cmd.ProcessState.ExitCode()

		failed := slices.Contains(c.want, last)
		if want := map[bool]int{false: 0, true: 1}[failed]; code != want {
			t.Errorf("%s: exit code %d, want %d: %q", c.name, code, want, out)
		}
		if strings.HasSuffix(out, last) != failed {
			t.Errorf("%s: the last line tells of a failed removal = %v, want %v: %q", c.name, !failed, failed, out)
		}
		if !strings.Contains(out, system) {
			t.Errorf("%s: the system store was not reached: %q", c.name, out)
		}
		if strings.Contains(out, "was not installed") {
			t.Errorf("%s: said that a store never had the CA: %q", c.name, out)
		}
		for _, text := range []string{all, partly, some, java, javaFailed, javaSays, nssFailed, nssSays, last} {
			if got, want := strings.Contains(out, text), slices.Contains(c.want, text); got != want {
				t.Errorf("%s: said %q = %v, want %v: %q", c.name, text, got, want, out)
			}
		}
		for i, profile := range profiles {
			if holds, err := os.ReadFile(filepath.Join(profile, "holds")); err != nil || string(holds) != c.after[i] {
				t.Errorf("%s: store %d holds %q in the end, want %q (%v)", c.name, i, holds, c.after[i], err)
			}
			if named := strings.Contains(out, nssFailed+profile); named != (c.nss[i] == "stuck") {
				t.Errorf("%s: store %d (%s) named as failed = %v: %q", c.name, i, c.nss[i], named, out)
			}
		}
	}
}

// -uninstall passed over a profile that it may not enter, without a word.
func TestUninstallNamesAProfileItMayNotEnter(t *testing.T) {
	dbs, paths, profiles, browsers := nssDBs, firefoxPaths, FirefoxProfiles, NSSBrowsers
	certutil, path, stat := hasCertutil, certutilPath, statFile
	defer func() {
		nssDBs, firefoxPaths, FirefoxProfiles, NSSBrowsers = dbs, paths, profiles, browsers
		hasCertutil, certutilPath, statFile = certutil, path, stat
	}()
	t.Setenv("TRUST_STORES", "nss")
	t.Setenv(certutilEnv, "1")
	NSSBrowsers, firefoxPaths = "test browser", nil
	hasCertutil, certutilPath = true, os.Args[0]
	m := newTestCA(t, &mkcert{})

	const all = "The local CA is now uninstalled from the test browser trust store(s)!"
	const partly = "The local CA is now uninstalled from the test browser trust store(s) that could be read."
	const absent = "Note: the local CA was not installed in the test browser trust store(s)."
	locked, valid, none := fakeProfile(t, "valid"), "valid", "absent"
	for _, c := range []struct {
		name    string
		refused string // the first path that may not be looked at
		beside  string // what another profile's store holds, if there is one
		want    string
	}{
		{"alone", filepath.Join(locked, "cert9.db"), "", ""},
		{"beside one with the CA", filepath.Join(locked, "cert9.db"), valid, partly},
		{"beside one without the CA", filepath.Join(locked, "cert9.db"), none, ""},
		{"below a locked folder", locked, "", ""},
	} {
		statFile = func(name string) (os.FileInfo, error) {
			if strings.HasPrefix(name, c.refused) {
				return nil, &os.PathError{Op: "stat", Path: name, Err: os.ErrPermission}
			}
			return stat(name)
		}
		nssDBs, FirefoxProfiles = nil, []string{locked}
		if c.beside != "" {
			FirefoxProfiles = append(FirefoxProfiles, fakeProfile(t, c.beside))
		} else if nssAvailable() {
			t.Errorf("%s: -install and a plain run now take it for a browser", c.name)
		}
		out := captureLog(t, m.uninstall)
		if want := "Warning: could not look for the CA in " + locked + ", so it may still be there: "; strings.Count(out, want) != 1 || !strings.Contains(out, os.ErrPermission.Error()) {
			t.Errorf("%s: no %q with the reason: %q", c.name, want, out)
		}
		for _, text := range []string{all, partly, absent} {
			if got, want := strings.Contains(out, text), text == c.want; got != want {
				t.Errorf("%s: said %q = %v, want %v: %q", c.name, text, got, want, out)
			}
		}
	}
}

// With no certutil and no package manager that mkcert knows, -uninstall said
// nothing of the browsers' stores.
func TestUninstallWithoutCertutilSaysSo(t *testing.T) {
	dbs, paths, profiles, browsers := nssDBs, firefoxPaths, FirefoxProfiles, NSSBrowsers
	certutil, help, uses := hasCertutil, CertutilInstallHelp, nssUsesSystemStore
	defer func() {
		nssDBs, firefoxPaths, FirefoxProfiles, NSSBrowsers = dbs, paths, profiles, browsers
		hasCertutil, CertutilInstallHelp, nssUsesSystemStore = certutil, help, uses
	}()
	t.Setenv("TRUST_STORES", "nss")
	NSSBrowsers, hasCertutil = "test browser", false
	nssDBs, firefoxPaths, FirefoxProfiles = []string{fakeProfile(t, "valid")}, nil, nil

	const warning = `Warning: "certutil" is not available, so the CA can't be automatically uninstalled from test browser`
	const hint = `You can install "certutil" with "get certutil"`
	for _, c := range []struct {
		name          string
		help          string
		system        bool // the browsers use the system store, as on Windows
		warning, hint bool
	}{
		{"a known package manager", "get certutil", false, true, true},
		{"no known package manager", "", false, true, false},
		{"Windows", "", true, false, false},
	} {
		CertutilInstallHelp, nssUsesSystemStore = c.help, c.system
		out := captureLog(t, (&mkcert{}).uninstall)
		if strings.Contains(out, warning) != c.warning || strings.Contains(out, hint) != c.hint || strings.Contains(out, "You can install") != c.hint {
			t.Errorf("%s: %q", c.name, out)
		}
	}
}

// fakeProfile makes a browser profile for fakeCertutil.
func fakeProfile(t *testing.T, holds string) string {
	t.Helper()
	profile := t.TempDir()
	for file, content := range map[string]string{"cert9.db": "", "holds": holds} {
		if err := os.WriteFile(filepath.Join(profile, file), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return profile
}

// fakeCertutil answers as certutil does for a store whose folder has a file
// "holds" that says what is in it: a "valid" CA, an "expired" one, none
// ("absent"), one with an "odd" name, one that cannot be removed ("stuck"), or
// nothing that can be read ("damaged").
func fakeCertutil(args []string) (exitCode int) {
	i := slices.Index(args, "-d")
	file := filepath.Join(strings.TrimPrefix(args[i+1], "sql:"), "holds")
	holds, err := os.ReadFile(file)
	if err != nil {
		log.Fatalln(err)
	}
	switch op := args[0]; {
	case string(holds) == "damaged":
		fmt.Fprintln(os.Stderr, "certutil: function failed: SEC_ERROR_BAD_DATABASE: security library: bad database.")
	case string(holds) == "stuck" && op == "-D":
		fmt.Fprintln(os.Stderr, "certutil: could not delete the CA: SEC_ERROR_IO: An I/O error occurred.")
	case string(holds) == "absent" && op == "-L":
		fmt.Fprintln(os.Stderr, "certutil: Could not find cert: the CA\n: PR_FILE_NOT_FOUND_ERROR: File not found")
	case string(holds) == "absent":
		fmt.Fprintln(os.Stderr, `certutil: could not find certificate named "the CA": PR_FILE_NOT_FOUND_ERROR: File not found`)
	case string(holds) == "expired" && op == "-V":
		fmt.Println("certutil: certificate is invalid: Peer's Certificate has expired.")
	default:
		if string(holds) == "odd" && op == "-L" {
			fmt.Println(`Subject: "CN=certutil: Could not find cert: me"`)
		}
		if op == "-D" {
			if err := os.WriteFile(file, []byte("absent"), 0600); err != nil {
				log.Fatalln(err)
			}
		}
		return 0
	}
	return 255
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

// -uninstall said that the CA was now uninstalled also where Java never had it.
func TestUninstallSaysThatJavaDidNotHaveTheCA(t *testing.T) {
	setUpKeytool(t, "cacerts")
	t.Setenv(keytoolAbsentEnv, "1")
	m := newTestCA(t, &mkcert{})
	out := captureLog(t, m.uninstall)
	if !strings.Contains(out, "Note: the local CA was not installed in Java's trust store.") || strings.Contains(out, "now uninstalled") {
		t.Errorf("%q", out)
	}
}

// keytool answers in the language of the system, and -uninstall took its answer
// in any but English for an error. It ended there, and the CA stayed in the
// system store, which comes after Java's.
func TestUninstallUnderstandsKeytool(t *testing.T) {
	const removed = "now uninstalled from Java's trust store"
	const absent = "Note: the local CA was not installed in Java's trust store."
	m := newTestCA(t, &mkcert{})
	for _, c := range []struct {
		holds string // what the store holds: see fakeKeytool
		code  int
		want  string
	}{
		{"valid", 0, removed},
		{"absent", 0, absent},
		{"gone", 1, "Keystore file does not exist"},
	} {
		cmd := exec.Command(os.Args[0], "-uninstall")
		cmd.Env = append(os.Environ(), mainEnv+"=1", "TRUST_STORES=java", "CAROOT="+m.CAROOT, "JAVA_HOME="+fakeJavaHome(t, c.holds))
		out, _ := cmd.CombinedOutput()
		if code := cmd.ProcessState.ExitCode(); code != c.code {
			t.Errorf("%s: exit code %d, want %d: %q", c.holds, code, c.code, out)
		}
		for _, text := range []string{removed, absent, "Keystore file does not exist"} {
			if got, want := strings.Contains(string(out), text), text == c.want; got != want {
				t.Errorf("%s: said %q = %v, want %v: %q", c.holds, text, got, want, out)
			}
		}
	}
}

// fakeJavaHome makes a JAVA_HOME whose keytool is this test binary, which knows
// itself by that name: see TestMain and fakeKeytool.
func fakeJavaHome(t *testing.T, holds string) string {
	t.Helper()
	self, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	home, keytool := t.TempDir(), "keytool"
	if runtime.GOOS == "windows" {
		keytool += ".exe"
	}
	for path, content := range map[string][]byte{
		filepath.Join(home, "bin", keytool):               self,
		filepath.Join(home, "lib", "security", "cacerts"): []byte(holds),
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, content, 0700); err != nil {
			t.Fatal(err)
		}
	}
	return home
}

// fakeKeytool answers "keytool -delete" as a German Java does for a cacerts file
// that says what is in it: a "valid" CA, none ("absent"), or that the file is
// not there any more ("gone"). Its answer for a CA that it removes holds the
// words for one that is not there.
func fakeKeytool(args []string) (exitCode int) {
	english := slices.Contains(args, "-J-Duser.language=en")
	holds, err := os.ReadFile(args[slices.Index(args, "-keystore")+1])
	if err != nil {
		log.Fatalln(err)
	}
	switch {
	case string(holds) == "valid":
		fmt.Println("Alias <another CA> does not exist")
		return 0
	case string(holds) == "gone":
		fmt.Println("keytool error: java.lang.Exception: Keystore file does not exist: cacerts")
	case english:
		fmt.Println("keytool error: java.lang.Exception: Alias <the CA> does not exist")
	default:
		fmt.Println("keytool-Fehler: java.lang.Exception: Alias <the CA> ist nicht vorhanden")
	}
	return 1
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

// A plain run said that the state of Java's store was unknown, and then that the
// CA was not installed there.
func TestUnreadableJavaStoreIsNotCalledEmpty(t *testing.T) {
	const unknown = "so its state is unknown"
	const absent, hint = "not installed in the Java trust store", `Run "mkcert -install"`
	setUpKeytool(t, "cacerts")
	t.Setenv("CAROOT", t.TempDir())
	dir := t.TempDir()
	m := &mkcert{certFile: filepath.Join(dir, "c.pem"), keyFile: filepath.Join(dir, "k.pem")}
	for _, c := range []struct {
		name string
		err  error
		want []string
	}{
		{"a store without the CA", nil, []string{absent, hint}},
		{"a store that cannot be read", &exitError{"exit status 1"}, []string{unknown}},
	} {
		runKeytool = func(...string) ([]byte, error) { return nil, c.err }
		out := captureLog(t, func() { m.Run([]string{"a.test"}) })
		for _, text := range []string{unknown, absent, hint} {
			if got, want := strings.Contains(out, text), slices.Contains(c.want, text); got != want {
				t.Errorf("%s: said %q = %v, want %v: %q", c.name, text, got, want, out)
			}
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
