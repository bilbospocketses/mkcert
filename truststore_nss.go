// Copyright 2018 The mkcert Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"bytes"
	"errors"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// nssUsesSystemStore reports that the browsers here are reached through the
// system store alone. By default, Firefox 120 and later trusts the CAs that were
// added to the Windows store, the current user's included, and mkcert has no
// certutil there to reach Firefox's own store with.
var nssUsesSystemStore = runtime.GOOS == "windows"

// systemStoreNote is what -install says about such browsers. It does not say
// that Firefox trusts this CA: mkcert checks neither its version nor its
// settings, and Firefox does not accept an ML-DSA CA.
func systemStoreNote() string {
	if storeEnabled("system") {
		return "Firefox 120 and later also uses the system trust store, unless its settings or a policy turn that off. Restart Firefox if it is running. 🦊"
	}
	return `Note: Firefox 120 and later uses the system trust store on your platform by default. Add "system" to TRUST_STORES to install the CA there. ℹ️`
}

var (
	hasCertutil  bool
	certutilPath string
	nssDBs       = []string{
		filepath.Join(os.Getenv("HOME"), ".pki/nssdb"),
		filepath.Join(xdgDir("XDG_DATA_HOME", ".local/share"), "pki/nssdb"),  // Chrome, when it exists
		filepath.Join(os.Getenv("HOME"), "snap/chromium/current/.pki/nssdb"), // Snapcraft
		"/etc/pki/nssdb", // CentOS 7
	}
	firefoxPaths = []string{
		"/usr/bin/firefox",
		"/usr/bin/firefox-nightly",
		"/usr/bin/firefox-developer-edition",
		"/snap/firefox",
		"/Applications/Firefox.app",
		"/Applications/FirefoxDeveloperEdition.app",
		"/Applications/Firefox Developer Edition.app",
		"/Applications/Firefox Nightly.app",
		"C:\\Program Files\\Mozilla Firefox",
	}
)

// xdgDir returns an XDG base directory: the variable if it holds an absolute
// path, else the default the specification gives, under HOME. The
// specification says to ignore a relative path.
func xdgDir(env, fallback string) string {
	if dir := os.Getenv(env); filepath.IsAbs(dir) {
		return dir
	}
	return filepath.Join(os.Getenv("HOME"), fallback)
}

// nssAvailable reports whether there is an NSS store to manage, or a browser
// that would create one. A Firefox installed anywhere else, such as under /opt,
// still has its profiles where forEachNSSProfile looks.
func nssAvailable() bool {
	if slices.ContainsFunc(nssDBs, pathExists) || slices.ContainsFunc(firefoxPaths, pathExists) {
		return true
	}
	return (&mkcert{}).forEachNSSProfile(func(string) {}) > 0
}

func init() {
	switch runtime.GOOS {
	case "darwin":
		switch {
		case binaryExists("certutil"):
			certutilPath, _ = exec.LookPath("certutil")
			hasCertutil = true
		case binaryExists("/usr/local/opt/nss/bin/certutil"):
			// Check the default Homebrew path, to save executing Ruby. #135
			certutilPath = "/usr/local/opt/nss/bin/certutil"
			hasCertutil = true
		default:
			out, err := exec.Command("brew", "--prefix", "nss").Output()
			if err == nil {
				certutilPath = filepath.Join(strings.TrimSpace(string(out)), "bin", "certutil")
				hasCertutil = pathExists(certutilPath)
			}
		}

	case "linux":
		if hasCertutil = binaryExists("certutil"); hasCertutil {
			certutilPath, _ = exec.LookPath("certutil")
		}
	}
}

func (m *mkcert) checkNSS() bool {
	if !hasCertutil {
		return false
	}
	success := true
	if m.forEachNSSProfile(func(profile string) {
		err := exec.Command(certutilPath, "-V", "-d", profile, "-u", "L", "-n", m.caUniqueName()).Run()
		if err != nil {
			success = false
		}
	}) == 0 {
		success = false
	}
	return success
}

func (m *mkcert) installNSS() bool {
	if m.forEachNSSProfile(func(profile string) {
		cmd := exec.Command(certutilPath, "-A", "-d", profile, "-t", "C,,", "-n", m.caUniqueName(), "-i", filepath.Join(m.CAROOT, rootName))
		out, err := execCertutil(cmd)
		fatalIfCmdErr(err, "certutil -A -d "+profile, out)
	}) == 0 {
		log.Printf("ERROR: no %s security databases found", NSSBrowsers)
		return false
	}
	if !m.checkNSS() {
		log.Printf("Installing in %s failed. Please report the issue with details about your environment at https://github.com/bilbospocketses/mkcert/issues/new 👎", NSSBrowsers)
		log.Printf("Note that if you never started %s, you need to do that at least once.", NSSBrowsers)
		return false
	}
	return true
}

// uninstallNSS returns the number of stores there are, of those it removed the
// CA from, of those it could not look in, and of those it could not remove the
// CA from. It names the stores of the last two.
func (m *mkcert) uninstallNSS() (found, removed, unread, failed int) {
	found = m.forEachNSSProfile(func(profile string) {
		// Not -V, which also fails for a CA that is there and has expired.
		out, err := exec.Command(certutilPath, "-L", "-d", profile, "-n", m.caUniqueName()).CombinedOutput()
		if err != nil && bytes.Contains(out, []byte("Could not find cert")) {
			return
		}
		if err != nil {
			unread++
			log.Printf("Warning: could not look for the CA in %s, so it may still be there: %s ⚠️\n%s", profile, err, out)
			return
		}
		cmd := exec.Command(certutilPath, "-D", "-d", profile, "-n", m.caUniqueName())
		out, err = execCertutil(cmd)
		if err != nil {
			failed++
			log.Printf("Warning: could not remove the CA from %s, so it may still be there: %s ⚠️\n%s", profile, err, out)
			return
		}
		removed++
	})
	_, refused := nssStores()
	for _, profile := range refused {
		log.Printf("Warning: could not look for the CA in %s, so it may still be there: %s ⚠️", profile.path, profile.err)
	}
	return found + len(refused), removed, unread + len(refused), failed
}

// execCertutil will execute a "certutil" command and if needed re-execute
// the command with commandWithSudo to work around file permissions.
func execCertutil(cmd *exec.Cmd) ([]byte, error) {
	out, err := cmd.CombinedOutput()
	if err != nil && bytes.Contains(out, []byte("SEC_ERROR_READ_ONLY")) && runtime.GOOS != "windows" {
		origArgs := cmd.Args[1:]
		cmd = commandWithSudo(cmd.Path)
		cmd.Args = append(cmd.Args, origArgs...)
		out, err = cmd.CombinedOutput()
	}
	return out, err
}

// statFile is a package variable so that tests can refuse a folder on every
// system, and to root as well.
var statFile = os.Stat

func (m *mkcert) forEachNSSProfile(f func(profile string)) (found int) {
	stores, _ := nssStores()
	for _, store := range stores {
		f(store)
	}
	return len(stores)
}

// refusedProfile is a folder that may have an NSS store, but could not be looked
// at.
type refusedProfile struct {
	path string
	err  error
}

// nssStores returns the NSS stores there are, as certutil's -d takes them.
func nssStores() (stores []string, refused []refusedProfile) {
	profiles := slices.Clone(nssDBs)
	for _, ff := range FirefoxProfiles {
		pp, _ := filepath.Glob(ff)
		profiles = append(profiles, pp...)
	}
	for _, profile := range profiles {
		store, err := nssStoreIn(profile)
		if store != "" {
			stores = append(stores, store)
		} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
			refused = append(refused, refusedProfile{profile, err})
		}
	}
	return stores, refused
}

// nssStoreIn returns the store in the folder profile, or else why there is none.
func nssStoreIn(profile string) (store string, err error) {
	if stat, err := statFile(profile); err != nil || !stat.IsDir() {
		return "", err
	}
	_, err9 := statFile(filepath.Join(profile, "cert9.db"))
	if err9 == nil {
		return "sql:" + profile, nil
	}
	_, err8 := statFile(filepath.Join(profile, "cert8.db"))
	if err8 == nil {
		return "dbm:" + profile, nil
	}
	if !errors.Is(err9, fs.ErrNotExist) {
		return "", err9
	}
	return "", err8
}
