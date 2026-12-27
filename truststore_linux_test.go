// Copyright 2018 The mkcert Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Firefox and Chrome moved their per-user stores to the XDG directories. A
// store mkcert does not look in is one -install silently never reaches.
func TestXDGBrowserStoresAreSearched(t *testing.T) {
	// The lists were built from this same environment when the process started.
	if want := filepath.Join(xdgDir("XDG_DATA_HOME", ".local/share"), "pki/nssdb"); !slices.Contains(nssDBs, want) {
		t.Errorf("%q is not in %q", want, nssDBs)
	}
	if want := xdgDir("XDG_CONFIG_HOME", ".config") + "/mozilla/firefox/*"; !slices.Contains(FirefoxProfiles, want) {
		t.Errorf("%q is not in %q", want, FirefoxProfiles)
	}

	for _, env := range []string{"XDG_CONFIG_HOME", "XDG_DATA_HOME"} {
		byDefault := filepath.Join(os.Getenv("HOME"), "fallback")
		for value, want := range map[string]string{"": byDefault, "/elsewhere": "/elsewhere", "relative": byDefault} {
			t.Setenv(env, value)
			if got := xdgDir(env, "fallback"); got != want {
				t.Errorf("%s=%q gives %q, want %q", env, value, got, want)
			}
		}
	}
}

// On a Linux whose system store mkcert does not know, -install says so and
// -uninstall said nothing.
func TestUninstallOnAnUnsupportedLinuxSaysSo(t *testing.T) {
	command := SystemTrustCommand
	defer func() { SystemTrustCommand = command }()
	SystemTrustCommand = nil
	m := newTestCA(t, &mkcert{})
	for stores, want := range map[string]int{"system": 1, "none": 0} {
		t.Setenv("TRUST_STORES", stores)
		out := captureLog(t, m.uninstall)
		if got := strings.Count(out, "Warning: the system store is not yet supported on this Linux"); got != want {
			t.Errorf("%s: warned %d times, want %d: %q", stores, got, want, out)
		}
		if strings.Contains(out, "now uninstalled") {
			t.Errorf("%s: %q", stores, out)
		}
	}
}

// On a system with dnf and no yum command, mkcert said that the browsers are
// not supported instead of naming the package with certutil.
func TestCertutilHintKnowsDnf(t *testing.T) {
	bin, home := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "dnf"), []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".pki", "nssdb"), 0700); err != nil {
		t.Fatal(err)
	}
	// The PATH holds no certutil, so -install can only print the hint.
	cmd := exec.Command(os.Args[0], "-install")
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), mainEnv+"=1", "TRUST_STORES=nss", "CAROOT="+t.TempDir(), "HOME="+home, "PATH="+bin)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), `"dnf install nss-tools"`) {
		t.Errorf("%v: %s", err, out)
	}
}
