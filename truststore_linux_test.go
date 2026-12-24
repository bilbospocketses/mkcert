// Copyright 2018 The mkcert Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Firefox and Chrome moved their per-user stores to the XDG directories. A
// store mkcert does not look in is one -install silently never reaches.
func TestXDGBrowserStoresAreSearched(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	home := os.Getenv("HOME")
	if got, want := xdgDir("XDG_CONFIG_HOME", ".config"), filepath.Join(home, ".config"); got != want {
		t.Errorf("default config dir = %q, want %q", got, want)
	}
	t.Setenv("XDG_CONFIG_HOME", "/elsewhere")
	if got := xdgDir("XDG_CONFIG_HOME", ".config"); got != "/elsewhere" {
		t.Errorf("XDG_CONFIG_HOME ignored: %q", got)
	}
	if !slices.ContainsFunc(FirefoxProfiles, func(p string) bool {
		return filepath.Base(filepath.Dir(filepath.Dir(p))) == "mozilla"
	}) {
		t.Errorf("no XDG Firefox profile directory in %q", FirefoxProfiles)
	}
	if !slices.ContainsFunc(nssDBs, func(p string) bool {
		return filepath.Base(p) == "nssdb" && filepath.Base(filepath.Dir(p)) == "pki"
	}) {
		t.Errorf("no XDG NSS store in %q", nssDBs)
	}
}
