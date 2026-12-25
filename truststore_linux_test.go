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
