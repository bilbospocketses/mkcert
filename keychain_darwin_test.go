// Copyright 2026 The mkcert Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A .p12 file is what people import into Keychain, so the encryption mkcert
// uses has to be one macOS can read. The keychain is a scratch file.
func TestP12ImportsIntoAKeychain(t *testing.T) {
	for name, m := range map[string]*mkcert{"ECDSA": {}, "RSA": {rsa: true}} {
		t.Run(name, func(t *testing.T) {
			m := newTestCA(t, m)
			dir := t.TempDir()
			m.pkcs12, m.p12File = true, filepath.Join(dir, "c.p12")
			captureLog(t, func() { m.makeCert([]string{"keychain.test"}) })

			keychain := filepath.Join(dir, "scratch.keychain-db")
			security := func(args ...string) string {
				out, err := exec.Command("security", args...).CombinedOutput()
				if err != nil {
					t.Fatalf("security %s: %v\n%s", args[0], err, out)
				}
				return string(out)
			}
			security("create-keychain", "-p", "scratch", keychain)
			defer security("delete-keychain", keychain)
			security("import", m.p12File, "-k", keychain, "-f", "pkcs12", "-P", "changeit")
			if out := security("find-certificate", "-a", keychain); !strings.Contains(out, "keychain.test") {
				t.Errorf("the certificate is not in the keychain:\n%s", out)
			}
		})
	}
}
