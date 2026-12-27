// Copyright 2018 The mkcert Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"hash"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

var (
	hasJava    bool
	hasKeytool bool

	javaHome    string
	cacertsPath string
	keytoolPath string
	storePass   string = "changeit"
)

func init() {
	if runtime.GOOS == "windows" {
		keytoolPath = filepath.Join("bin", "keytool.exe")
	} else {
		keytoolPath = filepath.Join("bin", "keytool")
	}

	if v := os.Getenv("JAVA_HOME"); v != "" {
		hasJava = true
		javaHome = v

		if pathExists(filepath.Join(v, keytoolPath)) {
			hasKeytool = true
			keytoolPath = filepath.Join(v, keytoolPath)
		}

		if pathExists(filepath.Join(v, "lib", "security", "cacerts")) {
			cacertsPath = filepath.Join(v, "lib", "security", "cacerts")
		}

		if pathExists(filepath.Join(v, "jre", "lib", "security", "cacerts")) {
			cacertsPath = filepath.Join(v, "jre", "lib", "security", "cacerts")
		}
	}
}

// runKeytool invokes keytool and returns its combined output. It is a package
// variable so tests can substitute a failing keytool without a JDK present.
var runKeytool = func(args ...string) ([]byte, error) {
	return exec.Command(keytoolPath, args...).CombinedOutput()
}

// checkJava reports whether the CA is in Java's trust store. If the store could
// not be read, it says so itself and returns warned, and installed means nothing.
func (m *mkcert) checkJava() (installed, warned bool) {
	if !hasKeytool {
		return false, false
	}

	// exists returns true if the given x509.Certificate's fingerprint
	// is in the keytool -list output
	exists := func(c *x509.Certificate, h hash.Hash, keytoolOutput []byte) bool {
		h.Write(c.Raw)
		fp := strings.ToUpper(hex.EncodeToString(h.Sum(nil)))
		return bytes.Contains(keytoolOutput, []byte(fp))
	}

	keytoolOutput, err := runKeytool("-list", "-keystore", cacertsPath, "-storepass", storePass)
	if err != nil {
		// A CHECK must be able to answer "no" without killing the process.
		// This runs on every invocation whenever JAVA_HOME is set -- including
		// a plain leaf generation that has nothing to do with Java -- so a
		// fatal here let a broken or partial JDK on the host abort certificate
		// generation entirely.
		log.Printf(`Warning: could not read Java's trust store with "keytool -list", so its state is unknown: %s ⚠️`, err)
		return false, true
	}
	// keytool outputs SHA1 and SHA256 (Java 9+) certificates in uppercase hex
	// with each octet pair delimitated by ":". Drop them from the keytool output
	keytoolOutput = bytes.Replace(keytoolOutput, []byte(":"), nil, -1)

	// pre-Java 9 uses SHA1 fingerprints
	s1, s256 := sha1.New(), sha256.New()
	return exists(m.caCert, s1, keytoolOutput) || exists(m.caCert, s256, keytoolOutput), false
}

func (m *mkcert) installJava() {
	args := []string{
		"-importcert", "-noprompt",
		"-keystore", cacertsPath,
		"-storepass", storePass,
		"-file", filepath.Join(m.CAROOT, rootName),
		"-alias", m.caUniqueName(),
	}

	out, err := execKeytool(exec.Command(keytoolPath, args...))
	fatalIfCmdErr(err, "keytool -importcert", out)
}

// uninstallJava reports whether it removed the CA, and whether it failed to,
// which it says itself. With neither, the CA was not there.
func (m *mkcert) uninstallJava() (removed, failed bool) {
	args := []string{
		"-delete",
		"-alias", m.caUniqueName(),
		"-keystore", cacertsPath,
		"-storepass", storePass,
		"-J-Duser.language=en", // for the answer that is looked for below
	}
	out, err := execKeytool(exec.Command(keytoolPath, args...))
	// "Keystore file does not exist" is another answer, and an error.
	if err != nil && bytes.Contains(out, []byte("Alias <")) && bytes.Contains(out, []byte("> does not exist")) {
		return false, false
	}
	if err != nil {
		log.Printf("Warning: could not remove the CA from Java's trust store, so it may still be there: %s ⚠️\n%s", err, out)
		return false, true
	}
	return true, false
}

// execKeytool will execute a "keytool" command and if needed re-execute
// the command with commandWithSudo to work around file permissions.
func execKeytool(cmd *exec.Cmd) ([]byte, error) {
	out, err := cmd.CombinedOutput()
	if err != nil && bytes.Contains(out, []byte("java.io.FileNotFoundException")) && runtime.GOOS != "windows" {
		origArgs := cmd.Args[1:]
		cmd = commandWithSudo(cmd.Path)
		cmd.Args = append(cmd.Args, origArgs...)
		cmd.Env = []string{
			"JAVA_HOME=" + javaHome,
		}
		out, err = cmd.CombinedOutput()
	}
	return out, err
}
