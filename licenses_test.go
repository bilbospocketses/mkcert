// Copyright 2018 The mkcert Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode"

	"golang.org/x/net/idna"
)

// words returns the text of a file with every run of white space as one space,
// since a checkout on Windows can change the line ends.
func words(t *testing.T, path string) string {
	t.Helper()
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(strings.Fields(string(text)), " ")
}

// A release is a bare binary, so the binary itself has to carry the texts.
func TestTheBinaryCarriesTheLicenses(t *testing.T) {
	caRoot := t.TempDir()
	out, code := runMkcert(t, caRoot, "-licenses")
	if code != 0 {
		t.Fatalf("exit code %d, output %q", code, out)
	}
	got := strings.Join(strings.Fields(out), " ")
	for _, name := range []string{"LICENSE", "THIRD-PARTY-NOTICES.md"} {
		if want := words(t, name); want == "" || !strings.Contains(got, want) {
			t.Errorf("-licenses does not print %s", name)
		}
	}
	if pathExists(filepath.Join(caRoot, rootName)) {
		t.Error("-licenses made a CA")
	}
}

// The parts are those of the binaries that release.yml builds, for each system
// with its own ones. A part that is new, gone or updated has to change the list,
// because its license can have changed with it.
func TestTheNoticesNameEveryPart(t *testing.T) {
	workflow, err := os.ReadFile(filepath.Join(".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	targets := regexp.MustCompile(`(?m)^ +build (\w+) +(\w+)(?: +(\d))?\r?$`).FindAllStringSubmatch(string(workflow), -1)
	if len(targets) < 7 {
		t.Fatalf("found only the targets %q in release.yml", targets)
	}
	parts := map[string]string{} // "module version" to the module's folder
	for _, target := range targets {
		cmd := exec.Command("go", "list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}\t{{.Dir}}{{end}}{{end}}", ".")
		cmd.Env = append(os.Environ(), "GOOS="+target[1], "GOARCH="+target[2], "GOARM="+target[3], "CGO_ENABLED=0")
		out, err := cmd.Output()
		if err != nil {
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				t.Logf("%s", exit.Stderr)
			}
			t.Fatalf("go list for %s/%s: %v", target[1], target[2], err)
		}
		for _, line := range strings.Split(string(out), "\n") {
			if part, dir, found := strings.Cut(strings.TrimSpace(line), "\t"); found {
				parts[part] = dir
			}
		}
	}
	if len(parts) == 0 {
		t.Fatal("go list named no module")
	}

	notices := words(t, "THIRD-PARTY-NOTICES.md")
	for part, dir := range parts {
		module, version, _ := strings.Cut(part, " ")
		if !strings.Contains(notices, "| "+module+" | "+version+" |") {
			t.Errorf("THIRD-PARTY-NOTICES.md has no line for %s %s", module, version)
		}
		if !strings.Contains(notices, words(t, filepath.Join(dir, "LICENSE"))) {
			t.Errorf("THIRD-PARTY-NOTICES.md does not have the license text of %s", part)
		}
	}
	for _, row := range regexp.MustCompile(`\| (\S+\.\S+/\S+) \| (v\S+) \|`).FindAllStringSubmatch(notices, -1) {
		if _, found := parts[row[1]+" "+row[2]]; !found {
			t.Errorf("THIRD-PARTY-NOTICES.md names %s %s, which is in no binary", row[1], row[2])
		}
	}

	toolchain := regexp.MustCompile(`(?m)^toolchain go(\S+)`).FindStringSubmatch(readText(t, "go.mod"))
	if toolchain == nil {
		t.Fatal("go.mod has no toolchain line")
	}
	if !strings.Contains(notices, "| Go standard library and runtime | "+toolchain[1]+" |") {
		t.Errorf("THIRD-PARTY-NOTICES.md is not for Go %s: look for new notices of others in its library", toolchain[1])
	}
	for source, version := range map[string]string{"Go": unicode.Version, "golang.org/x/net": idna.UnicodeVersion} {
		if !strings.Contains(notices, "data files of Unicode "+version+" ") {
			t.Errorf("THIRD-PARTY-NOTICES.md does not name the data of Unicode %s, which %s has", version, source)
		}
	}
	for _, text := range []string{"UNICODE LICENSE V3", "without prior written authorization of the copyright holder."} {
		if !strings.Contains(notices, text) {
			t.Errorf("THIRD-PARTY-NOTICES.md does not have the whole license of Unicode: %q", text)
		}
	}
}

func readText(t *testing.T, path string) string {
	t.Helper()
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}
