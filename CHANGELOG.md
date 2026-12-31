# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Releases are numbered from `v0.1.0`. The two before it, `v1.4.4-bt.1` and
`v1.4.4-bt.2`, were cut while this was still a fork, took upstream's last
version as their base, and have been withdrawn. Their entries below are kept
as history.

This project is derived from [FiloSottile/mkcert](https://github.com/FiloSottile/mkcert)
under its BSD-3-Clause licence and has been maintained independently since
2026-09-27. It does not track or contribute to the original, which has been
dormant since 2024-08. It began as a fork so that ws-scrcpy-web could vendor a
local-CA binary whose provenance we control. Entries below describe **our**
changes; the original history is unchanged beneath them.

## [Unreleased]

## [0.5.0] - 2026-12-31

NIST moved its end dates for older encryption forward on 30 December 2026. mkcert
follows them. Existing CAs and certificates keep working, and new keys are still
ECDSA P-384.

### Added

- A note when an existing CA, or the CSR given with `-csr`, has a key on a curve
  smaller than 384 bits, such as P-256 or Ed25519. NIST recommends replacing those
  now. mkcert still makes the certificate.

### Changed

- **A new RSA or ECDSA CA never runs past 31 December 2032**, was 2035. NIST plans to
  disallow those keys after that day. An ML-DSA CA still lasts 10 years.

## [0.4.0] - 2026-12-30

### Changed

- `-uninstall` together with a name is now refused. It used to ignore the name and
  uninstall the CA.
- A URL given as a name with `"`, `<`, `>` or `|` in it is now refused, because the
  standard for certificates does not allow them there. They could end up in the
  certificate.
- A name that starts with a dash is now refused. An option after the first name,
  as in `mkcert example.org -rsa`, could become a name in the certificate and
  did nothing else.

## [0.3.0] - 2026-12-27

### Added

- `-licenses` prints mkcert's license and the licenses of the parts by others in the
  binary: Go, its modules, and what those contain from other authors. The list is in
  `THIRD-PARTY-NOTICES.md`.

### Changed

- `-uninstall`, `-CAROOT` and `-version` together with `-csr` are now refused. They
  used to ignore the CSR without a word.

### Fixed

- A new release now appears with all its files attached. It used to be the latest
  release for about a minute before its files were there, and would have stayed
  empty if the build had failed.
- `-install -csr` now signs the CSR, as `-help` and the README say. It used to
  install the CA, make no certificate and report no error.
- `-uninstall` no longer creates a CA when the `CAROOT` folder holds none. It names
  the folder it looked in and ends with an error, because nothing was uninstalled.
- `-uninstall` reports each kind of trust store it looked in, Java's included, and
  no longer reports the browsers' stores when it found none.
- `-uninstall` now also removes an expired CA from the browsers' stores. It used to
  leave it there and report it as uninstalled. It names each store that it could
  not read.
- `-uninstall` now says when the CA was not in the browsers' stores or in Java's. It
  used to report it as uninstalled there.
- On a Linux whose system store mkcert does not support, `-uninstall` now says so.
  It used to say nothing.
- With a Java that does not speak English and whose store does not hold the CA,
  `-uninstall` no longer ends with an error there. It used to leave the CA in the
  system store, which comes after Java's.
- When the CA cannot be removed from Java's store or from a browser's, `-uninstall`
  now names that store and goes on with the others, the system store included. It
  used to stop there. It still ends with an error, now after all the stores.
- `-uninstall` now names a browser profile that it may not open. It used to pass
  over it without a word.
- Without `certutil`, `-uninstall` now says so also on a Linux whose package manager
  mkcert does not know. It used to say nothing about the browsers' stores.
- When Java's trust store cannot be read, mkcert no longer adds that the CA is not
  installed there, because it does not know.
- With a `JAVA_HOME` that has `keytool` but no `cacerts` file, `-install` no longer
  ends with an error. `-install` and `-uninstall` say so and go on to the next store.
- On a Linux with `dnf` and no `yum` command, `-install` now names the package that
  has `certutil`, instead of saying that the browsers are not supported.
- The warning about the limit of macOS and iOS says that 825 days "reaches or
  exceeds" it. It starts at 825 days, which does not exceed 825.
- `-help` and the README now describe `-version`, the use of `sudo`, the whole
  effect of `TRUST_STORES` and what `-ca-name` names. The README also describes what
  `-uninstall` leaves behind, the Windows store being the current user's, the
  password mkcert expects of Java's store, and the limits on Linux.

## [0.2.2] - 2026-12-26

Corrects what `mkcert` says about Firefox on Windows. The certificates it makes
and the trust stores it writes to are the same as in `0.2.1`.

### Fixed

- `-install` on Windows no longer says that Firefox support is not available.
  By default, Firefox 120 and later trusts the CAs that were added to the Windows
  store, which is where `-install` puts this one; its settings or a policy can
  turn that off. With `TRUST_STORES=nss` it now says that `system` is needed in
  that list, and so do `-help` and the README.
- On Windows, mkcert now finds the Firefox profiles in their usual folder, so it
  also notices a Firefox that was installed for one user alone.

## [0.2.1] - 2026-12-25

Only the way the release files are built changes. `mkcert` itself is the same as
in `0.2.0`, so there is no need to update from it.

### Fixed

- Every release binary's build info now says it was built from an unmodified
  tag (`vcs.modified=false`). In `v0.1.0` and `v0.2.0` six of the seven say
  `true`, because the release workflow built into a folder inside the checkout.
  The workflow now stops if a binary says it was modified.

## [0.2.0] - 2026-12-25

New keys are ECDSA P-384 instead of RSA, `.p12` files use current encryption,
and the binaries are built with a patched Go. Existing CAs and certificates keep
working: only a new CA or certificate gets the new defaults.

### Security

- **Release binaries are built with a patched Go.** `v0.1.0` was built with Go
  1.26.0, because CI installs the exact version `go.mod` names, so it missed
  every standard library security fix since. `go.mod` now has a `toolchain`
  line naming the current patch release.
- **A new `.p12` file is created with mode `0600`**, was `0644`. It holds the
  private key under a password that is published in this repository.
- **`.p12` files are encrypted with AES-256 and SHA-256**, were RC2-40 and 3DES
  with SHA-1. OpenSSL 3 and Node.js can now open them. Windows Server 2016,
  Java 11, OpenSSL 1.1.0 and anything older may not be able to.

### Changed

- **New CAs and certificates use ECDSA P-384 keys by default**, were RSA: 3072
  bits for a CA and 2048 for a certificate. `-ecdsa` now means P-384, was P-256,
  and is the default. Browsers stop trusting public CAs with P-256 keys on 15
  March 2027. Existing CAs and certificates are not affected. Some mail programs
  only encrypt to RSA certificates: use `-rsa` for those.
- **A new RSA or ECDSA CA never runs past 31 December 2035**, the date NIST
  IR 8547 stops allowing those algorithms. It still lasts at most 10 years.
- Building from source needs Go 1.27, was 1.26. CI moves to staticcheck 2026.2.2,
  the version that can read it.
- The macOS binaries are built for macOS 13 or later, was 12, because Go 1.27
  no longer supports older versions.
- `-name-constraints` and `-ca-name` now warn when the CA already exists. They
  only apply when a CA is created and were silently ignored, so an
  unconstrained CA could be taken for a constrained one.
- A certificate no longer outlives the CA that signs it: its expiry stops at
  the CA's, with a note. An expired CA is an error; it used to go on issuing
  certificates nothing accepts.
- `-csr` refuses `-key-file` and `-p12-file`, which it ignored. The help text
  now lists `-days`, `-name-constraints` and `-ca-name` as usable with it.
- The subject key identifier of a new CA is a truncated SHA-256 hash (RFC 7093),
  was SHA-1. Existing CAs are not affected.
- `golang.org/x/net` 0.65.0, `golang.org/x/sys` 0.51.0, `go-pkcs12` 0.8.0, and
  the workflow actions.
- Keepalive: no commit for 63 days. GitHub disables a public repo's scheduled workflows after 60 days without activity, so this entry is that activity (2026-12-11).

### Added

- `-rsa` makes a CA or certificate with a 3072-bit RSA key, for clients that
  support nothing else. An existing CA keeps its own key type. For an RSA CA,
  point `CAROOT` at a new folder.
- `-mldsa` makes a CA or certificate with an ML-DSA-87 key, a quantum-safe
  algorithm. It is experimental: Firefox does not accept these certificates.
  Give it a `CAROOT` of its own. If there is no CA yet, `-mldsa` makes an ML-DSA
  one, and Firefox then refuses every certificate it signs. Its `.p12` files
  need OpenSSL 3.5 or Node.js 24, or later.
- **American-spelling gate** in the required `build-and-test` job: the checker
  from `bilbospocketses/american-spelling`, pinned to v1.0.2 by commit SHA,
  fails a PR whose added lines or commit messages use a British spelling.

### Fixed

- Certificates for ECDSA keys no longer claim `keyEncipherment` by default. It is
  an RSA-only usage that RFC 8813 forbids on them. A CSR that asks for it still
  gets it.
- A CSR without a SAN had its Common Name used as one, but always as a DNS name.
  An IP address or an email address now becomes a SAN of its own kind, and an
  empty or free-text Common Name is left out with a warning instead of becoming
  a malformed DNS name.
- On Linux, `-install` also reaches the per-user stores Firefox and Chrome now
  use, `~/.config/mozilla/firefox` and `~/.local/share/pki/nssdb`.
- `-install` and `-uninstall` find the profiles of a Firefox installed outside the
  usual locations, such as under `/opt`. They used to skip it without a word.
- On Arch, a missing `certutil` is reported with the command that installs it,
  not as "not available on your platform".
- `-uninstall` on Windows no longer fails when the CA is not installed, as on
  Linux.
- A CA key whose certificate is missing is reported as that, not as "permission
  denied". Where the key was writable it was silently overwritten.
- `TRUST_STORES` accepts spaces after its commas.
- `CONTRIBUTING.md` now lists `CodeQL` among the required checks. It was made
  required after the file was written, so the list named only `build-and-test`
  and `Scorecard analysis`.

## [0.1.0] - 2026-09-27

First release as an independent project: a clean break from the original, and
the repository hardened. The code is the same as `v1.4.4-bt.2` apart from the
module path and one message string, so there is no change to certificate
output or to any flag. Every artefact carries a build-provenance attestation.

### Added

- **`build-and-test` check** in `test.yml`: one job that passes only when every
  OS in the Go tests matrix passed. It is the context the branch ruleset
  requires, so the ruleset does not have to name each matrix leg.
- **Dependabot version updates** (`.github/dependabot.yml`) for Go modules and
  for the SHA-pinned actions, weekly, minor and patch bumps grouped.
- **OpenSSF Scorecard** (`scorecard.yml`) on push, pull request, weekly and on
  ruleset changes, with SARIF uploaded to the Security tab.
- **`SECURITY.md`** (private reporting through GitHub security advisories, and
  what is in and out of scope), **`CONTRIBUTING.md`** (build, test, PR and
  release rules) and **`.github/CODEOWNERS`**.

### Changed

- **Module path is `github.com/bilbospocketses/mkcert`**, was `filippo.io/mkcert`.
  Under the old path the module could not be installed as itself: our path
  fetched a module declaring a different one, and the old path fetched the
  original. `go install github.com/bilbospocketses/mkcert@latest` now works.
- **Versioning restarts at `v0.1.0`**, plain `vX.Y.Z`. `release.yml` refuses any
  other tag shape, including the old `-bt.N` suffix, which also sorted as a
  prerelease *below* the version it was based on.
- When installing into the NSS stores fails, the message now points at this
  repository's issue tracker instead of the original's.
- README install instructions point at this project's releases and source, with
  a verified `gh release download` / `sha256sum` / `gh attestation verify`
  recipe. The package-manager instructions are gone: Homebrew, MacPorts,
  Chocolatey, Scoop and Arch all install the original v1.4.4.
- The attestation comment in `release.yml` no longer describes the repository
  as private.

### Removed

- The original project's 14 release tags, `v0.9.0` through `v1.4.4`. They
  pointed into history this repository still contains, but left two numbers
  of our own line already taken and made Go resolve `@latest` to the original's
  `v1.4.4`, which declares the old module path and so fails to install.
- Issue-template contact links that sent questions to the original project's
  Discussions.
- The two pre-break releases, `v1.4.4-bt.1` and `v1.4.4-bt.2`, are withdrawn
  and their tags deleted. Use `v0.1.0` or later.

## [1.4.4-bt.2] - 2026-09-19

Three features adopted from upstream's open backlog, each asked for repeatedly
there and none of it merged since the project went dormant in 2024-08.

### Added


- **`-name-constraints LIST`** — a comma-separated list of DNS suffixes and CIDR
  ranges the CA is permitted to sign for, e.g.
  `"example.test,192.168.0.0/16"`. Applied when the CA is created. A
  constrained CA bounds the damage if its private key is stolen, which matters
  here because the key's on-disk protection is weaker than it looks on Windows
  (see the `0400` note above).

  **Both halves are load-bearing.** X.509 applies name constraints *per name
  type*, so constraining DNS alone leaves IP addresses completely
  unconstrained. Measured against upstream PR #657, which sets only
  `PermittedDNSDomains`: a CA so constrained still signs `8.8.8.8` happily.
  mkcert now warns when only one name type is covered, because a
  half-constrained CA is more dangerous than an unconstrained one — it looks
  protected. The extension is marked critical, so a verifier that cannot
  understand it must reject rather than ignore it.

  Adopted from upstream #657, #302, #309, #487, extended with the IP half.

- **`-days INT`** — validity period for generated certificates. The default is
  unchanged at 2 years and 3 months. Warns above 825 days, the ceiling macOS
  and iOS apply to every certificate including locally-trusted ones.
  Adopted from upstream #513, #464, #339, #343.

- **`-ca-name NAME`** — the CA's name in trust stores, instead of
  `mkcert <user>@<host>`. Applied when the CA is created. The `user@host`
  provenance is kept in the organizational unit either way, since that is how
  you tell which machine minted a root you found in a store.
  Adopted from upstream #229, #260, #240.


## [1.4.4-bt.1] - 2026-09-19

First release from this fork: the review, the dependency bump, the hardening it
produced, and the pipeline that publishes it.


### Security

- **A URL-shaped argument no longer escapes the working directory.** `main.go`'s
  argument ladder accepts anything `url.Parse` reads as scheme-plus-host, and
  `fileNames` substituted only `:` and `*`, so `/` and `..` survived into the
  output path. Measured: run from `esc/a/b`,
  `mkcert "https://example.com/../../../pwned"` wrote its `.pem` and `-key.pem`
  into `esc/a`, printed the normal success banner, and exited 0 — private key
  material written outside the working directory, silently.
- **A CSR can no longer mint an intermediate CA off the local root.**
  `makeCertFromCSR` copied `csr.Extensions` into `ExtraExtensions` wholesale.
  The standard library appends `ExtraExtensions` verbatim and suppresses any
  generated extension sharing an OID, and `makeCertFromCSR` never set
  `BasicConstraintsValid` — the only gate on generating `basicConstraints` at
  all. A CSR requesting `CA:TRUE` therefore got it, unopposed. Requested
  extensions are now filtered before signing; everything other than
  `basicConstraints` still comes through.
- **Dependencies bumped off their 2022 pins**, picking up parser-hardening
  fixes in two libraries that read untrusted-ish input: `go-pkcs12` v0.2.0 →
  v0.7.3 (rejects invalid IV lengths and over-long keys) and `howett.net/plist`
  v1.0.0 → v1.0.1 (rejects bplist object lengths that overflow the parser).

### Fixed

- **An unrelated Java installation no longer aborts certificate generation.**
  `checkJava` ran keytool through `fatalIfCmdErr`, and with `JAVA_HOME` set that
  fires on *every* invocation — including a plain leaf generation with nothing
  to do with Java. A broken or partial JDK on the host killed the process. The
  check now warns and answers "no".
- **`fileNames` no longer panics on an empty host list.** `makeCertFromCSR`
  builds its host list from the generated certificate's SANs, which can
  legitimately come back empty, and `fileNames` indexed `hosts[0]`
  unconditionally.
- **`go vet` is clean on all three platforms**, for the first time in this
  codebase. The Windows trust-store code hand-rolled its crypt32 calls through
  `LazyProc`, which returns a `uintptr`, and converted that straight back to a
  pointer — `possible misuse of unsafe.Pointer`. It now uses the typed wrappers
  in `golang.org/x/sys/windows`, where a certificate context is never a
  `uintptr` at any point. The `(*[1 << 20]byte)` cast used to read certificate
  DER — which silently truncates anything larger than a megabyte — is replaced
  by `unsafe.Slice`.

### Changed

- **Go floor raised from 1.18 to 1.26.0**, set by the three `golang.org/x`
  modules' own declared minimums.
- `io/ioutil` replaced with `os` throughout, following its deprecation in
  Go 1.19.
- `pkcs12.Encode` replaced with `pkcs12.LegacyRC2.Encode`. The bare function is
  deprecated in favour of explicit encoders, and `LegacyRC2` is the
  behaviour-preserving one — verified against a generated bundle that
  certificates remain RC2-40 and the key 3DES, with no AES. Moving to `Legacy`
  (3DES) or `Modern` (AES-256) would be a deliberate behaviour change.

### Added

- **Tests, where the repository had none.** `go test -race ./...` previously
  passed because there was not a single `*_test.go` file — a green check that
  could not distinguish working from broken. There are now ten, including a
  full add/enumerate/delete round-trip against an in-memory Windows certificate
  store, which covers the one genuinely dangerous function here without
  touching the caller's real trust store.
- `go vet ./...` as a CI step, now that it can pass.
- This changelog, and a `.gitignore`.

### CI

- Every action pinned to a commit SHA; `actions/checkout` v2 → v7.0.1,
  `actions/setup-go` v2 → v7.0.0, both of which were on end-of-life Node
  runtimes.
- The test matrix no longer runs twice per commit. `on: [push, pull_request]`
  fires both events for a pull request from a branch in this repository, so
  every commit ran the full three-OS matrix twice.
- The Go version now comes from `go.mod` rather than floating `1.x`, so CI
  builds on exactly the floor the project claims to support.
- staticcheck pinned to 2026.2.1 instead of `@latest`, which recompiled it from
  source every job and changed the lint surface whenever upstream released.
- **`release.yml` rewritten.** It built with `git describe --tags` and uploaded
  through `actions/github-script@v3`. It now takes the version from the release
  tag, refuses any tag that is not `vX.Y.Z-bt.N` so our artefacts can never be
  confused with upstream's `v1.4.4`, builds seven platforms with `-trimpath`,
  publishes a `SHA256SUMS.txt` so a consumer fetching a binary at runtime has
  something to verify against, and attaches a sigstore build-provenance
  attestation. Its runner is pinned to `ubuntu-24.04`, unlike the test matrix.

## Fork history

Forked from upstream `1c1dc4e` (2024-08-13), mirroring `master` and all 14
tags. Certificate output measured before any change and unchanged since:
RSA-3072 root over RSA-2048 leaves, 3653-day CA, 822-day leaf, 128-bit serial
from `crypto/rand`, KU `DigitalSignature, KeyEncipherment`, EKU `serverAuth`.

Broke from upstream on 2026-09-27: the `upstream` remote was removed and the 14
mirrored tags were deleted. The commits they marked are still in this history.
