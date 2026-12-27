# Contributing to mkcert

Thanks for your interest. This covers building, testing, and how changes land.

## Prerequisites

- **Go 1.27 or later.** The floor is the `go` directive in `go.mod`. CI and
  releases build with the `toolchain` line below it, which names a patched Go
  release. Dependabot does not update that line: raise it when Go publishes a
  security release, and always before a release of this project.
- **staticcheck 2026.2.2**, the version CI pins:
  `go install honnef.co/go/tools/cmd/staticcheck@2026.2.2`

## Build and test

```
go build ./...
go test -race ./...
go vet ./...
staticcheck ./...
```

CI runs all four on Linux, macOS and Windows. Run them before opening a PR.

**Never let a test create a CA in your real `CAROOT`.** Point `CAROOT` at a
temporary directory, and set `TRUST_STORES=none` so nothing is installed into
a system or browser trust store.

## Pull requests

`master` is PR-only. Direct pushes are rejected by a repository ruleset.

- **Required checks:** `build-and-test` (the Go tests matrix on all three OSes,
  plus an American-spelling check of the lines a PR adds and its commit messages),
  `CodeQL` (code scanning for Go and Actions; it reports `neutral` on a PR it
  has nothing to scan, which still passes) and `Scorecard analysis`. With strict
  status checks, a PR that falls behind `master` has to be updated before it
  can merge.
- **Squash merge only.**
- **Signed commits only.** Unsigned commits cannot reach `master`, and `v*` tags
  must be signed.
- Keep a PR to one concern.
- Add an entry to `CHANGELOG.md` under `[Unreleased]` for any user-visible
  change. Do not add a version heading yourself.

## Dependencies

`THIRD-PARTY-NOTICES.md` lists every part by others in the released binaries, with
its version and its license text. A test compares it with `go.mod` and with the
modules' own license files, so a PR that updates a module or the `toolchain` line,
one from Dependabot included, also needs the new version there. For a new Go, look
in its standard library for notices of other authors too: no test finds those.

## Workflow files

`sha_pinning_required` is on, so every `uses:` must be pinned to a full commit
SHA, including inside composite actions. Pin to the **commit**, not the
annotated-tag object, and give it a precise version comment (`# v7.0.1`, never
`# v7`) so Dependabot can see and bump it. Only GitHub-owned actions and
`ossf/scorecard-action` are allowed to run.

## Releases

Releases are plain `vX.Y.Z` tags, from `v0.1.0`. `release.yml` refuses any other
shape. To cut a release, push its signed tag and do not create the GitHub release
by hand. The tag builds the binaries for seven platforms, writes
`mkcert-<tag>-SHA256SUMS.txt`, attests every artifact, and then publishes the
release with all of them attached. Its notes are the version's section of
`CHANGELOG.md`, which must be there before the tag. If a step fails, there is no
release: run the failed job again, or fix the cause and use the next version,
because a `v*` tag is never moved or deleted.

To test the files before the tag, start the workflow by hand:
`gh workflow run release.yml -f version=vX.Y.Z`. It builds the head of `master`,
with the version's section in `CHANGELOG.md` there already, and keeps the files
for 14 days as the artifact `mkcert-<version>-<commit>`. It publishes and attests
nothing. A tag on that same commit then gives the same files, byte for byte:
compare the two checksum files.

## Reporting bugs

Open an issue with the OS and version, `mkcert -version`, the exact command,
and what went wrong. For a trust-store problem, say which browser or tool
rejected the certificate.

## Reporting security issues

Do **not** open a public issue. See [SECURITY.md](SECURITY.md).

## License

By contributing you agree that your contributions are licensed under the
project's [BSD-3-Clause](LICENSE) licence.
