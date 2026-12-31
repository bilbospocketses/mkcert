# mkcert

> **This is an independently maintained mkcert**, derived from
> [FiloSottile/mkcert](https://github.com/FiloSottile/mkcert) under its BSD-3-Clause
> licence (the original copyright is kept in [LICENSE](LICENSE) and [AUTHORS](AUTHORS)).
> It is not affiliated with the original project and does not track it; that project
> has been dormant since 2024-08 and its last release, v1.4.4, is from 2022.
> This one carries a security review, current dependencies, a test suite, and
> `-days`, `-name-constraints`, `-ca-name`, `-rsa` and `-mldsa`. Releases are numbered from v0.1.0 and
> each ships checksums and a build-provenance attestation. **Package managers (Homebrew, MacPorts, Chocolatey,
> Scoop, Arch) install the original v1.4.4, not this** -- see [Installation](#installation).

mkcert is a simple tool for making locally-trusted development certificates. It requires no configuration.

```
$ mkcert -install
Created a new local CA 💥
The local CA is now installed in the system trust store! ⚡️
The local CA is now installed in the Firefox trust store (requires browser restart)! 🦊

$ mkcert example.com "*.example.com" example.test localhost 127.0.0.1 ::1

Created a new certificate valid for the following names 📜
 - "example.com"
 - "*.example.com"
 - "example.test"
 - "localhost"
 - "127.0.0.1"
 - "::1"

The certificate is at "./example.com+5.pem" and the key at "./example.com+5-key.pem" ✅
```

<p align="center"><img width="498" alt="Chrome and Firefox screenshot" src="https://user-images.githubusercontent.com/1225294/51066373-96d4aa80-15be-11e9-91e2-f4e44a3a4458.png"></p>

Using certificates from real certificate authorities (CAs) for development can be dangerous or impossible (for hosts like `example.test`, `localhost` or `127.0.0.1`), but self-signed certificates cause trust errors. Managing your own CA is the best solution, but usually involves arcane commands, specialized knowledge and manual steps.

mkcert automatically creates and installs a local CA in the system root store, and generates locally-trusted certificates. mkcert does not automatically configure servers to use the certificates, though, that's up to you.

## Installation

> **Warning**: the `rootCA-key.pem` file that mkcert automatically generates gives complete power to intercept secure requests from your machine. Do not share it.

Homebrew, MacPorts, Chocolatey, Scoop and the Arch repository all package the
original mkcert v1.4.4, not this project. Install from a release binary or build
from source.

### Pre-built binaries

Each [release](https://github.com/bilbospocketses/mkcert/releases) carries
binaries for Linux (`amd64`, `arm64`, `armv6`), macOS (`amd64`, `arm64`) and
Windows (`amd64`, `arm64`), their checksums in `mkcert-<tag>-SHA256SUMS.txt`,
and a build-provenance attestation. The binaries are named
`mkcert-<tag>-<os>-<arch>`, where macOS is `darwin` and the Windows names end in
`.exe`. With the
[GitHub CLI](https://cli.github.com/), fetch the latest release and verify it
before use -- here for Linux `amd64`:

```
gh release download --repo bilbospocketses/mkcert --pattern '*-linux-amd64' --pattern '*-SHA256SUMS.txt'
sha256sum --check --ignore-missing mkcert-*-SHA256SUMS.txt
gh attestation verify mkcert-*-linux-amd64 --repo bilbospocketses/mkcert
chmod +x mkcert-*-linux-amd64
sudo cp mkcert-*-linux-amd64 /usr/local/bin/mkcert
```

On Windows, the same `gh release download` with `--pattern '*-windows-amd64.exe'`.
`mkcert` uses the store and the CA folder of the current user, so it does not need
an Administrator. Only a Java that you may not write to does. Then stay with your
own account: another one has its own store and its own CA folder.

### Build from source

Requires Go 1.27 or later.

```
go install github.com/bilbospocketses/mkcert@latest
```

or from a clone:

```
git clone https://github.com/bilbospocketses/mkcert && cd mkcert
go build -ldflags "-X main.Version=$(git describe --tags)"
```

### Firefox and Chrome on Linux, Firefox on macOS

`-install` reaches the NSS trust stores these browsers use through `certutil`.
On Linux, install it first:

```
sudo apt install libnss3-tools
    -or-
sudo dnf install nss-tools   # or yum
    -or-
sudo pacman -S nss
    -or-
sudo zypper install mozilla-nss-tools
```

On macOS, `brew install nss` if you use Firefox.

## Supported root stores

mkcert supports the following root stores:

* macOS system store
* Windows system store, for the current user only
* Linux variants that provide either
    * `update-ca-trust` (Fedora, RHEL, CentOS) or
    * `update-ca-certificates` (Ubuntu, Debian, OpenSUSE, SLES) or
    * `trust` (Arch)
* Firefox (on Windows through the system store, which Firefox 120 and later trusts by default)
* Chrome and Chromium
* Java (when `JAVA_HOME` is set, and its `cacerts` file still has the default password, `changeit`)

On Linux, mkcert recognizes the system store by its folder, and uses the first of these that exists:
`/etc/pki/ca-trust/source/anchors`, `/usr/local/share/ca-certificates`,
`/etc/ca-certificates/trust-source/anchors` and `/usr/share/pki/trust/anchors`.
It does not look for the profiles of browsers installed with Flatpak.

On Linux and macOS, mkcert runs `sudo` itself for the stores that need it, and `sudo` may ask for your password. Do not start mkcert with `sudo`: the CA key would then belong to root, and your own account could not use it.

To use only some of the stores, set the `TRUST_STORES` environment variable to a comma-separated list. Options are: "system", "java" and "nss" (Firefox and, on Linux, Chrome and Chromium; on Windows, Firefox needs "system"), or "none" for no store at all. The list counts for `-install`, for `-uninstall` and for the checks before a certificate is made. Any other name is ignored without a message.

### Uninstalling the CA

```
mkcert -uninstall
```

This takes the CA in the [CA folder](#changing-the-location-of-the-ca-files) out of the trust stores. If that folder holds no CA, it ends with an error and changes nothing. If it cannot remove the CA from a browser's store or from Java's, it goes on with the others and ends with an error. It leaves behind:

* the CA itself, `rootCA.pem` and `rootCA-key.pem`, in the folder that `mkcert -CAROOT` prints
* the certificates you made with it
* a CA from another `CAROOT`: run `-uninstall` once for each. On Linux one exception: an entry that a very old version made, under the name `mkcert-rootCA`, always goes too
* any store that `TRUST_STORES` leaves out, and any Java other than the one in `JAVA_HOME`
* on macOS, the certificate in the System keychain, without its trust settings
* what you set up by hand, such as `NODE_EXTRA_CA_CERTS`, a phone or another computer

## Advanced topics

### Advanced options

```
	-cert-file FILE, -key-file FILE, -p12-file FILE
	    Customize the output paths.

	-client
	    Generate a certificate for client authentication.

	-rsa
	    Use 3072-bit RSA keys instead of ECDSA P-384 ones, for old clients
	    that only support RSA. Also sets the key type of a CA being CREATED.

	-mldsa
	    Use ML-DSA-87 keys, a quantum-safe algorithm. EXPERIMENTAL: Firefox
	    and other software without ML-DSA support refuse the certificates.
	    Also sets the key type of a CA being CREATED.

	-ecdsa
	    Use ECDSA P-384 keys. This is the default.

	-pkcs12
	    Generate a ".p12" PKCS #12 file, also know as a ".pfx" file,
	    containing certificate and key for legacy applications. It needs
	    Windows Server 2019, Java 12 or OpenSSL 1.1.1, or later.

	-csr CSR
	    Generate a certificate based on the supplied CSR. Conflicts with
	    all other flags and arguments except -install, -cert-file, -days,
	    -name-constraints and -ca-name.

	-days INT
	    Validity period of the generated certificate, in days. The default
	    is 2 years and 3 months, just under the 825-day limit macOS and iOS
	    apply to every certificate, locally-trusted roots included.

	-name-constraints LIST
	    Comma-separated DNS suffixes and CIDR ranges the CA is permitted to
	    sign for, e.g. "example.test,192.168.0.0/16". Applied when the CA is
	    CREATED, so it has no effect on an existing CAROOT. A constrained CA
	    limits the damage if its private key is ever stolen.

	    Constraints apply PER NAME TYPE: listing only DNS suffixes leaves IP
	    addresses completely unconstrained, and vice versa. mkcert warns when
	    you constrain one and not the other.

	-ca-name NAME
	    Name in the CA certificate, instead of "mkcert <user>@<host>".
	    Applied when the CA is CREATED. The user@host provenance is kept in
	    the organizational unit either way. Firefox on Linux and macOS,
	    Chrome on Linux, Java and the Linux system store file the CA under a
	    name made of "mkcert development CA" and the serial number.
	    Firefox's certificate manager still shows NAME.

	-CAROOT
	    Print the CA certificate and key storage location.

	-version
	    Print the version of mkcert.

	-licenses
	    Print the license of mkcert and those of the parts by others in it.
```

> **Note:** You _must_ place these options before the domain names list.

Importing a `.p12` file into Keychain was tried on macOS 26.

#### Example

```
mkcert -key-file key.pem -cert-file cert.pem example.com *.example.com
```

### Key types and quantum computers

New CAs and certificates use ECDSA P-384 keys. An existing CA keeps its own key
and goes on signing with it, whatever type a new certificate has. mkcert does not
make P-256 keys: browsers stop trusting public CAs that use them in March 2027.

In December 2026 [NIST moved its end dates forward](https://csrc.nist.gov/projects/crypto-transitions),
because of progress toward a large quantum computer and newly disclosed advances in
breaking traditional public-key algorithms:

- Curves smaller than 384 bits, such as P-256 and Ed25519, are deprecated now and
  disallowed after 2027. mkcert prints a note when an existing CA or a CSR has such
  a key, and goes on.
- RSA and P-384 are deprecated after 2028, and NIST plans to disallow them after 2032.
  A new RSA or ECDSA CA therefore lasts 10 years, but never past 31 December 2032.
  An existing CA keeps its end date.

`-mldsa` makes certificates with ML-DSA-87, the quantum-safe replacement. It is
experimental. In December 2026 Chrome 159 and Node.js 24 accepted such
certificates and Firefox 162 did not. Give it a CA of its own, so that your
everyday one keeps working in every browser:

```
CAROOT="$HOME/mkcert-mldsa" mkcert -mldsa example.test
```

`-install` stops with an error when the program that manages a trust store refuses
the CA. If it finds no `certutil`, or a browser without a profile, or the browsers'
store does not accept the CA, it says so and goes on to the next store; the exit
code stays 0. If it finds no browser at all, it says nothing. Set `TRUST_STORES` to
choose the [stores](#supported-root-stores) it uses.

### S/MIME

mkcert automatically generates an S/MIME certificate if one of the supplied names is an email address.

```
mkcert filippo@example.com
```

To receive encrypted mail, add `-rsa`: some mail programs only encrypt to RSA
certificates. A certificate made with `-mldsa` can only sign mail.

### Mobile devices

For the certificates to be trusted on mobile devices, you will have to install the root CA. It's the `rootCA.pem` file in the folder printed by `mkcert -CAROOT`.

On iOS, you can either use AirDrop, email the CA to yourself, or serve it from an HTTP server. After opening it, you need to [install the profile in Settings > Profile Downloaded](https://github.com/FiloSottile/mkcert/issues/233#issuecomment-690110809) and then [enable full trust in it](https://support.apple.com/en-nz/HT204477).

For Android, you will have to install the CA and then enable user roots in the development build of your app. See [this StackOverflow answer](https://stackoverflow.com/a/22040887/749014).

### Using the root with Node.js

Node does not use the system root store, so it won't accept mkcert certificates automatically. Instead, you will have to set the [`NODE_EXTRA_CA_CERTS`](https://nodejs.org/api/cli.html#cli_node_extra_ca_certs_file) environment variable.

```
export NODE_EXTRA_CA_CERTS="$(mkcert -CAROOT)/rootCA.pem"
```

### Changing the location of the CA files

The CA certificate and its key are stored in an application data folder in the user home. You usually don't have to worry about it, as installation is automated, but the location is printed by `mkcert -CAROOT`.

If you want to manage separate CAs, you can use the environment variable `$CAROOT` to set the folder where mkcert will place and look for the local CA files.

### Installing the CA on other systems

Installing in the trust store does not require the CA key, so you can export the CA certificate and use mkcert to install it in other machines.

* Look for the `rootCA.pem` file in `mkcert -CAROOT`
* copy it to a different machine
* set `$CAROOT` to its directory
* run `mkcert -install`

Remember that mkcert is meant for development purposes, not production, so it should not be used on end users' machines, and that you should *not* export or share `rootCA-key.pem`.
