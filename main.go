// Copyright 2018 The mkcert Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Command mkcert is a simple zero-config tool to make development certificates.
package main

import (
	"crypto"
	"crypto/x509"
	"flag"
	"fmt"
	"log"
	"net"
	"net/mail"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"

	"golang.org/x/net/idna"
)

const shortUsage = `Usage of mkcert:

	$ mkcert -install
	Install the local CA in the trust stores. On Linux and macOS this
	runs sudo where it has to, so do not start mkcert with sudo.

	$ mkcert example.org
	Generate "example.org.pem" and "example.org-key.pem".

	$ mkcert example.com myapp.dev localhost 127.0.0.1 ::1
	Generate "example.com+4.pem" and "example.com+4-key.pem".

	$ mkcert "*.example.it"
	Generate "_wildcard.example.it.pem" and "_wildcard.example.it-key.pem".

	$ mkcert -uninstall
	Uninstall the local CA from the trust stores (but do not delete it).

`

const advancedUsage = `Advanced options:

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

	$CAROOT (environment variable)
	    Set the CA certificate and key storage location. (This allows
	    maintaining multiple local CAs in parallel.)

	$TRUST_STORES (environment variable)
	    A comma-separated list of the only trust stores that -install,
	    -uninstall and the checks before a certificate use. Options are:
	    "system", "java" and "nss" (Firefox and, on Linux, Chrome and
	    Chromium; on Windows, Firefox needs "system"), or "none" for no
	    store at all. Any other name is ignored without a message.
	    Autodetected by default.

`

// Version can be set at link time to override debug.BuildInfo.Main.Version,
// which is "(devel)" when building from within the module. See
// golang.org/issue/29814 and golang.org/issue/29228.
var Version string

func main() {
	if len(os.Args) == 1 {
		fmt.Print(shortUsage)
		return
	}
	log.SetFlags(0)
	var (
		installFlag   = flag.Bool("install", false, "")
		uninstallFlag = flag.Bool("uninstall", false, "")
		pkcs12Flag    = flag.Bool("pkcs12", false, "")
		ecdsaFlag     = flag.Bool("ecdsa", false, "")
		rsaFlag       = flag.Bool("rsa", false, "")
		mldsaFlag     = flag.Bool("mldsa", false, "")
		clientFlag    = flag.Bool("client", false, "")
		helpFlag      = flag.Bool("help", false, "")
		carootFlag    = flag.Bool("CAROOT", false, "")
		csrFlag       = flag.String("csr", "", "")
		certFileFlag  = flag.String("cert-file", "", "")
		keyFileFlag   = flag.String("key-file", "", "")
		p12FileFlag   = flag.String("p12-file", "", "")
		versionFlag   = flag.Bool("version", false, "")
		licensesFlag  = flag.Bool("licenses", false, "")

		daysFlag            = flag.Int("days", 0, "")
		nameConstraintsFlag = flag.String("name-constraints", "", "")
		caNameFlag          = flag.String("ca-name", "", "")
	)
	flag.Usage = func() {
		fmt.Fprint(flag.CommandLine.Output(), shortUsage)
		fmt.Fprintln(flag.CommandLine.Output(), `For more options, run "mkcert -help".`)
	}
	flag.Parse()
	if *helpFlag {
		fmt.Print(shortUsage)
		fmt.Print(advancedUsage)
		return
	}
	if *csrFlag != "" && (*uninstallFlag || *carootFlag || *versionFlag || *licensesFlag || *pkcs12Flag || *ecdsaFlag || *rsaFlag || *mldsaFlag ||
		*clientFlag || *keyFileFlag != "" || *p12FileFlag != "") {
		log.Fatalln("ERROR: can only combine -csr with -install, -cert-file, -days, -name-constraints and -ca-name")
	}
	if *versionFlag {
		if Version != "" {
			fmt.Println(Version)
			return
		}
		if buildInfo, ok := debug.ReadBuildInfo(); ok {
			fmt.Println(buildInfo.Main.Version)
			return
		}
		fmt.Println("(unknown)")
		return
	}
	if *licensesFlag {
		fmt.Printf("%s\n%s", licenseText, thirdPartyNotices)
		return
	}
	if *carootFlag {
		if *installFlag || *uninstallFlag {
			log.Fatalln("ERROR: you can't set -[un]install and -CAROOT at the same time")
		}
		fmt.Println(getCAROOT())
		return
	}
	if *installFlag && *uninstallFlag {
		log.Fatalln("ERROR: you can't set -install and -uninstall at the same time")
	}
	if *uninstallFlag && flag.NArg() != 0 {
		log.Fatalln("ERROR: -uninstall takes no names, because it uninstalls the local CA and not a certificate; nothing was uninstalled")
	}
	if *ecdsaFlag && *rsaFlag || *ecdsaFlag && *mldsaFlag || *rsaFlag && *mldsaFlag {
		log.Fatalln("ERROR: you can only set one of -ecdsa, -rsa and -mldsa")
	}
	if *csrFlag != "" && flag.NArg() != 0 {
		log.Fatalln("ERROR: can't specify extra arguments when using -csr")
	}
	for _, name := range flag.Args() {
		if strings.HasPrefix(name, "-") {
			log.Fatalf("ERROR: %q can't be a name, because it starts with a dash; options go before the names", name)
		}
	}
	if *daysFlag < 0 {
		log.Fatalln("ERROR: -days must be a positive number of days")
	}
	if exceedsAppleLimit(*daysFlag) {
		log.Printf("Warning: %d days reaches or exceeds the %d-day limit macOS and iOS apply to every certificate, "+
			"including locally-trusted ones, so Apple platforms may reject it", *daysFlag, appleValidityLimitDays)
	}
	if *nameConstraintsFlag != "" {
		if _, _, err := parseNameConstraints(*nameConstraintsFlag); err != nil {
			log.Fatalf("ERROR: %s", err)
		}
	}
	(&mkcert{
		installMode: *installFlag, uninstallMode: *uninstallFlag, csrPath: *csrFlag,
		pkcs12: *pkcs12Flag, rsa: *rsaFlag, mldsa: *mldsaFlag, client: *clientFlag,
		certFile: *certFileFlag, keyFile: *keyFileFlag, p12File: *p12FileFlag,
		days: *daysFlag, nameConstraints: *nameConstraintsFlag, caName: *caNameFlag,
	}).Run(flag.Args())
}

const rootName = "rootCA.pem"
const rootKeyName = "rootCA-key.pem"

type mkcert struct {
	installMode, uninstallMode bool
	pkcs12, client             bool
	rsa, mldsa                 bool // neither means ECDSA P-384
	keyFile, certFile, p12File string
	csrPath                    string

	// Adopted from upstream's open backlog: #513/#464 (validity), #657/#302/
	// #309 (name constraints), #229/#260 (CA name).
	days            int
	nameConstraints string
	caName          string

	CAROOT string
	caCert *x509.Certificate
	caKey  crypto.PrivateKey

	// The system cert pool is only loaded once. After installing the root, checks
	// will keep failing until the next execution. TODO: maybe execve?
	// https://github.com/golang/go/issues/24540 (thanks, myself)
	ignoreCheckFailure bool
}

func (m *mkcert) Run(args []string) {
	m.CAROOT = getCAROOT()
	if m.CAROOT == "" {
		log.Fatalln("ERROR: failed to find the default CA location, set one as the CAROOT env var")
	}
	if m.uninstallMode && !pathExists(filepath.Join(m.CAROOT, rootName)) {
		// loadCA would create a CA, and the stores would keep the one that was meant.
		log.Fatalf("ERROR: nothing was uninstalled, because there is no %s in %s\n"+
			"If the CA is in another folder, set the CAROOT env var to it", rootName, m.CAROOT)
	}
	fatalIfErr(os.MkdirAll(m.CAROOT, 0755), "failed to create the CAROOT")
	m.loadCA()
	if !m.uninstallMode {
		m.noteKeyType()
	}

	if m.installMode {
		m.install()
		if len(args) == 0 && m.csrPath == "" {
			return
		}
	} else if m.uninstallMode {
		m.uninstall()
		return
	} else {
		var warning bool
		if storeEnabled("system") && !m.checkPlatform() {
			warning = true
			log.Println("Note: the local CA is not installed in the system trust store.")
		}
		if storeEnabled("nss") && nssAvailable() && CertutilInstallHelp != "" && !m.checkNSS() {
			warning = true
			log.Printf("Note: the local CA is not installed in the %s trust store.", NSSBrowsers)
		}
		if storeEnabled("java") && hasJava {
			if installed, warned := m.checkJava(); !installed && !warned {
				warning = true
				log.Println("Note: the local CA is not installed in the Java trust store.")
			}
		}
		if warning {
			log.Println("Run \"mkcert -install\" for certificates to be trusted automatically ⚠️")
		}
	}

	if m.csrPath != "" {
		m.makeCertFromCSR()
		return
	}

	if len(args) == 0 {
		flag.Usage()
		return
	}

	for i, name := range args {
		normalized, err := normalizeName(name)
		if err != nil {
			log.Fatalf("ERROR: %s", err)
		}
		args[i] = normalized
	}

	m.makeCert(args)
}

var hostnameRegexp = regexp.MustCompile(`(?i)^(\*\.)?[0-9a-z_-]([0-9a-z._-]*[0-9a-z_-])?$`)

// normalizeName checks that name can go in a certificate and returns it in the
// form addSAN expects: a hostname in punycode, anything else unchanged.
func normalizeName(name string) (string, error) {
	if ip := net.ParseIP(name); ip != nil {
		return name, nil
	}
	if email, err := mail.ParseAddress(name); err == nil && email.Address == name {
		return name, nil
	}
	if uriName, err := url.Parse(name); err == nil && uriName.Scheme != "" && uriName.Host != "" {
		if strings.ContainsAny(name, `"<>|`) {
			return "", fmt.Errorf(`%q has a character that is not allowed in a URL: ", <, > or |`, name)
		}
		return name, nil
	}
	punycode, err := idna.ToASCII(name)
	if err != nil {
		return "", fmt.Errorf("%q is not a valid hostname, IP, URL or email: %s", name, err)
	}
	if !hostnameRegexp.MatchString(punycode) {
		return "", fmt.Errorf("%q is not a valid hostname, IP, URL or email", name)
	}
	return punycode, nil
}

func getCAROOT() string {
	if env := os.Getenv("CAROOT"); env != "" {
		return env
	}

	var dir string
	switch {
	case runtime.GOOS == "windows":
		dir = os.Getenv("LocalAppData")
	case os.Getenv("XDG_DATA_HOME") != "":
		dir = os.Getenv("XDG_DATA_HOME")
	case runtime.GOOS == "darwin":
		dir = os.Getenv("HOME")
		if dir == "" {
			return ""
		}
		dir = filepath.Join(dir, "Library", "Application Support")
	default: // Unix
		dir = os.Getenv("HOME")
		if dir == "" {
			return ""
		}
		dir = filepath.Join(dir, ".local", "share")
	}
	return filepath.Join(dir, "mkcert")
}

func (m *mkcert) install() {
	if storeEnabled("system") {
		if m.checkPlatform() {
			log.Print("The local CA is already installed in the system trust store! 👍")
		} else {
			if m.installPlatform() {
				log.Print("The local CA is now installed in the system trust store! ⚡️")
			}
			m.ignoreCheckFailure = true // TODO: replace with a check for a successful install
		}
	}
	if storeEnabled("nss") && nssAvailable() {
		if nssUsesSystemStore {
			log.Print(systemStoreNote())
		} else if m.checkNSS() {
			log.Printf("The local CA is already installed in the %s trust store! 👍", NSSBrowsers)
		} else {
			if hasCertutil && m.installNSS() {
				log.Printf("The local CA is now installed in the %s trust store (requires browser restart)! 🦊", NSSBrowsers)
			} else if CertutilInstallHelp == "" {
				log.Printf(`Note: %s support is not available on your platform. ℹ️`, NSSBrowsers)
			} else if !hasCertutil {
				log.Printf(`Warning: "certutil" is not available, so the CA can't be automatically installed in %s! ⚠️`, NSSBrowsers)
				log.Printf(`Install "certutil" with "%s" and re-run "mkcert -install" 👈`, CertutilInstallHelp)
			}
		}
	}
	if storeEnabled("java") && hasJava {
		if installed, _ := m.checkJava(); installed {
			log.Println("The local CA is already installed in Java's trust store! 👍")
		} else {
			if !hasKeytool {
				log.Println(`Warning: "keytool" is not available, so the CA can't be automatically installed in Java's trust store! ⚠️`)
			} else if cacertsPath == "" {
				log.Printf(`Warning: there is no "cacerts" file in JAVA_HOME (%s), so the CA can't be installed in Java's trust store! ⚠️`, javaHome)
			} else {
				m.installJava()
				log.Println("The local CA is now installed in Java's trust store! ☕️")
			}
		}
	}
	log.Print("")
}

// uninstallSystem removes the CA from the system store. It is a package variable
// so that no test has to touch the real one.
var uninstallSystem = (*mkcert).uninstallPlatform

// uninstall goes through all the stores, also after a removal that failed, and
// only then ends mkcert with an error for it.
func (m *mkcert) uninstall() {
	anyFailed := false
	_, refused := nssStores() // nssAvailable does not count these
	if storeEnabled("nss") && (nssAvailable() || len(refused) > 0) {
		if hasCertutil {
			found, removed, unread, failed := m.uninstallNSS()
			anyFailed = failed > 0
			if removed > 0 && failed > 0 {
				log.Printf("The local CA is now uninstalled from some of the %s trust stores, but not from all. Look at the warnings above.", NSSBrowsers)
			} else if removed > 0 && unread > 0 {
				log.Printf("The local CA is now uninstalled from the %s trust store(s) that could be read. Look at the warning above for the others.", NSSBrowsers)
			} else if removed > 0 {
				log.Printf("The local CA is now uninstalled from the %s trust store(s)! 👋", NSSBrowsers)
			} else if found > 0 && unread == 0 && failed == 0 {
				log.Printf("Note: the local CA was not installed in the %s trust store(s).", NSSBrowsers)
			}
			if found > 0 {
				log.Print("")
			}
		} else if !nssUsesSystemStore {
			log.Print("")
			log.Printf(`Warning: "certutil" is not available, so the CA can't be automatically uninstalled from %s (if it was ever installed)! ⚠️`, NSSBrowsers)
			if CertutilInstallHelp != "" {
				log.Printf(`You can install "certutil" with "%s" and re-run "mkcert -uninstall" 👈`, CertutilInstallHelp)
			}
			log.Print("")
		}
	}
	if storeEnabled("java") && hasJava {
		if !hasKeytool {
			log.Print("")
			log.Println(`Warning: "keytool" is not available, so the CA can't be automatically uninstalled from Java's trust store (if it was ever installed)! ⚠️`)
			log.Print("")
		} else if cacertsPath == "" {
			log.Print("")
			log.Printf(`Warning: there is no "cacerts" file in JAVA_HOME (%s), so the CA can't be uninstalled from Java's trust store (if it was ever installed)! ⚠️`, javaHome)
			log.Print("")
		} else {
			if removed, failed := m.uninstallJava(); removed {
				log.Print("The local CA is now uninstalled from Java's trust store! 👋")
			} else if failed {
				anyFailed = true
			} else {
				log.Print("Note: the local CA was not installed in Java's trust store.")
			}
			log.Print("")
		}
	}
	if storeEnabled("system") && uninstallSystem(m) {
		log.Print("The local CA is now uninstalled from the system trust store(s)! 👋")
		log.Print("")
	}
	if anyFailed {
		log.Fatalln("ERROR: at least one removal failed, so the CA may still be trusted. Look at the warnings above.")
	}
}

func (m *mkcert) checkPlatform() bool {
	if m.ignoreCheckFailure {
		return true
	}

	// Since Go 1.27 these replace the Windows and macOS system stores, where the
	// CA is installed. Go reads them once, the first time it loads the roots.
	// Programs mkcert starts after this do not see them either.
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		os.Unsetenv("SSL_CERT_FILE")
		os.Unsetenv("SSL_CERT_DIR")
	}

	_, err := m.caCert.Verify(x509.VerifyOptions{})
	return err == nil
}

func storeEnabled(name string) bool {
	stores := os.Getenv("TRUST_STORES")
	if stores == "" {
		return true
	}
	for _, store := range strings.Split(stores, ",") {
		if strings.TrimSpace(store) == name {
			return true
		}
	}
	return false
}

func fatalIfErr(err error, msg string) {
	if err != nil {
		log.Fatalf("ERROR: %s: %s", msg, err)
	}
}

func fatalIfCmdErr(err error, cmd string, out []byte) {
	if err != nil {
		log.Fatalf("ERROR: failed to execute \"%s\": %s\n\n%s\n", cmd, err, out)
	}
}

func pathExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func binaryExists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

var sudoWarningOnce sync.Once

func commandWithSudo(cmd ...string) *exec.Cmd {
	if u, err := user.Current(); err == nil && u.Uid == "0" {
		return exec.Command(cmd[0], cmd[1:]...)
	}
	if !binaryExists("sudo") {
		sudoWarningOnce.Do(func() {
			log.Println(`Warning: "sudo" is not available, and mkcert is not running as root. The (un)install operation might fail. ⚠️`)
		})
		return exec.Command(cmd[0], cmd[1:]...)
	}
	return exec.Command("sudo", append([]string{"--prompt=Sudo password:", "--"}, cmd...)...)
}
