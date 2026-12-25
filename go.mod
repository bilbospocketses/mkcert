module github.com/bilbospocketses/mkcert

go 1.27.0

toolchain go1.27.5

// Look for the CA in the system store on Windows and macOS even when
// SSL_CERT_FILE or SSL_CERT_DIR is set. Since Go 1.27 they replace that store,
// so an installed CA would seem to be missing.
godebug x509sslcertoverrideplatform=0

require (
	golang.org/x/net v0.65.0
	golang.org/x/sys v0.51.0
	howett.net/plist v1.0.1
	software.sslmate.com/src/go-pkcs12 v0.8.0
)

require (
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/text v0.45.0 // indirect
)
