// Copyright 2018 The mkcert Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/mail"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

var userAndHostname string

func init() {
	u, err := user.Current()
	if err == nil {
		userAndHostname = u.Username + "@"
	}
	if h, err := os.Hostname(); err == nil {
		userAndHostname += h
	}
	if err == nil && u.Name != "" && u.Name != u.Username {
		userAndHostname += " (" + u.Name + ")"
	}
}

func (m *mkcert) makeCert(hosts []string) {
	if m.caKey == nil {
		log.Fatalln("ERROR: can't create new certificates because the CA key (rootCA-key.pem) is missing")
	}

	priv, err := m.generateKey()
	fatalIfErr(err, "failed to generate certificate key")
	pub := priv.(crypto.Signer).Public()

	expiration := m.leafExpiration()

	tpl := &x509.Certificate{
		SerialNumber: randomSerialNumber(),
		Subject: pkix.Name{
			Organization:       []string{"mkcert development certificate"},
			OrganizationalUnit: []string{userAndHostname},
		},

		NotBefore: time.Now(), NotAfter: expiration,

		KeyUsage: leafKeyUsage(pub),
	}

	for _, h := range hosts {
		addSAN(tpl, h)
	}

	if m.client {
		tpl.ExtKeyUsage = append(tpl.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
	}
	if len(tpl.IPAddresses) > 0 || len(tpl.DNSNames) > 0 || len(tpl.URIs) > 0 {
		tpl.ExtKeyUsage = append(tpl.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
	}
	if len(tpl.EmailAddresses) > 0 {
		addEmailUsage(tpl, pub)
	}

	// IIS (the main target of PKCS #12 files), only shows the deprecated
	// Common Name in the UI. See issue #115.
	if m.pkcs12 {
		tpl.Subject.CommonName = hosts[0]
	}

	cert, err := x509.CreateCertificate(rand.Reader, tpl, m.caCert, pub, m.caKey)
	fatalIfErr(err, "failed to generate certificate")

	certFile, keyFile, p12File := m.fileNames(hosts)

	if !m.pkcs12 {
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})
		privDER, err := x509.MarshalPKCS8PrivateKey(priv)
		fatalIfErr(err, "failed to encode certificate key")
		privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})

		if certFile == keyFile {
			err = os.WriteFile(keyFile, append(certPEM, privPEM...), 0600)
			fatalIfErr(err, "failed to save certificate and key")
		} else {
			err = os.WriteFile(certFile, certPEM, 0644)
			fatalIfErr(err, "failed to save certificate")
			err = os.WriteFile(keyFile, privPEM, 0600)
			fatalIfErr(err, "failed to save certificate key")
		}
	} else {
		domainCert, err := x509.ParseCertificate(cert)
		fatalIfErr(err, "failed to parse generated certificate")
		// AES-256 and SHA-256, readable by OpenSSL 1.1.1, Java 12 and Windows
		// Server 2019 or later. Named by year rather than pkcs12.Modern, which
		// may change its algorithms in a dependency update.
		pfxData, err := pkcs12.Modern2023.Encode(priv, domainCert, []*x509.Certificate{m.caCert}, "changeit")
		fatalIfErr(err, "failed to generate PKCS#12")
		err = os.WriteFile(p12File, pfxData, 0600)
		fatalIfErr(err, "failed to save PKCS#12")
	}

	m.printHosts(hosts)

	if !m.pkcs12 {
		if certFile == keyFile {
			log.Printf("\nThe certificate and key are at \"%s\" ✅\n\n", certFile)
		} else {
			log.Printf("\nThe certificate is at \"%s\" and the key at \"%s\" ✅\n\n", certFile, keyFile)
		}
	} else {
		log.Printf("\nThe PKCS#12 bundle is at \"%s\" ✅\n", p12File)
		log.Printf("\nThe PKCS#12 encryption password is the often hardcoded default \"changeit\" ℹ️\n\n")
	}

	log.Printf("It will expire on %s 🗓\n\n", expiration.Format("2 January 2006"))
}

// leafKeyUsage returns the key usages that fit a leaf's public key.
// keyEncipherment means RSA key transport, which no other key type can do, and
// RFC 8813 forbids it on an elliptic curve certificate.
func leafKeyUsage(pub crypto.PublicKey) x509.KeyUsage {
	if _, ok := pub.(*rsa.PublicKey); ok {
		return x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature
	}
	return x509.KeyUsageDigitalSignature
}

// addEmailUsage lets a certificate sign mail and, where its key type can,
// receive encrypted mail. That takes keyEncipherment with an RSA key, which
// leafKeyUsage sets, and keyAgreement with an elliptic curve key.
func addEmailUsage(tpl *x509.Certificate, pub crypto.PublicKey) {
	tpl.ExtKeyUsage = append(tpl.ExtKeyUsage, x509.ExtKeyUsageEmailProtection)
	if _, ok := pub.(*ecdsa.PublicKey); ok {
		tpl.KeyUsage |= x509.KeyUsageKeyAgreement
	}
}

// addSAN adds a name that normalizeName accepted to the matching SAN field.
func addSAN(tpl *x509.Certificate, h string) {
	if ip := net.ParseIP(h); ip != nil {
		tpl.IPAddresses = append(tpl.IPAddresses, ip)
	} else if email, err := mail.ParseAddress(h); err == nil && email.Address == h {
		tpl.EmailAddresses = append(tpl.EmailAddresses, h)
	} else if uriName, err := url.Parse(h); err == nil && uriName.Scheme != "" && uriName.Host != "" {
		tpl.URIs = append(tpl.URIs, uriName)
	} else {
		tpl.DNSNames = append(tpl.DNSNames, h)
	}
}

func (m *mkcert) printHosts(hosts []string) {
	secondLvlWildcardRegexp := regexp.MustCompile(`(?i)^\*\.[0-9a-z_-]+$`)
	log.Printf("\nCreated a new certificate valid for the following names 📜")
	for _, h := range hosts {
		log.Printf(" - %q", h)
		if secondLvlWildcardRegexp.MatchString(h) {
			log.Printf("   Warning: many browsers don't support second-level wildcards like %q ⚠️", h)
		}
	}

	for _, h := range hosts {
		if strings.HasPrefix(h, "*.") {
			log.Printf("\nReminder: X.509 wildcards only go one level deep, so this won't match a.b.%s ℹ️", h[2:])
			break
		}
	}
}

// generateKey makes a CA or leaf key of the type the flags ask for.
func (m *mkcert) generateKey() (crypto.PrivateKey, error) {
	switch {
	case m.rsa:
		return rsa.GenerateKey(rand.Reader, 3072)
	case m.mldsa:
		return mldsa.GenerateKey(mldsa.MLDSA87())
	default:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	}
}

// noteKeyType tells the user what the key types in play mean for clients.
func (m *mkcert) noteKeyType() {
	ca := m.caCert.PublicKeyAlgorithm
	if m.mldsa {
		log.Printf("Note: ML-DSA is experimental. Firefox does not accept it, and other software may not either.")
	} else if ca == x509.MLDSA {
		log.Printf("Note: the CA in %q uses ML-DSA, which is experimental. Firefox does not accept it, and other software may not either.", m.CAROOT)
	}
	if m.rsa && ca != x509.RSA || m.mldsa && ca != x509.MLDSA {
		log.Printf("Note: the CA in %q already exists and signs with its own %s key. For a CA of the type you asked for, set $CAROOT to an empty folder.", m.CAROOT, ca)
	}
	if curve := smallCurve(m.caCert.PublicKey); curve != "" {
		log.Printf("Note: the CA in %q has a key of type %s, which NIST recommends replacing now. For a CA with a stronger key, set $CAROOT to an empty folder.", m.CAROOT, curve)
	}
}

// smallCurve returns the name of pub's elliptic curve if it is smaller than 384
// bits, and "" for any other key. NIST deprecated those curves in December 2026.
func smallCurve(pub crypto.PublicKey) string {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if p := k.Curve.Params(); p.BitSize < 384 {
			return p.Name
		}
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return ""
}

// sanitizeFileName reduces a certificate subject to a single safe path element.
// Without it a URL-shaped argument -- which main.go's ladder accepts whenever
// url.Parse finds a scheme and a host -- carries "/" and ".." straight into the
// output path, writing key material outside the working directory while still
// exiting 0.
func sanitizeFileName(name string) string {
	name = strings.NewReplacer("/", "_", "\\", "_").Replace(name)
	// Each pass strictly shortens the string, so this terminates.
	for strings.Contains(name, "..") {
		name = strings.Replace(name, "..", "_", -1)
	}
	return name
}

func (m *mkcert) fileNames(hosts []string) (certFile, keyFile, p12File string) {
	// makeCertFromCSR builds hosts from the generated certificate's SANs, which
	// can legitimately come back empty. Indexing hosts[0] there is a panic.
	subject := "certificate"
	if len(hosts) > 0 {
		subject = hosts[0]
	}
	defaultName := strings.Replace(subject, ":", "_", -1)
	defaultName = strings.Replace(defaultName, "*", "_wildcard", -1)
	defaultName = sanitizeFileName(defaultName)
	if len(hosts) > 1 {
		defaultName += "+" + strconv.Itoa(len(hosts)-1)
	}
	if m.client {
		defaultName += "-client"
	}

	certFile = "./" + defaultName + ".pem"
	if m.certFile != "" {
		certFile = m.certFile
	}
	keyFile = "./" + defaultName + "-key.pem"
	if m.keyFile != "" {
		keyFile = m.keyFile
	}
	p12File = "./" + defaultName + ".p12"
	if m.p12File != "" {
		p12File = m.p12File
	}

	return
}

var (
	oidExtensionSubjectAltName   = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidExtensionBasicConstraints = asn1.ObjectIdentifier{2, 5, 29, 19}
)

// safeCSRExtensions filters the extensions a CSR requested before they are
// copied into a certificate signed by the local root.
//
// makeCertFromCSR passes csr.Extensions straight into tpl.ExtraExtensions, and
// the stdlib appends ExtraExtensions verbatim while suppressing any generated
// extension that shares an OID with one of them. makeCertFromCSR also never
// sets BasicConstraintsValid, which is the only gate on generating
// basicConstraints at all -- so a CSR asking for CA:TRUE previously got an
// intermediate CA signed by the local root, with nothing competing against it.
// Dropping basicConstraints means the CA-ness of a certificate is decided here
// and not by whoever wrote the CSR.
func safeCSRExtensions(exts []pkix.Extension) []pkix.Extension {
	out := make([]pkix.Extension, 0, len(exts))
	for _, e := range exts {
		if e.Id.Equal(oidExtensionBasicConstraints) {
			continue
		}
		out = append(out, e)
	}
	return out
}

func randomSerialNumber() *big.Int {
	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	fatalIfErr(err, "failed to generate serial number")
	return serialNumber
}

func (m *mkcert) makeCertFromCSR() {
	if m.caKey == nil {
		log.Fatalln("ERROR: can't create new certificates because the CA key (rootCA-key.pem) is missing")
	}

	csrPEMBytes, err := os.ReadFile(m.csrPath)
	fatalIfErr(err, "failed to read the CSR")
	csrPEM, _ := pem.Decode(csrPEMBytes)
	if csrPEM == nil {
		log.Fatalln("ERROR: failed to read the CSR: unexpected content")
	}
	if csrPEM.Type != "CERTIFICATE REQUEST" &&
		csrPEM.Type != "NEW CERTIFICATE REQUEST" {
		log.Fatalln("ERROR: failed to read the CSR: expected CERTIFICATE REQUEST, got " + csrPEM.Type)
	}
	csr, err := x509.ParseCertificateRequest(csrPEM.Bytes)
	fatalIfErr(err, "failed to parse the CSR")
	fatalIfErr(csr.CheckSignature(), "invalid CSR signature")
	if curve := smallCurve(csr.PublicKey); curve != "" {
		log.Printf("Note: the CSR has a key of type %s, which NIST recommends replacing now. Use a P-384 key instead if you can.", curve)
	}

	expiration := m.leafExpiration()
	tpl := &x509.Certificate{
		SerialNumber:    randomSerialNumber(),
		Subject:         csr.Subject,
		ExtraExtensions: safeCSRExtensions(csr.Extensions), // requested SANs, KUs and EKUs, minus basicConstraints

		NotBefore: time.Now(), NotAfter: expiration,

		// If the CSR does not set KUs and EKUs, fix it up as Apple platforms
		// require serverAuth for TLS. Otherwise, this will get overridden.
		KeyUsage:    leafKeyUsage(csr.PublicKey),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	// Likewise, if the CSR does not request a SAN extension, use the Common
	// Name, as that field does not work in modern browsers.
	if !slices.ContainsFunc(csr.Extensions, func(e pkix.Extension) bool {
		return e.Id.Equal(oidExtensionSubjectAltName)
	}) {
		if name, err := normalizeName(csr.Subject.CommonName); err == nil {
			addSAN(tpl, name)
		} else {
			log.Printf("Warning: the CSR requests no names and its Common Name %q is not one, so TLS clients will not accept this certificate for any server", csr.Subject.CommonName)
		}
	}

	if m.client {
		tpl.ExtKeyUsage = append(tpl.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
	}
	if len(csr.EmailAddresses)+len(tpl.EmailAddresses) > 0 {
		addEmailUsage(tpl, csr.PublicKey)
	}

	cert, err := x509.CreateCertificate(rand.Reader, tpl, m.caCert, csr.PublicKey, m.caKey)
	fatalIfErr(err, "failed to generate certificate")
	c, err := x509.ParseCertificate(cert)
	fatalIfErr(err, "failed to parse generated certificate")

	var hosts []string
	hosts = append(hosts, c.DNSNames...)
	hosts = append(hosts, c.EmailAddresses...)
	for _, ip := range c.IPAddresses {
		hosts = append(hosts, ip.String())
	}
	for _, uri := range c.URIs {
		hosts = append(hosts, uri.String())
	}
	certFile, _, _ := m.fileNames(hosts)

	err = os.WriteFile(certFile, pem.EncodeToMemory(
		&pem.Block{Type: "CERTIFICATE", Bytes: cert}), 0644)
	fatalIfErr(err, "failed to save certificate")

	m.printHosts(hosts)

	log.Printf("\nThe certificate is at \"%s\" ✅\n\n", certFile)

	log.Printf("It will expire on %s 🗓\n\n", expiration.Format("2 January 2006"))
}

// loadCA will load or create the CA at CAROOT.
func (m *mkcert) loadCA() {
	if !pathExists(filepath.Join(m.CAROOT, rootName)) {
		fatalIfErr(checkNoOrphanedKey(m.CAROOT), "can't create a new CA")
		m.newCA()
	} else {
		// These describe a CA being created. Staying silent would leave the
		// user believing that an unconstrained CA is constrained.
		if m.nameConstraints != "" {
			log.Printf("Warning: -name-constraints has no effect, because the CA in %q already exists", m.CAROOT)
		}
		if m.caName != "" {
			log.Printf("Warning: -ca-name has no effect, because the CA in %q already exists", m.CAROOT)
		}
	}

	certPEMBlock, err := os.ReadFile(filepath.Join(m.CAROOT, rootName))
	fatalIfErr(err, "failed to read the CA certificate")
	certDERBlock, _ := pem.Decode(certPEMBlock)
	if certDERBlock == nil || certDERBlock.Type != "CERTIFICATE" {
		log.Fatalln("ERROR: failed to read the CA certificate: unexpected content")
	}
	m.caCert, err = x509.ParseCertificate(certDERBlock.Bytes)
	fatalIfErr(err, "failed to parse the CA certificate")

	if !pathExists(filepath.Join(m.CAROOT, rootKeyName)) {
		return // keyless mode, where only -install works
	}

	keyPEMBlock, err := os.ReadFile(filepath.Join(m.CAROOT, rootKeyName))
	fatalIfErr(err, "failed to read the CA key")
	keyDERBlock, _ := pem.Decode(keyPEMBlock)
	if keyDERBlock == nil || keyDERBlock.Type != "PRIVATE KEY" {
		log.Fatalln("ERROR: failed to read the CA key: unexpected content")
	}
	m.caKey, err = x509.ParsePKCS8PrivateKey(keyDERBlock.Bytes)
	fatalIfErr(err, "failed to parse the CA key")
}

// checkNoOrphanedKey reports a CA key whose certificate is missing. newCA would
// otherwise overwrite that key, or fail on its read-only mode with an error
// that does not say what is wrong.
func checkNoOrphanedKey(caRoot string) error {
	keyPath := filepath.Join(caRoot, rootKeyName)
	if !pathExists(keyPath) {
		return nil
	}
	return fmt.Errorf("%q exists but %s does not; restore the certificate, or delete the key to start over", keyPath, rootName)
}

func (m *mkcert) newCA() {
	priv, err := m.generateKey()
	fatalIfErr(err, "failed to generate the CA key")
	pub := priv.(crypto.Signer).Public()

	spkiASN1, err := x509.MarshalPKIXPublicKey(pub)
	fatalIfErr(err, "failed to encode public key")

	var spki struct {
		Algorithm        pkix.AlgorithmIdentifier
		SubjectPublicKey asn1.BitString
	}
	_, err = asn1.Unmarshal(spkiASN1, &spki)
	fatalIfErr(err, "failed to decode public key")

	// RFC 7093 method 1: the leftmost 160 bits of the SHA-256 hash.
	skid := sha256.Sum256(spki.SubjectPublicKey.Bytes)

	tpl, err := m.newCATemplate(skid[:20])
	fatalIfErr(err, "failed to build the CA certificate template")

	// Constraining one name type leaves the other wide open, and a half-
	// constrained CA is more dangerous than an unconstrained one because it
	// looks protected. Say so rather than let it pass quietly.
	if m.nameConstraints != "" {
		switch {
		case len(tpl.PermittedIPRanges) == 0:
			log.Printf("Warning: these name constraints cover DNS names only, so this CA can still sign ANY IP address")
		case len(tpl.PermittedDNSDomains) == 0:
			log.Printf("Warning: these name constraints cover IP addresses only, so this CA can still sign ANY DNS name")
		}
	}

	cert, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
	fatalIfErr(err, "failed to generate CA certificate")

	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	fatalIfErr(err, "failed to encode CA key")
	err = os.WriteFile(filepath.Join(m.CAROOT, rootKeyName), pem.EncodeToMemory(
		&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}), 0400)
	fatalIfErr(err, "failed to save CA key")

	err = os.WriteFile(filepath.Join(m.CAROOT, rootName), pem.EncodeToMemory(
		&pem.Block{Type: "CERTIFICATE", Bytes: cert}), 0644)
	fatalIfErr(err, "failed to save CA certificate")

	log.Printf("Created a new local CA 💥\n")
}

// newCATemplate builds the CA certificate template. Split out of newCA so the
// subject and the name constraints can be exercised without writing a CAROOT.
func (m *mkcert) newCATemplate(skid []byte) (*x509.Certificate, error) {
	// Upstream #229/#260/#240: a root labelled "mkcert <user>@<host>" tells the
	// person being asked to trust it nothing about which application wanted it.
	organization, commonName := "mkcert development CA", "mkcert "+userAndHostname
	if m.caName != "" {
		organization, commonName = m.caName, m.caName
	}

	now := time.Now()
	expiration, err := caExpiration(now, m.mldsa)
	if err != nil {
		return nil, err
	}

	tpl := &x509.Certificate{
		SerialNumber: randomSerialNumber(),
		Subject: pkix.Name{
			Organization: []string{organization},
			// Deliberately kept even when -ca-name is set: this is how you tell
			// which user on which machine minted a root found in a trust store.
			OrganizationalUnit: []string{userAndHostname},

			// The CommonName is required by iOS to show the certificate in the
			// "Certificate Trust Settings" menu.
			// https://github.com/FiloSottile/mkcert/issues/47
			CommonName: commonName,
		},
		SubjectKeyId: skid,

		NotAfter:  expiration,
		NotBefore: now,

		KeyUsage: x509.KeyUsageCertSign,

		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}

	if m.nameConstraints != "" {
		dns, ips, err := parseNameConstraints(m.nameConstraints)
		if err != nil {
			return nil, err
		}
		// Despite the field name this marks the whole nameConstraints
		// extension critical, so a verifier that cannot understand it must
		// reject rather than ignore it.
		tpl.PermittedDNSDomainsCritical = true
		tpl.PermittedDNSDomains = dns
		tpl.PermittedIPRanges = ips
	}

	return tpl, nil
}

// classicalCAEnd is the last moment a new RSA or ECDSA CA may be valid. NIST
// plans to disallow both algorithms after 2032, and its page replaces the dates
// of IR 8547: https://csrc.nist.gov/projects/crypto-transitions
var classicalCAEnd = time.Date(2032, 12, 31, 23, 59, 59, 0, time.UTC)

// caExpiration returns a new CA's notAfter: 10 years, but no later than
// classicalCAEnd unless the CA has a quantum-safe key.
func caExpiration(now time.Time, quantumSafe bool) (time.Time, error) {
	expiration := now.UTC().AddDate(10, 0, 0)
	if quantumSafe || !expiration.After(classicalCAEnd) {
		return expiration, nil
	}
	if !now.Before(classicalCAEnd) {
		return time.Time{}, fmt.Errorf("an RSA or ECDSA CA can't be valid after %s, use -mldsa", classicalCAEnd.Format("2 January 2006"))
	}
	return classicalCAEnd, nil
}

// certExpiration returns a leaf certificate's notAfter. days <= 0 keeps
// upstream's 2 years and 3 months.
func certExpiration(now time.Time, days int) time.Time {
	if days > 0 {
		return now.AddDate(0, 0, days)
	}
	// Certificates last for 2 years and 3 months, which is always less than
	// 825 days, the limit that macOS/iOS apply to all certificates,
	// including custom roots. See https://support.apple.com/en-us/HT210176.
	return now.AddDate(2, 3, 0)
}

// leafExpiration returns a new leaf's notAfter: certExpiration's answer, or the
// CA's own notAfter if that comes first, since no client accepts a certificate
// after its issuer has expired. It fails if the CA already has.
func leafExpiration(now time.Time, days int, ca *x509.Certificate) (notAfter time.Time, capped bool, err error) {
	if now.After(ca.NotAfter) {
		return time.Time{}, false, fmt.Errorf("the local CA expired on %s", ca.NotAfter.Format("2 January 2006"))
	}
	if exp := certExpiration(now, days); !exp.After(ca.NotAfter) {
		return exp, false, nil
	}
	return ca.NotAfter, true, nil
}

func (m *mkcert) leafExpiration() time.Time {
	expiration, capped, err := leafExpiration(time.Now(), m.days, m.caCert)
	fatalIfErr(err, "can't create new certificates")
	if capped {
		log.Printf("Note: the certificate expires early, together with the local CA that signs it")
	}
	return expiration
}

// appleValidityLimitDays is the ceiling macOS and iOS apply to any certificate,
// locally-trusted roots included.
const appleValidityLimitDays = 825

func exceedsAppleLimit(days int) bool {
	return days >= appleValidityLimitDays
}

// constraintHostRegexp matches a DNS name usable as a constraint. Same shape as
// the hostname check in main.go, minus the wildcard: a constraint is a suffix,
// so "*.example.test" would be a category error rather than a broader rule.
var constraintHostRegexp = regexp.MustCompile(`(?i)^[0-9a-z_-]([0-9a-z._-]*[0-9a-z_-])?$`)

// parseNameConstraints splits a comma-separated constraint list into DNS
// suffixes and IP ranges. An entry containing "/" is read as CIDR, everything
// else as a DNS suffix.
//
// BOTH halves matter, and that is the whole point of the feature. X.509 applies
// name constraints PER NAME TYPE: constraining dNSName alone leaves iPAddress
// entirely unconstrained. Measured against upstream PR #657, which sets only
// PermittedDNSDomains -- a CA so constrained still happily signs 8.8.8.8. Since
// the subject here is usually a LAN IP, DNS-only constraints would be security
// theatre.
func parseNameConstraints(spec string) (dns []string, ips []*net.IPNet, err error) {
	if strings.TrimSpace(spec) == "" {
		return nil, nil, fmt.Errorf("no name constraints given")
	}
	for _, raw := range strings.Split(spec, ",") {
		entry := strings.TrimSpace(raw)
		switch {
		case entry == "":
			return nil, nil, fmt.Errorf("empty entry in name constraint list %q", spec)
		case strings.Contains(entry, "/"):
			_, ipNet, cidrErr := net.ParseCIDR(entry)
			if cidrErr != nil {
				return nil, nil, fmt.Errorf("invalid CIDR name constraint %q: %v", entry, cidrErr)
			}
			ips = append(ips, ipNet)
		case constraintHostRegexp.MatchString(entry):
			// The bare name permits the name itself; the leading dot permits
			// everything beneath it.
			dns = append(dns, entry, "."+entry)
		default:
			return nil, nil, fmt.Errorf("invalid DNS name constraint %q", entry)
		}
	}
	return dns, ips, nil
}

func (m *mkcert) caUniqueName() string {
	return "mkcert development CA " + m.caCert.SerialNumber.String()
}
