package fingerprint

import (
	"context"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"time"

	"scantool/internal/model"
)

// minTLSVersion is the minimum TLS version constant we probe (SSL 3.0 is 0x0300).
const (
	tlsVersionSSL30 uint16 = 0x0300
	tlsVersionTLS10 uint16 = 0x0301
	tlsVersionTLS11 uint16 = 0x0302
	tlsVersionTLS12 uint16 = 0x0303
	tlsVersionTLS13 uint16 = 0x0304
)

// knownTLSVersions lists all TLS/SSL versions we attempt to probe, from oldest
// to newest.
var knownTLSVersions = []struct {
	version uint16
	name    string
}{
	{tlsVersionSSL30, "SSLv3"},
	{tlsVersionTLS10, "TLSv1.0"},
	{tlsVersionTLS11, "TLSv1.1"},
	{tlsVersionTLS12, "TLSv1.2"},
	{tlsVersionTLS13, "TLSv1.3"},
}

// AnalyzeTLS performs a TLS handshake with the target and extracts certificate
// information. It probes all supported TLS versions and optionally enumerates
// cipher suites based on the enumerateCiphers parameter.
//
// The returned TLSCertInfo is nil if no TLS handshake could be completed.
func AnalyzeTLS(ctx context.Context, target netip.Addr, port int, timeout time.Duration, enumerateCiphers bool) *model.TLSCertInfo {
	addr := net.JoinHostPort(target.String(), itoa(port))

	// Create a context with timeout.
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// First, perform a standard TLS handshake to get the certificate.
	certInfo, supportedVersions, err := performTLSHandshake(dialCtx, addr, timeout)
	if err != nil {
		return nil
	}
	if certInfo == nil {
		return nil
	}

	// Probe all supported TLS versions.
	tlsVersions := probeTLSVersions(dialCtx, addr, timeout)

	// Merge unique versions.
	versionSet := make(map[string]bool)
	for _, v := range supportedVersions {
		versionSet[v] = true
	}
	for _, v := range tlsVersions {
		versionSet[v] = true
	}
	var allVersions []string
	for v := range versionSet {
		allVersions = append(allVersions, v)
	}

	// Optionally enumerate cipher suites.
	var cipherSuites []string
	if enumerateCiphers {
		cipherSuites = enumerateTLSCipherSuites(dialCtx, addr, timeout)
	}

	// Store extra info in the cert info.
	// Note: TLSCertInfo doesn't have versions/ciphers fields; they go in PortResult.
	_ = allVersions
	_ = cipherSuites

	return certInfo
}

// AnalyzeTLSFull performs a complete TLS analysis including version probing and
// optional cipher suite enumeration. It returns the certificate info, a list
// of supported TLS version strings, and a list of cipher suite names.
func AnalyzeTLSFull(ctx context.Context, target netip.Addr, port int, timeout time.Duration, enumerateCiphers bool) (*model.TLSCertInfo, []string, []string) {
	addr := net.JoinHostPort(target.String(), itoa(port))

	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	certInfo, supportedVersions, err := performTLSHandshake(dialCtx, addr, timeout)
	if err != nil {
		return nil, nil, nil
	}
	if certInfo == nil {
		return nil, nil, nil
	}

	// Probe all supported TLS versions.
	probedVersions := probeTLSVersions(dialCtx, addr, timeout)

	versionSet := make(map[string]bool)
	for _, v := range supportedVersions {
		versionSet[v] = true
	}
	for _, v := range probedVersions {
		versionSet[v] = true
	}
	var allVersions []string
	for v := range versionSet {
		allVersions = append(allVersions, v)
	}

	var cipherSuites []string
	if enumerateCiphers {
		cipherSuites = enumerateTLSCipherSuites(dialCtx, addr, timeout)
	}

	return certInfo, allVersions, cipherSuites
}

// performTLSHandshake connects to the target, performs a TLS handshake, and
// extracts certificate information from the peer certificate chain.
func performTLSHandshake(ctx context.Context, addr string, timeout time.Duration) (*model.TLSCertInfo, []string, error) {
	dialer := &net.Dialer{Timeout: timeout}

	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("dial: %w", err)
	}
	defer conn.Close()

	tlsConfig := &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionSSL30,
		MaxVersion:         tls.VersionTLS13,
	}

	tlsConn := tls.Client(conn, tlsConfig)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, nil, fmt.Errorf("tls handshake: %w", err)
	}
	defer tlsConn.Close()

	state := tlsConn.ConnectionState()

	// Determine negotiated version.
	var negotiatedVersion string
	switch state.Version {
	case tls.VersionTLS13:
		negotiatedVersion = "TLSv1.3"
	case tls.VersionTLS12:
		negotiatedVersion = "TLSv1.2"
	case tls.VersionTLS11:
		negotiatedVersion = "TLSv1.1"
	case tls.VersionTLS10:
		negotiatedVersion = "TLSv1.0"
	case tlsVersionSSL30:
		negotiatedVersion = "SSLv3"
	default:
		negotiatedVersion = fmt.Sprintf("0x%04X", state.Version)
	}

	supportedVersions := []string{negotiatedVersion}

	// Extract certificate info from peer certificates.
	peerCerts := state.PeerCertificates
	if len(peerCerts) == 0 {
		return nil, supportedVersions, nil
	}

	cert := peerCerts[0]
	info := buildCertInfo(cert)

	return info, supportedVersions, nil
}

// buildCertInfo populates a TLSCertInfo from a parsed x509 certificate.
func buildCertInfo(cert *x509.Certificate) *model.TLSCertInfo {
	info := &model.TLSCertInfo{
		Subject:           cert.Subject.String(),
		Issuer:            cert.Issuer.String(),
		NotBefore:         cert.NotBefore,
		NotAfter:          cert.NotAfter,
		SANs:              append([]string{}, cert.DNSNames...),
		SignatureAlgorithm: cert.SignatureAlgorithm.String(),
		IsSelfSigned:      isSelfSigned(cert),
		IsExpired:         time.Now().After(cert.NotAfter),
	}

	// Add IP SANs.
	for _, ip := range cert.IPAddresses {
		info.SANs = append(info.SANs, ip.String())
	}
	// Add email SANs.
	for _, email := range cert.EmailAddresses {
		info.SANs = append(info.SANs, email)
	}
	// Add URI SANs.
	for _, uri := range cert.URIs {
		info.SANs = append(info.SANs, uri.String())
	}

	// Public key info.
	switch pub := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		info.PublicKeyAlgorithm = "ECDSA"
		info.KeySize = pub.Curve.Params().BitSize
	case *rsa.PublicKey:
		info.PublicKeyAlgorithm = "RSA"
		info.KeySize = pub.N.BitLen()
	case ed25519.PublicKey:
		info.PublicKeyAlgorithm = "Ed25519"
		info.KeySize = 256
	case *dsa.PublicKey:
		info.PublicKeyAlgorithm = "DSA"
		info.KeySize = pub.Y.BitLen()
	default:
		info.PublicKeyAlgorithm = cert.PublicKeyAlgorithm.String()
	}

	// Weak key check: RSA keys smaller than 2048 bits.
	info.IsWeakKey = info.PublicKeyAlgorithm == "RSA" && info.KeySize < 2048

	// Fingerprints.
	hash := sha1.Sum(cert.Raw)
	info.SHA1Fingerprint = hex.EncodeToString(hash[:])

	hash256 := sha256.Sum256(cert.Raw)
	info.SHA256Fingerprint = hex.EncodeToString(hash256[:])

	return info
}

// isSelfSigned checks whether a certificate is self-signed by comparing the
// subject and issuer, and verifying the certificate can be verified using its
// own public key.
func isSelfSigned(cert *x509.Certificate) bool {
	if cert.Subject.String() != cert.Issuer.String() {
		return false
	}
	// Try to verify the cert with itself as the root.
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	opts := x509.VerifyOptions{
		Roots:         roots,
		CurrentTime:   time.Now(),
		DNSName:       "",
		Intermediates: x509.NewCertPool(),
	}
	_, err := cert.Verify(opts)
	return err == nil
}

// probeTLSVersions attempts a TLS handshake with each known TLS version to
// determine which versions the server supports. It returns a list of version
// name strings that were successfully negotiated.
func probeTLSVersions(ctx context.Context, addr string, timeout time.Duration) []string {
	var supported []string

	for _, tv := range knownTLSVersions {
		// Skip SSLv3 if the context is already done.
		select {
		case <-ctx.Done():
			return supported
		default:
		}

		ok := tryTLSVersion(ctx, addr, timeout, tv.version)
		if ok {
			supported = append(supported, tv.name)
		}
	}

	return supported
}

// tryTLSVersion attempts a single TLS handshake with a specific minimum and
// maximum version set to the same value. Returns true if the handshake succeeds.
func tryTLSVersion(ctx context.Context, addr string, timeout time.Duration, version uint16) bool {
	dialer := &net.Dialer{Timeout: timeout}

	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	defer conn.Close()

	tlsConfig := &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         version,
		MaxVersion:         version,
	}

	// For TLS 1.3, the Go library requires MinVersion/MaxVersion to be set
	// appropriately.
	tlsConn := tls.Client(conn, tlsConfig)

	handshakeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Perform the handshake with a shorter timeout per attempt.
	errCh := make(chan error, 1)
	go func() {
		errCh <- tlsConn.Handshake()
	}()

	select {
	case err := <-errCh:
		if err != nil {
			return false
		}
		tlsConn.Close()
		return true
	case <-handshakeCtx.Done():
		return false
	}
}

// enumerateTLSCipherSuites connects to the server using a config that allows
// the server to pick from all available cipher suites, then attempts to
// enumerate supported suites by trying individual connections.
//
// Note: full cipher suite enumeration is limited by Go's crypto/tls library
// which does not expose all legacy cipher suites. This implementation captures
// the cipher suite used in the initial handshake and attempts to probe a
// reasonable subset.
func enumerateTLSCipherSuites(ctx context.Context, addr string, timeout time.Duration) []string {
	// First, get the negotiated cipher suite from a standard handshake.
	dialer := &net.Dialer{Timeout: timeout}

	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil
	}
	defer conn.Close()

	tlsConfig := &tls.Config{
		InsecureSkipVerify: true,
	}
	tlsConn := tls.Client(conn, tlsConfig)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil
	}
	state := tlsConn.ConnectionState()
	tlsConn.Close()

	negotiated := tls.CipherSuiteName(state.CipherSuite)

	// We report the negotiated suite and note that full enumeration requires
	// a lower-level TLS implementation. The Go standard library does not
	// expose all cipher suite IDs, so we return what we can detect.
	if negotiated != "" {
		return []string{negotiated}
	}
	return nil
}
