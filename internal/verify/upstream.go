// SPDX-License-Identifier: MIT
package verify

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"net"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/rcvd-dns/rcvd/internal/config"
)

// UpstreamResult holds the verification outcome for one upstream server.
type UpstreamResult struct {
	Name          string
	Host          string
	Port          int
	Protocol      string // "DoQ", "DoT", "DoH"
	Success       bool
	Error         string
	TLSVersion    string
	ALPN          string
	CipherSuite   string
	Certs         []CertInfo
	ChainValid    bool
	HostnameValid bool
	DaysRemaining int
	Pinned        bool   // this upstream has a pinned_pubkey configured
	CertRejected  bool   // the dial failed because the CA-chain check rejected the certificate
	Addr          string // address the connection actually reached (host:port)
	DialHost      string // name or IP handed to the dialer, before resolution
}

// pinSkipped reports whether this result is a pinned upstream whose certificate was
// rejected by the CA-chain check. That is expected: the live path verifies it by SPKI
// pin, not CA chain, so it is reported as SKIPPED and does not fail the exit code.
// A pinned upstream that fails for any other reason (timeout, refused) still fails.
func (r UpstreamResult) pinSkipped() bool {
	return r.Pinned && !r.Success && r.CertRejected
}

// upstreamProtocol returns the protocol label for an upstream from its config, so the
// header line is labeled even when the probe fails before a handshake completes.
func upstreamProtocol(up config.UpstreamServer) string {
	switch {
	case up.DoQ:
		return "DoQ"
	case up.DoT:
		return "DoT"
	case up.DoH:
		return "DoH"
	}
	return ""
}

// isCertVerifyError reports whether a dial error came from certificate verification.
// The TLS dialers wrap *tls.CertificateVerificationError; quic-go flattens the TLS
// error into a CRYPTO_ERROR transport error that keeps only the message text, so the
// string check covers the DoQ path.
func isCertVerifyError(err error) bool {
	var cve *tls.CertificateVerificationError
	if errors.As(err, &cve) {
		return true
	}
	return strings.Contains(err.Error(), "tls: failed to verify certificate")
}

// CertInfo holds human-readable certificate details.
type CertInfo struct {
	Subject      string
	Issuer       string
	SANs         []string
	NotBefore    time.Time
	NotAfter     time.Time
	KeyAlgorithm string
	KeyDetail    string // e.g. "P-256", "RSA 2048"
	Fingerprint  string // SHA256 colon-hex
	SPKIPin      string // "sha256//BASE64" - ready to paste into a client's pinned_pubkey
}

// VerifyUpstreams probes each configured upstream and returns formatted output.
func VerifyUpstreams(ctx context.Context, configPath string, upstreams []config.UpstreamServer) (string, bool) {
	var results []UpstreamResult

	for _, up := range upstreams {
		var result *UpstreamResult
		var err error

		probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		dialHost := up.DialHost()

		if up.DoQ {
			result, err = probeDoQ(probeCtx, up.Host, dialHost, up.Port)
		} else if up.DoT {
			result, err = probeDoT(probeCtx, up.Host, dialHost, up.Port)
		} else if up.DoH {
			result, err = probeDoH(probeCtx, up.Host, dialHost, up.Port)
		}
		cancel()

		if err != nil {
			result = &UpstreamResult{
				Success:      false,
				Error:        err.Error(),
				CertRejected: isCertVerifyError(err),
			}
		}

		result.Name = up.Name
		result.Host = up.Host
		result.Port = up.Port
		result.Protocol = upstreamProtocol(up)
		result.Pinned = up.PinnedPubKey != ""
		result.DialHost = dialHost

		results = append(results, *result)
	}

	allOK := true
	for _, r := range results {
		if !r.Success && !r.pinSkipped() {
			allOK = false
			break
		}
	}

	return formatResults(configPath, results), allOK
}

// probeDoT connects via TLS (RFC 7858) and extracts the certificate chain.
// host is TLS ServerName for SNI; dialHost is the connection target (IP or hostname).
func probeDoT(ctx context.Context, host, dialHost string, port int) (*UpstreamResult, error) {
	addr := net.JoinHostPort(dialHost, fmt.Sprintf("%d", port))
	tlsConf := &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	}

	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 10 * time.Second},
		Config:    tlsConf,
	}

	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("TLS dial: %w", err)
	}
	defer conn.Close()

	tlsConn := conn.(*tls.Conn)
	state := tlsConn.ConnectionState()

	result := buildResult("DoT", host, port, state)
	result.Addr = conn.RemoteAddr().String()
	return result, nil
}

// probeDoQ connects via QUIC+TLS 1.3 (RFC 9250) and extracts the certificate chain.
// host is TLS ServerName for SNI; dialHost is the connection target (IP or hostname).
func probeDoQ(ctx context.Context, host, dialHost string, port int) (*UpstreamResult, error) {
	addr := net.JoinHostPort(dialHost, fmt.Sprintf("%d", port))
	tlsConf := &tls.Config{
		ServerName: host,
		NextProtos: []string{"doq"},
		MinVersion: tls.VersionTLS13,
	}

	quicConf := &quic.Config{
		MaxIdleTimeout: 10 * time.Second,
	}

	conn, err := quic.DialAddr(ctx, addr, tlsConf, quicConf)
	if err != nil {
		return nil, fmt.Errorf("QUIC dial: %w", err)
	}
	defer func() {
		_ = conn.CloseWithError(0, "verify complete")
	}()

	state := conn.ConnectionState().TLS

	result := buildResult("DoQ", host, port, state)
	result.Addr = conn.RemoteAddr().String()
	return result, nil
}

// probeDoH connects via TLS to the HTTPS port and extracts the certificate chain.
// We only need the TLS handshake - no HTTP request is sent.
// host is TLS ServerName for SNI; dialHost is the connection target (IP or hostname).
func probeDoH(ctx context.Context, host, dialHost string, port int) (*UpstreamResult, error) {
	addr := net.JoinHostPort(dialHost, fmt.Sprintf("%d", port))
	tlsConf := &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	}

	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 10 * time.Second},
		Config:    tlsConf,
	}

	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("TLS dial: %w", err)
	}
	defer conn.Close()

	tlsConn := conn.(*tls.Conn)
	state := tlsConn.ConnectionState()

	result := buildResult("DoH", host, port, state)
	result.Addr = conn.RemoteAddr().String()
	return result, nil
}

// buildResult constructs an UpstreamResult from a tls.ConnectionState.
func buildResult(protocol, host string, port int, state tls.ConnectionState) *UpstreamResult {
	result := &UpstreamResult{
		Host:        host,
		Port:        port,
		Protocol:    protocol,
		Success:     true,
		TLSVersion:  tls.VersionName(state.Version),
		CipherSuite: tls.CipherSuiteName(state.CipherSuite),
	}

	if state.NegotiatedProtocol != "" {
		result.ALPN = state.NegotiatedProtocol
	}

	// Extract certificate info
	result.Certs = extractCerts(state.PeerCertificates)

	// Chain validation - Go already verified this during handshake (InsecureSkipVerify=false),
	// but we verify again explicitly for the human-readable output.
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}

	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]

		// Build intermediate pool from chain
		intermediates := x509.NewCertPool()
		for _, cert := range state.PeerCertificates[1:] {
			intermediates.AddCert(cert)
		}

		_, verifyErr := leaf.Verify(x509.VerifyOptions{
			DNSName:       host,
			Roots:         roots,
			Intermediates: intermediates,
		})
		result.ChainValid = verifyErr == nil
		result.HostnameValid = leaf.VerifyHostname(host) == nil

		daysRemaining := time.Until(leaf.NotAfter).Hours() / 24
		result.DaysRemaining = int(math.Max(0, daysRemaining))
	}

	return result
}

// extractCerts parses x509 certificates into human-readable CertInfo structs.
func extractCerts(certs []*x509.Certificate) []CertInfo {
	var infos []CertInfo
	for _, cert := range certs {
		info := CertInfo{
			Subject:      cert.Subject.String(),
			Issuer:       cert.Issuer.String(),
			NotBefore:    cert.NotBefore,
			NotAfter:     cert.NotAfter,
			KeyAlgorithm: cert.PublicKeyAlgorithm.String(),
			Fingerprint:  fingerprint(cert),
			SPKIPin:      config.SPKIPin(cert),
		}

		// SANs: DNS names + IP addresses
		for _, dns := range cert.DNSNames {
			info.SANs = append(info.SANs, dns)
		}
		for _, ip := range cert.IPAddresses {
			info.SANs = append(info.SANs, ip.String())
		}

		// Key details
		switch pub := cert.PublicKey.(type) {
		case *ecdsa.PublicKey:
			info.KeyDetail = pub.Curve.Params().Name
		case *rsa.PublicKey:
			info.KeyDetail = fmt.Sprintf("RSA %d", pub.N.BitLen())
		default:
			info.KeyDetail = cert.PublicKeyAlgorithm.String()
		}

		infos = append(infos, info)
	}
	return infos
}

// fingerprint returns the SHA256 fingerprint of a DER-encoded certificate as base64.
// Matches the format used by OpenSSH since 6.8 (2015).
func fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// upstreamProbedLine renders the "Probed:" line for an upstream probe from the address the
// connection actually reached, not the configured name. A hostname is resolved by the OS
// (/etc/hosts first, then DNS), so the configured name alone cannot say where packets went;
// the socket's remote address can. A name that resolved back to this host is flagged, since
// the probe then checked a local listener and not the remote upstream. Returns "" when no
// connection was made.
func upstreamProbedLine(dialHost, remote string) string {
	if remote == "" {
		return ""
	}
	target := remote
	if dialHost != "" && net.ParseIP(dialHost) == nil {
		target = dialHost + " -> " + remote
	}
	host, _, err := net.SplitHostPort(remote)
	if ip := net.ParseIP(host); err == nil && ip != nil && isLocalIP(ip) {
		return fmt.Sprintf("  Probed:         %s (resolved to this host, not a remote server; check /etc/hosts)\n", target)
	}
	return fmt.Sprintf("  Probed:         %s (remote; left this host)\n", target)
}

// formatResults renders verification results as human-readable text.
func formatResults(configPath string, results []UpstreamResult) string {
	var b strings.Builder

	b.WriteString("RCVD Upstream TLS Verification (CA chain)\n")
	b.WriteString(fmt.Sprintf("  Config: %s\n", configPath))
	b.WriteByte('\n')

	for i, r := range results {
		// Index is 0-based and matches the [[upstreams]] order; it is the value an
		// operator passes to `--show-pin <index>`.
		b.WriteString(fmt.Sprintf("Upstream %d: %s [%s] %s:%d\n", i, r.Name, r.Protocol, r.Host, r.Port))
		if line := upstreamProbedLine(r.DialHost, r.Addr); line != "" {
			b.WriteString(line)
		}

		// This upstream is pin-verified in production (InsecureSkipVerify + SPKI
		// compare, resolver/pin.go), not CA-verified, so a CA-chain rejection here is
		// expected for a pin-only self-signed leg and does not mean the live path is
		// broken. Report it as SKIPPED, keep the raw error for reference, and steer the
		// operator to --verify-pin. --verify-upstream itself stays deliberately CA-only.
		if r.pinSkipped() {
			b.WriteString("  Connection:  SKIPPED - pinned upstream (CA check n/a); use --verify-pin\n")
			b.WriteString(fmt.Sprintf("               CA check: %s\n", r.Error))
			b.WriteByte('\n')
			continue
		}
		if !r.Success {
			b.WriteString(fmt.Sprintf("  Connection:  FAILED - %s\n", r.Error))
			if r.Pinned {
				b.WriteString("               (pinned upstream, but this is not a CA-chain rejection;\n")
				b.WriteString("                the server could not be reached, so --verify-pin will fail too)\n")
			}
			b.WriteByte('\n')
			continue
		}

		// Protocol line
		switch r.Protocol {
		case "DoQ":
			b.WriteString(fmt.Sprintf("  Protocol:       QUIC + %s (DoQ, RFC 9250)\n", r.TLSVersion))
		case "DoT":
			b.WriteString(fmt.Sprintf("  Protocol:       TCP + %s (DoT, RFC 7858)\n", r.TLSVersion))
		case "DoH":
			b.WriteString(fmt.Sprintf("  Protocol:       TCP + %s (DoH, RFC 8484)\n", r.TLSVersion))
		}

		if r.ALPN != "" {
			b.WriteString(fmt.Sprintf("  ALPN:           %s\n", r.ALPN))
		}
		b.WriteString(fmt.Sprintf("  Cipher Suite:   %s\n", r.CipherSuite))

		// Certificates
		for i, cert := range r.Certs {
			b.WriteByte('\n')

			label := "Intermediate"
			if i == 0 {
				label = "Leaf"
			}
			b.WriteString(fmt.Sprintf("  [%d] %s\n", i, label))
			b.WriteString(fmt.Sprintf("      Subject:      %s\n", cert.Subject))
			b.WriteString(fmt.Sprintf("      Issuer:       %s\n", cert.Issuer))

			if len(cert.SANs) > 0 {
				b.WriteString(fmt.Sprintf("      SANs:         %s\n", strings.Join(cert.SANs, ", ")))
			}

			daysRemaining := int(math.Max(0, time.Until(cert.NotAfter).Hours()/24))
			b.WriteString(fmt.Sprintf("      Valid:        %s - %s (%d days remaining)\n",
				cert.NotBefore.Format("2006-01-02"),
				cert.NotAfter.Format("2006-01-02"),
				daysRemaining,
			))

			b.WriteString(fmt.Sprintf("      Key:          %s %s\n", cert.KeyAlgorithm, cert.KeyDetail))

			if i == 0 {
				b.WriteString(fmt.Sprintf("      Fingerprint:  %s\n", cert.Fingerprint))
				// SPKI pin of the leaf key. Only shown when this upstream actually has a
				// pinned_pubkey configured; for an unpinned public resolver, printing a
				// computed pin misleadingly implies pinning is in force when it is not.
				// To get a pin for a currently-unpinned upstream, use
				// `--show-pin <index>`. The pin survives cert re-issue with the same keypair.
				if r.Pinned {
					b.WriteString(fmt.Sprintf("      SPKI pin:     %s\n", cert.SPKIPin))
				}
			}
		}

		// Summary assertions
		b.WriteByte('\n')
		if r.ChainValid {
			b.WriteString("  Chain:     Verified against system CA bundle\n")
		} else {
			b.WriteString("  Chain:     FAILED - certificate chain does not verify\n")
		}
		if r.HostnameValid {
			b.WriteString(fmt.Sprintf("  Hostname:  %s matches certificate SANs\n", r.Host))
		} else {
			b.WriteString(fmt.Sprintf("  Hostname:  FAILED - %s does not match certificate SANs\n", r.Host))
		}
		if r.DaysRemaining > 30 {
			b.WriteString(fmt.Sprintf("  Expiry:    %d days remaining\n", r.DaysRemaining))
		} else if r.DaysRemaining > 0 {
			b.WriteString(fmt.Sprintf("  Expiry:    WARNING - only %d days remaining\n", r.DaysRemaining))
		} else {
			b.WriteString("  Expiry:    EXPIRED\n")
		}

		b.WriteByte('\n')
	}

	return b.String()
}

// protocolLabel returns a human-readable label for a protocol.
func protocolLabel(protocol string) string {
	switch protocol {
	case "DoQ":
		return "QUIC + TLS 1.3 (DoQ, RFC 9250)"
	case "DoT":
		return "TCP + TLS (DoT, RFC 7858)"
	case "DoH":
		return "TCP + TLS (DoH, RFC 8484)"
	default:
		return protocol
	}
}
