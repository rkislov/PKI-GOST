package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/rkislov/PKI-GOST/internal/acmeproof"
	"golang.org/x/crypto/acme"
)

// The challenge is self-signed. Its proof is the critical acmeIdentifier
// and exact singleton SAN, not a chain to a public TLS root (RFC 8737).
func verifyALPN(ctx context.Context, ip netip.Addr, name, expected string) bool {
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 3 * time.Second}, Config: &tls.Config{
		MinVersion: tls.VersionTLS12, ServerName: acmeproof.SNI(name), NextProtos: []string{acme.ALPNProto},
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.NegotiatedProtocol != acme.ALPNProto || len(cs.PeerCertificates) != 1 || !validProof(cs.PeerCertificates[0], name, expected) {
				return x509.CertificateInvalidError{Reason: x509.NameMismatch}
			}
			return nil
		},
	}}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), "443"))
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func validProof(cert *x509.Certificate, name, expected string) bool {
	if !bytes.Equal(cert.RawSubject, cert.RawIssuer) || cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil {
		return false
	}
	digest := sha256.Sum256([]byte(expected))
	value, _ := asn1.Marshal(digest[:])
	var san, proof bool
	for _, ext := range cert.Extensions {
		switch ext.Id.String() {
		case "2.5.29.17":
			var items []asn1.RawValue
			rest, err := asn1.Unmarshal(ext.Value, &items)
			if err != nil || len(rest) != 0 || len(items) != 1 || items[0].Class != 2 || items[0].IsCompound {
				return false
			}
			item := items[0]
			if ip, e := netip.ParseAddr(name); e == nil {
				san = item.Tag == 7 && bytes.Equal(item.Bytes, ip.AsSlice())
			} else {
				san = item.Tag == 2 && strings.EqualFold(string(item.Bytes), name)
			}
		case "1.3.6.1.5.5.7.1.31":
			proof = ext.Critical && bytes.Equal(ext.Value, value)
		}
	}
	return san && proof
}
