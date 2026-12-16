// Package acmeproof shares the wire conventions used by the ACME server and client.
package acmeproof

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"net/netip"
	"strings"
)

// DNSAccount labels use the original account URL octets, including the port.
func TXT(method, account, name string) string {
	label := "_acme-challenge." + strings.TrimPrefix(name, "*.") + "."
	if method == "dns-account-01" {
		hash := sha256.Sum256([]byte(account))
		label = "_" + strings.ToLower(base32.StdEncoding.EncodeToString(hash[:10])) + "." + label
	}
	return label
}

// SNI returns the reverse address name for IP authorizations (RFC 8738).
func SNI(name string) string {
	ip, err := netip.ParseAddr(name)
	if err != nil {
		return name
	}
	if ip.Is4() {
		p := strings.Split(ip.String(), ".")
		return p[3] + "." + p[2] + "." + p[1] + "." + p[0] + ".in-addr.arpa"
	}
	h := hex.EncodeToString(ip.AsSlice())
	var b strings.Builder
	for i := len(h) - 1; i >= 0; i-- {
		b.WriteByte(h[i])
		b.WriteByte('.')
	}
	return b.String() + "ip6.arpa"
}
