package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"net/netip"
	"slices"
	"testing"

	"github.com/rkislov/PKI-GOST/internal/acmeproof"
	"golang.org/x/crypto/acme"
)

func TestProofs(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &acme.Client{Key: key}
	for _, name := range []string{"www.example.org", "192.0.2.1", "2001:db8::1"} {
		token := acmeToken()
		expected, err := c.HTTP01ChallengeResponse(token)
		if err != nil {
			t.Fatal(err)
		}
		pair, err := c.TLSALPN01ChallengeCert(token, name)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		if !validProof(cert, name, expected) || validProof(cert, name, expected+"x") || validProof(cert, "other.example.org", expected) {
			t.Fatal(name)
		}
		for i, ext := range cert.Extensions {
			if ext.Id.String() == "1.3.6.1.5.5.7.1.31" {
				cert.Extensions[i].Critical = false
			}
		}
		if validProof(cert, name, expected) {
			t.Fatal("accepted non-critical acmeIdentifier")
		}
	}
	if acmeproof.SNI("192.0.2.1") != "1.2.0.192.in-addr.arpa" || acmeproof.SNI("2001:db8::1") != "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa" {
		t.Fatal("IP SNI")
	}
	if acmeproof.TXT("dns-account-01", "https://example.org/acme/account/123", "*.example.org") != "_h4zkpj5cr6ft7mqa._acme-challenge.example.org." {
		t.Fatal("account label")
	}
}

func TestMethodPolicy(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.1")
	addr := []netip.Addr{ip}
	c := ACMEClient{DNSNames: []string{"*.example.org", "a.example.org"}, IPAddresses: addr, HTTPIPs: addr, TLSIPs: addr, DNS01: true, DNSAccount: true}
	for name, want := range map[string][]string{
		"a.example.org": {"dns-01", "dns-account-01", "http-01", "tls-alpn-01"},
		"*.example.org": {"dns-01", "dns-account-01"},
		"b.example.org": nil, "example.org": nil, "192.0.2.2": nil,
		"192.0.2.1": {"http-01", "tls-alpn-01"},
	} {
		if got := c.methods(name); !slices.Equal(got, want) {
			t.Errorf("%s: %v", name, got)
		}
	}
}
