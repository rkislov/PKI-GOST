package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"net"
	"testing"
)

func TestACMEIdentifierTypes(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		dns, ip string
		ok      bool
	}{
		{"192.0.2.1", "", false}, {"", "192.0.2.1", true}, {"", "192.0.2.2", false},
		{"*.example.org", "", true}, {"example.org", "", false}, {"www.example.org", "", false},
	} {
		tmpl := new(x509.CertificateRequest)
		name := "192.0.2.1"
		if test.dns != "" {
			tmpl.DNSNames = []string{test.dns}
			if net.ParseIP(test.dns) == nil {
				name = "*.example.org"
			}
		} else {
			tmpl.IPAddresses = []net.IP{net.ParseIP(test.ip)}
		}
		der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = ReadACMERequest(der, []string{name}); (err == nil) != test.ok {
			t.Errorf("%v: %v", test, err)
		}
	}
	if _, err := ParseNames("*.example.org"); err == nil {
		t.Fatal("manual policy unexpectedly changed")
	}
	for _, bad := range []string{"localhost", "*.*.example.org", "*.org", "127.0.0.1", "169.254.169.254", "::ffff:192.0.2.1", "foo.onion"} {
		if ACMEIdentifierType(bad) != "" {
			t.Errorf("accepted %q", bad)
		}
	}
}
