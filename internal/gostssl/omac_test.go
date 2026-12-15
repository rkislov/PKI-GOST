//go:build gostssl && cgo

package gostssl

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"os"
	"testing"
)

// Generated with the independent legacy GOST ENGINE and -nokeys.
// The only encrypted content is one public certificate, with its OMAC last.
func TestKuznyechikOMACIntegrity(t *testing.T) {
	b, err := os.ReadFile("testdata/omac-cert.b64")
	if err != nil {
		t.Fatal(err)
	}
	data, err := base64.StdEncoding.DecodeString(string(b))
	if err != nil {
		t.Fatal(err)
	}
	pass := []byte("fixture")
	id, err := DecodePKCS12(data, pass)
	if err != nil {
		t.Fatal(err)
	}
	if len(id.Certificates) != 1 || len(id.PrivateKey) != 0 {
		t.Fatal("expected only the client certificate")
	}
	cert, err := x509.ParseCertificate(id.Certificates[0])
	if err != nil || cert.Subject.CommonName != "OMAC-Client" {
		t.Fatal("wrong certificate")
	}
	var outer pfxWithMAC
	if rest, err := asn1.Unmarshal(data, &outer); err != nil || len(rest) != 0 || outer.MAC.Iterations != 2048 || len(outer.MAC.Salt) != 8 {
		t.Fatal("unexpected PFX profile")
	}
	// Damage the encrypted OMAC alone. Recompute the outer MAC so only
	// verification of the inner tag can reject this unchanged certificate.
	outer.AuthSafe.FullBytes[len(outer.AuthSafe.FullBytes)-1] ^= 1
	outer.MAC = pfxMac{}
	raw, err := asn1.Marshal(outer)
	if err != nil {
		t.Fatal(err)
	}
	modified, err := authenticateTransportPFX(raw, pass)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodePKCS12(modified, pass); err == nil {
		t.Fatal("accepted an invalid inner OMAC")
	}
}
