//go:build gostssl && cgo

package pki

import (
	"bytes"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestImportKuznyechikOMAC(t *testing.T) {
	dir := os.Getenv("CUS_GOST_OMAC_FIXTURES")
	if dir == "" {
		t.Skip("run packaging/test-omac.sh with a GOST engine")
	}
	path := filepath.Join(dir, "client8.pfx")
	if _, err := OpenPFX(path, []byte("wrong")); err == nil {
		t.Fatal("accepted wrong password")
	}
	p, err := OpenPFX(path, []byte("fixture"))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	data, err := os.ReadFile(filepath.Join(dir, "expected.pem"))
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := pem.Decode(data)
	if cert == nil || !bytes.Equal(p.CertificateDER(), cert.Bytes) || !p.HasKey() {
		t.Fatal("invalid client identity")
	}
	chain, err := p.ParseCertificates()
	if err != nil || len(chain) != 2 {
		t.Fatalf("expected a client and CA: %v", err)
	}
	ca, err := ExportCA(chain)
	if err != nil || ca != chain[1] {
		t.Fatalf("issuer: %v", err)
	}
	if _, err := ExportCA(chain[:1]); err == nil {
		t.Fatal("selected leaf as its own issuer")
	}
	path = filepath.Join(t.TempDir(), "ca.pub.pem")
	if err := ExportCertificatePart(path, ca, PublicKeyPEMFormat, false); err != nil {
		t.Fatal(err)
	}
	actual, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := os.ReadFile(filepath.Join(dir, "ca.pub.pem"))
	if err != nil || !bytes.Equal(actual, expected) {
		t.Fatalf("OpenSSL CA public key mismatch: %v", err)
	}
	verifyTK26RoundTrip(t, p)
}
