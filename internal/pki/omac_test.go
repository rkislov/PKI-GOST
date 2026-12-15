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
	verifyTK26RoundTrip(t, p)
}
