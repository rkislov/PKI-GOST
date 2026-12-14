//go:build gostssl && cgo

package pki

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestImportEmbeddedOpenSSLPFX(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl is required to generate the test container")
	}
	source, err := Open(filepath.Join(t.TempDir(), "authority"))
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	if err := source.InitializeWithAlgorithm("PFX fixture", 30, "", ECDSA); err != nil {
		t.Fatal(err)
	}
	key, err := source.PrivateKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath, keyPath, pfxPath := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca.key"), filepath.Join(dir, "ca.pfx")
	if err := Save(certPath, CertificatePEM(source.Authority().CertificateDER)); err != nil {
		t.Fatal(err)
	}
	if err := Save(keyPath, key); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(openssl, "pkcs12", "-export", "-in", certPath, "-inkey", keyPath,
		"-out", pfxPath, "-passout", "pass:тест-42")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	t.Setenv("OPENSSL_CONF", filepath.Join(dir, "absent.cnf"))
	t.Setenv("OPENSSL_MODULES", filepath.Join(dir, "absent-modules"))
	if _, err := OpenPFX(pfxPath, []byte("wrong")); err == nil || !strings.Contains(err.Error(), "пароль") {
		t.Fatalf("wrong password: %v", err)
	}
	bundle, err := OpenPFX(pfxPath, []byte("тест-42"))
	if err != nil {
		t.Fatal(err)
	}
	defer bundle.Close()
	if !bundle.HasKey() || !bytes.Equal(bundle.CertificateDER(), source.Authority().CertificateDER) {
		t.Fatal("PFX did not return the original certificate and key")
	}
	store, err := Open(filepath.Join(t.TempDir(), "journal"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	cert, err := store.ImportPFX(bundle)
	if err != nil || !bytes.Equal(cert.DER, source.Authority().CertificateDER) {
		t.Fatalf("import certificate: %v", err)
	}
	workspace, err := OpenWorkspace(filepath.Join(t.TempDir(), "workspace"))
	if err != nil {
		t.Fatal(err)
	}
	defer workspace.Close()
	if err := workspace.ImportPFX(bundle, ""); err != nil {
		t.Fatal(err)
	}
	bundle.Close()
	if _, err := workspace.Active().PrivateKeyPEM(); err != nil {
		t.Fatalf("imported key was lost after closing the container: %v", err)
	}
}

func TestImportCryptoProKeybag(t *testing.T) {
	dir := os.Getenv("EDI_CA_TEST_CRYPTOPRO_PFX_DIR")
	if dir == "" {
		t.Skip("set EDI_CA_TEST_CRYPTOPRO_PFX_DIR to the public CryptoPro test fixture directory")
	}
	for name, password := range map[string]string{"pfx1.pfx": "12345", "pfx2.pfx": "1234567890"} {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(dir, name)
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			oid := []byte{0x06, 0x0a, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x50}
			if !bytes.Contains(data, oid) {
				t.Fatal("fixture does not contain the CryptoPro .80 OID")
			}
			if _, err := OpenPFX(file, []byte("wrong")); err == nil {
				t.Fatal("accepted incorrect password")
			}
			bundle, err := OpenPFX(file, []byte(password))
			if err != nil {
				t.Fatal(err)
			}
			defer bundle.Close()
			cert, err := x509.ParseCertificate(bundle.CertificateDER())
			if err != nil || !certificateAlgorithm(cert).IsGOST() || !bundle.HasKey() {
				t.Fatalf("missing GOST identity: %v", err)
			}
			block, _ := pem.Decode(bundle.PrivateKeyPEM())
			if block == nil || block.Type != "PRIVATE KEY" {
				t.Fatal("failed to export the private key in PKCS#8")
			}
			verifyTK26RoundTrip(t, bundle)
		})
	}
}
