package pki

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestImportOpenSSLPKCS12Exports(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("OpenSSL is needed to exercise its PKCS#12 export format")
	}
	t.Run("ECDSA", func(t *testing.T) { testImportOpenSSLPKCS12Exports(t, openssl, "", ECDSA) })
	if conf := os.Getenv("EDI_CA_TEST_OPENSSL_CONF"); conf != "" {
		t.Run("GOST", func(t *testing.T) { testImportOpenSSLPKCS12Exports(t, openssl, conf, GOST) })
	}
}

func testImportOpenSSLPKCS12Exports(t *testing.T, openssl, conf string, algorithm Algorithm) {
	t.Helper()
	dir := t.TempDir()
	source, err := Open(filepath.Join(dir, "source"))
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	if err := source.InitializeWithAlgorithm("PEM Test CA", 90, "", algorithm); err != nil {
		t.Fatal(err)
	}
	key, err := source.PrivateKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("original.pem", source.ChainPEM())
	write("original.key", key)

	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command(openssl, args...)
		cmd.Dir = dir
		if conf != "" {
			cmd.Env = append(os.Environ(), "OPENSSL_CONF="+conf)
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("openssl %v failed: %v\n%s", args, err, out)
		}
	}
	run("pkcs12", "-export", "-in", "original.pem", "-inkey", "original.key",
		"-name", "test authority", "-out", "bundle.pfx", "-passout", "pass:fixture")
	run("pkcs12", "-in", "bundle.pfx", "-clcerts", "-nokeys", "-out", "exported.pem", "-passin", "pass:fixture")
	run("pkcs12", "-in", "bundle.pfx", "-nocerts", "-nodes", "-out", "exported.key", "-passin", "pass:fixture")

	certPath := filepath.Join(dir, "exported.pem")
	keyPath := filepath.Join(dir, "exported.key")
	pfxPath := filepath.Join(dir, "bundle.pfx")
	store, err := Open(filepath.Join(dir, "certificates"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.ImportCertificate(pfxPath); !errors.Is(err, ErrPKCS12File) {
		t.Fatalf("PFX import should report the container format, got %v", err)
	}
	item, err := store.ImportCertificate(certPath)
	if err != nil || !bytes.Equal(item.DER, source.Authority().CertificateDER) {
		t.Fatalf("import of OpenSSL certificate failed: %v", err)
	}

	workspace, err := OpenWorkspace(filepath.Join(dir, "destination"))
	if err != nil {
		t.Fatal(err)
	}
	defer workspace.Close()
	if err := workspace.Import(certPath, pfxPath, ""); !errors.Is(err, ErrPKCS12File) {
		t.Fatalf("PFX as a private key should report the container format, got %v", err)
	}
	if err := workspace.Import(certPath, keyPath, ""); err != nil {
		t.Fatalf("import of OpenSSL CA and key failed: %v", err)
	}

	pemData, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(pemData, []byte("Bag Attributes")) {
		t.Fatal("OpenSSL did not emit the expected PKCS#12 metadata")
	}
	twoCerts := bytes.Repeat(pemData, 2)
	if chain, err := readChain(twoCerts); err != nil || len(chain) != 2 {
		t.Fatalf("read OpenSSL PEM with metadata between certificates: %v", err)
	}
	if _, err := objectDER(twoCerts, "CERTIFICATE"); err == nil {
		t.Fatal("single-object import accepted a chain")
	}
	malformedFirst := append([]byte("-----BEGIN CERTIFICATE-----\ninvalid!!!\n"), pemData...)
	if _, err := readChain(malformedFirst); err == nil {
		t.Fatal("import skipped a malformed first PEM block")
	}
}
