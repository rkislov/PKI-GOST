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
	parsed, err := bundle.ParseCertificates()
	if err != nil {
		t.Fatal(err)
	}
	priv, pub := filepath.Join(dir, "out.private.pem"), filepath.Join(dir, "out.public.pem")
	if err := bundle.SavePEMKeys(pfxPath, pub); err == nil {
		t.Fatal("PFX overwrite")
	}
	if err := bundle.SavePEMKeys(keyPath, pub); err == nil {
		t.Fatal("existing private file")
	}
	if _, err := os.Stat(pub); !os.IsNotExist(err) {
		t.Fatal("incomplete pair")
	}
	if err := bundle.SavePEMKeys(priv, certPath); err == nil {
		t.Fatal("existing public file")
	}
	if _, err := os.Stat(priv); !os.IsNotExist(err) {
		t.Fatal("unexpected private file")
	}
	if err := bundle.SavePEMKeys(priv, pub); err != nil {
		t.Fatal(err)
	}
	exported, err := os.ReadFile(priv)
	if err != nil || !bytes.Equal(exported, key) {
		t.Fatal("wrong private key")
	}
	clear(exported)
	if err := checkPublicKey(parsed[0].RawSubjectPublicKeyInfo, pub); err != nil {
		t.Fatal(err)
	}
	for _, format := range []CertificateFormat{CertificatePEMFormat, CertificateDERFormat, PublicKeyPEMFormat} {
		path := filepath.Join(t.TempDir(), "output")
		if err := ExportCertificatePart(path, parsed[0], format, false); err != nil {
			t.Fatal(err)
		}
		if err := ExportCertificatePart(path, parsed[0], format, false); err == nil {
			t.Fatal("overwrote existing file")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		expected := bundle.CertificateDER()
		if format != CertificateDERFormat {
			b, rest := pem.Decode(data)
			if b == nil || len(rest) > 0 {
				t.Fatal("expected one PEM block")
			}
			if format == PublicKeyPEMFormat {
				if b.Type != "PUBLIC KEY" {
					t.Fatal(b.Type)
				}
				expected = parsed[0].RawSubjectPublicKeyInfo
			} else if b.Type != "CERTIFICATE" {
				t.Fatal(b.Type)
			}
			data = b.Bytes
		}
		if !bytes.Equal(data, expected) {
			t.Fatalf("incorrect %s", format)
		}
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

func TestPFXJournalPath(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl required to create a PKCS#12 fixture")
	}
	dir := t.TempDir()
	signer, err := Open(filepath.Join(dir, "issuer"))
	if err != nil {
		t.Fatal(err)
	}
	defer signer.Close()
	if err = signer.InitializeWithAlgorithm("External issuer", 90, "", ECDSA); err != nil {
		t.Fatal(err)
	}
	req, key, err := GenerateRequestWithAlgorithm("Client", Client, "", ECDSA)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := signer.Issue(req, Client, "", 30, "")
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"leaf.pem": CertificatePEM(leaf.DER), "ca.pem": signer.ChainPEM(), "key.pem": key} {
		if err = Save(filepath.Join(dir, name), data); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(openssl, "pkcs12", "-export", "-in", "leaf.pem", "-inkey", "key.pem", "-certfile", "ca.pem", "-passout", "pass:fixture", "-out", "bundle.pfx")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	bundle, err := OpenPFX(filepath.Join(dir, "bundle.pfx"), []byte("fixture"))
	if err != nil {
		t.Fatal(err)
	}
	viewer := filepath.Join(dir, "viewer")
	w, err := OpenWorkspace(viewer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.Active().ImportPFX(bundle); err != nil {
		t.Fatal(err)
	}
	bundle.Close()
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	w, err = OpenWorkspace(viewer)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if w.Active().Initialized() || len(w.Active().Certificates()) != 1 || len(w.Active().data.Private) != 0 {
		t.Fatal("unexpected signer or extra journal entries")
	}
	c, err := x509.ParseCertificate(w.Active().Certificates()[0].DER)
	if err != nil {
		t.Fatal(err)
	}
	path, err := w.CertificatePath(c, nil, nil)
	if err != nil || !path.Complete || !bytes.Equal(path.PEM(), append(CertificatePEM(leaf.DER), signer.ChainPEM()...)) {
		t.Fatal("missing issuer after reopening journal")
	}
}
