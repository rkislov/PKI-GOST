package pki

import (
	"bytes"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
)

func TestImportPublicAuthority(t *testing.T) {
	for _, alg := range []Algorithm{GOST, ECDSA, RSA} {
		t.Run(alg.String(), func(t *testing.T) {
			dir := t.TempDir()
			src, err := Open(filepath.Join(dir, "src"))
			if err != nil {
				t.Fatal(err)
			}
			defer src.Close()
			if err = src.InitializeWithAlgorithm("Example CA", 30, "", alg); err != nil {
				t.Fatal(err)
			}
			cert, err := x509.ParseCertificate(src.Authority().CertificateDER)
			if err != nil {
				t.Fatal(err)
			}
			certFile := filepath.Join(dir, "ca.pem")
			keyFile := filepath.Join(dir, "ca.pub.pem")
			if err = ExportCertificatePart(certFile, cert, CertificatePEMFormat, false); err != nil {
				t.Fatal(err)
			}
			if err = ExportCertificatePart(keyFile, cert, PublicKeyPEMFormat, false); err != nil {
				t.Fatal(err)
			}
			open := func() *Workspace {
				space, err := OpenWorkspace(filepath.Join(dir, "ref"))
				if err != nil {
					t.Fatal(err)
				}
				return space
			}
			space := open()
			defer func() { space.Close() }()
			ref, err := space.ImportPublicAuthority(keyFile, "")
			if err != nil || ref.Certificate != nil || !bytes.Equal(ref.SPKI, cert.RawSubjectPublicKeyInfo) || space.Active().Initialized() {
				t.Fatalf("public key: %v", err)
			}
			if err := space.Close(); err != nil {
				t.Fatal(err)
			}
			space = open()
			entries, err := space.PublicAuthorities()
			if err != nil || len(entries) != 1 || entries[0].Fingerprint() != ref.Fingerprint() {
				t.Fatalf("reopen: %v", err)
			}
			if err := space.Create("Unrelated CA", 30, "", ECDSA); err != nil {
				t.Fatal(err)
			}
			orig := space.Active()
			unrelated, err := publicKeyPEM(orig.Authority().CertificateDER)
			if err != nil {
				t.Fatal(err)
			}
			write := func(name string, data []byte) string {
				t.Helper()
				path := filepath.Join(dir, name)
				if err := Save(path, data); err != nil {
					t.Fatal(err)
				}
				return path
			}
			other := write("other.pem", unrelated)
			if _, err := space.ImportPublicAuthority(certFile, other); err == nil {
				t.Fatal("mismatched public key")
			}
			priv, err := src.PrivateKeyPEM()
			if err != nil {
				t.Fatal(err)
			}
			defer clear(priv)
			privFile := write("ca.private.pem", priv)
			if err := space.ImportSigningAuthority(certFile, privFile, other, ""); err == nil {
				t.Fatal("mismatched signer pin")
			}
			if err := space.Import(keyFile, privFile, ""); err == nil {
				t.Fatal("no certificate")
			}
			csr, _, err := GenerateRequestWithAlgorithm("example.test", Client, "", alg)
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := src.Issue(csr, Client, "", 2, "")
			if err != nil {
				t.Fatal(err)
			}
			for _, bad := range []string{privFile, write("invalid.pem", pemBytes("PUBLIC KEY", []byte{1, 2})), write("mixed.pem", append(ref.KeyPEM(), priv...)), write("leaf.cer", leaf.DER)} {
				if _, err := space.ImportPublicAuthority(bad, ""); err == nil {
					t.Fatalf("accepted %s", bad)
				}
			}
			for _, pair := range [][2]string{{certFile, keyFile}, {keyFile, ""}, {certFile, ""}} {
				saved, err := space.ImportPublicAuthority(pair[0], pair[1])
				if err != nil || saved.Certificate == nil || !saved.Certificate.Equal(cert) {
					t.Fatalf("upgrade: %v", err)
				}
			}
			entries, err = space.PublicAuthorities()
			if err != nil || len(entries) != 1 || entries[0].Certificate == nil || space.Active() != orig || len(space.Authorities()) != 1 {
				t.Fatalf("state changed: %v", err)
			}
			if err := space.ImportSigningAuthority(certFile, privFile, keyFile, ""); err != nil {
				t.Fatal(err)
			}
			if space.Active() == orig || !space.Active().Initialized() {
				t.Fatal("signing import failed")
			}
		})
	}
}

func TestCatalogKeyPEMRoundTrip(t *testing.T) {
	dir := t.TempDir()
	space, err := OpenWorkspace(filepath.Join(dir, "ref"))
	if err != nil {
		t.Fatal(err)
	}
	defer space.Close()
	for _, item := range OfficialCatalog() {
		t.Run(item.Edition, func(t *testing.T) {
			cert, err := x509.ParseCertificate(item.DER)
			if err != nil {
				t.Fatal(err)
			}
			key := filepath.Join(t.TempDir(), "ca.pub.pem")
			if err := ExportCertificatePart(key, cert, PublicKeyPEMFormat, false); err != nil {
				t.Fatal(err)
			}
			ref, err := space.ImportPublicAuthority(key, "")
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(key)
			if err != nil || !bytes.Equal(data, ref.KeyPEM()) {
				t.Fatal("changed PEM")
			}
			path := filepath.Join(t.TempDir(), "ca.crt")
			if err := ExportCertificatePart(path, cert, CertificatePEMFormat, false); err != nil {
				t.Fatal(err)
			}
			saved, err := space.ImportPublicAuthority(path, key)
			if err != nil || saved.Certificate == nil || !saved.Certificate.Equal(cert) {
				t.Fatalf("CA certificate: %v", err)
			}
		})
	}
}
