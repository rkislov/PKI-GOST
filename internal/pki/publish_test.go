package pki

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestAutomaticPublication(t *testing.T) {
	for _, algorithm := range []Algorithm{GOST, ECDSA} {
		t.Run(algorithm.String(), func(t *testing.T) {
			root := t.TempDir()
			private := filepath.Join(root, "private")
			public := filepath.Join(root, "public")
			if err := os.Mkdir(public, 0755); err != nil {
				t.Fatal(err)
			}
			s, err := Open(private)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })
			if err := s.InitializeWithAlgorithm("Publication Test CA", 90, "https://pki.example.test/issuer.crl", algorithm); err != nil {
				t.Fatal(err)
			}
			if err := s.SetPublicationDir(private); err == nil {
				t.Fatal("allowed publication in the private store")
			}
			if err := s.SetPublicationDir(public); err != nil {
				t.Fatal(err)
			}
			path, err := s.PublicationStatus()
			if err != nil || filepath.Dir(path) != s.PublicationDir() {
				t.Fatalf("publication directory: %q, %v", path, err)
			}
			readPublic := func(name string) []byte {
				t.Helper()
				file := filepath.Join(path, name)
				info, err := os.Lstat(file)
				if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0644 {
					t.Fatalf("public file %q: %v, %v", name, info, err)
				}
				data, err := os.ReadFile(file)
				if err != nil {
					t.Fatal(err)
				}
				return data
			}
			if !bytes.Equal(readPublic("ca-chain.pem"), s.ChainPEM()) || !bytes.Equal(readPublic("issuer.crl"), s.Authority().CRL) {
				t.Fatal("initial public files differ from authority state")
			}
			issuer := readPublic("ca-public-key.pem")
			if block, _ := pem.Decode(issuer); block == nil || block.Type != "PUBLIC KEY" {
				t.Fatal("issuer file is not a public key")
			}
			req, _, err := GenerateRequestWithAlgorithm("client.example.test", Client, "", algorithm)
			if err != nil {
				t.Fatal(err)
			}
			cert, err := s.Issue(req, Client, "", 30, "")
			if err != nil {
				t.Fatal(err)
			}
			keyName := filepath.Join("keys", cert.Serial+".pem")
			block, _ := pem.Decode(readPublic(keyName))
			parsed, err := x509.ParseCertificate(cert.DER)
			if err != nil || block == nil || block.Type != "PUBLIC KEY" || !bytes.Equal(block.Bytes, parsed.RawSubjectPublicKeyInfo) {
				t.Fatalf("issued key does not match the certificate: %v", err)
			}
			if err := os.Rename(public, public+"-offline"); err != nil {
				t.Fatal(err)
			}
			if err := s.Revoke(cert.Serial, Superseded); err != nil {
				t.Fatal(err)
			}
			if _, err := s.PublicationStatus(); err == nil {
				t.Fatal("publication failure was not recorded")
			}
			if err := os.Rename(public+"-offline", public); err != nil {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := Open(private)
			if err != nil {
				t.Fatal(err)
			}
			s = reopened
			if _, err := s.PublicationStatus(); err != nil {
				t.Fatal(err)
			}
			list, err := x509.ParseRevocationList(readPublic("issuer.crl"))
			if err != nil || len(list.RevokedCertificateEntries) != 1 || list.RevokedCertificateEntries[0].SerialNumber.Text(16) != cert.Serial {
				t.Fatalf("republished list did not contain the revoked certificate: %v", err)
			}
			readPublic(keyName)
		})
	}
}
