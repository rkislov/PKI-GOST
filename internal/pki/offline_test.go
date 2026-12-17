package pki

import (
	"bytes"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
)

func TestOfflineHierarchy(t *testing.T) {
	for _, a := range []Algorithm{GOST, GOST512, RSA, ECDSA} {
		t.Run(a.String(), func(t *testing.T) {
			temp := t.TempDir()
			open := func(name string) *Store {
				t.Helper()
				store, err := Open(filepath.Join(temp, name))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = store.Close() })
				return store
			}
			root := open("root")
			if err := root.InitOfflineRoot("Offline root", a, 730, 60, "https://distribution.example.test/root.crl"); err != nil {
				t.Fatal(err)
			}
			req, key, err := GenerateIssuerCSR("Issuer A", a)
			if err != nil {
				t.Fatal(err)
			}
			intermediate, err := root.IssueIntermediate(req, 365)
			if err != nil {
				t.Fatal(err)
			}
			retry, err := root.IssueIntermediate(req, 365)
			if err != nil || retry.Serial != intermediate.Serial {
				t.Fatalf("root issuance is not idempotent: %v", err)
			}
			chain := append(CertificatePEM(intermediate.DER), root.ChainPEM()...)
			issuer, rootCert, err := ParseIssuingChain(chain)
			if err != nil {
				t.Fatal(err)
			}
			if len(issuer.CRLDistributionPoints) != 1 || issuer.CRLDistributionPoints[0] != root.Authority().CRLURL {
				t.Fatal("intermediate lacks its root CRL URL")
			}
			list, err := ValidatePublishedCRL(root.Authority().CRL, rootCert)
			if err != nil || list.NextUpdate.Sub(list.ThisUpdate).Hours() != 60*24 {
				t.Fatalf("offline CRL distribution interval: %v", err)
			}
			write := func(name string, data []byte) string {
				t.Helper()
				path := filepath.Join(temp, name)
				if err := os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
				return path
			}
			online := open("issuer")
			if err := online.ImportIssuingCA(write("chain.pem", chain), write("issuer.key", key), "",
				"https://issuer.example.test/pki/issuer.crl", true); err != nil {
				t.Fatal(err)
			}
			if err := root.Close(); err != nil {
				t.Fatal(err)
			}
			leafReq, _, err := GenerateRequestWithAlgorithm("server.example.test", Server, "server.example.test", a)
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := online.Issue(leafReq, Server, leafReq.SAN.String(), 30, "")
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := x509.ParseCertificate(leaf.DER)
			if err != nil || CheckIssued(parsed, issuer, leafReq.DER) != nil {
				t.Fatalf("issued certificate was not verifiable when root was offline: %v", err)
			}
			pool := newIssuerPool()
			pool.addStore(online)
			path := pool.path(parsed)
			if !path.Complete || len(path.Entries) != 3 || !bytes.Equal(path.PEM(), append(CertificatePEM(leaf.DER), chain...)) {
				t.Fatal("invalid three-level path")
			}
			partial := newIssuerPool()
			partial.add(issuer, "test")
			if path := partial.path(parsed); path.Complete || len(path.Entries) != 2 || path.Problem == "" {
				t.Fatal("missing root not reported")
			}
			reopened := open("root")
			if err := reopened.Revoke(intermediate.Serial, CACompromise); err != nil {
				t.Fatal(err)
			}
			list, err = ValidatePublishedCRL(reopened.Authority().CRL, rootCert)
			if err != nil || len(list.RevokedCertificateEntries) != 1 || !bytes.Equal(list.RevokedCertificateEntries[0].SerialNumber.Bytes(), issuer.SerialNumber.Bytes()) ||
				list.RevokedCertificateEntries[0].ReasonCode != int(CACompromise) {
				t.Fatalf("root did not revoke the intermediate: %v", err)
			}
		})
	}
}
