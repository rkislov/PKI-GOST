package pki

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWorkspaceAndTLS(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "authority")
	legacy, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := legacy.Initialize("Existing GOST CA", 90, ""); err != nil {
		t.Fatal(err)
	}
	old, _, err := GenerateRequest("old.edi.test", Client, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := legacy.AddRequest(old); err != nil {
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}

	space, err := OpenWorkspace(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(space.Active().Requests()) != 1 {
		t.Fatal("legacy store lost its requests")
	}
	first := space.ActiveID()
	if err := space.Create("Standard TLS CA", 90, "", ECDSA); err != nil {
		t.Fatal(err)
	}
	second := space.ActiveID()
	if second == first || len(space.Active().Requests()) != 0 {
		t.Fatal("the second CA shares the first CA's journal")
	}
	standard := space.Active()
	serverReq, serverKey, err := GenerateRequestWithAlgorithm("server.edi.test", Server, "server.edi.test", RSA)
	if err != nil {
		t.Fatal(err)
	}
	clientReq, clientKey, err := GenerateRequestWithAlgorithm("client.edi.test", Client, "", ECDSA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := standard.Issue(old, Client, "", 20, ""); err == nil {
		t.Fatal("conventional CA accepted a GOST CSR")
	}
	serverCert, err := standard.Issue(serverReq, Server, serverReq.SAN.String(), 20, "")
	if err != nil {
		t.Fatal(err)
	}
	clientCert, err := standard.Issue(clientReq, Client, "", 20, "")
	if err != nil {
		t.Fatal(err)
	}

	tlsCertificate := func(c Certificate, key []byte) tls.Certificate {
		t.Helper()
		pair, err := tls.X509KeyPair(CertificatePEM(c.DER), key)
		if err != nil {
			t.Fatal(err)
		}
		return pair
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(standard.ChainPEM()) {
		t.Fatal("cannot load standard CA")
	}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	server := tls.Server(c1, &tls.Config{Certificates: []tls.Certificate{tlsCertificate(serverCert, serverKey)},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS12})
	client := tls.Client(c2, &tls.Config{Certificates: []tls.Certificate{tlsCertificate(clientCert, clientKey)},
		ServerName: "server.edi.test", RootCAs: pool, MinVersion: tls.VersionTLS12})
	serverResult := make(chan error, 1)
	go func() { serverResult <- server.HandshakeContext(ctx) }()
	if err := client.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-serverResult; err != nil {
		t.Fatal(err)
	}
	if err := standard.Revoke(clientCert.Serial, KeyCompromise); err != nil {
		t.Fatal(err)
	}
	query, err := standard.CRLQuery(clientCert)
	if err != nil {
		t.Fatal(err)
	}
	result, err := query.check(standard.Authority().CRL, "local")
	if err != nil || result.RevokedAt.IsZero() {
		t.Fatalf("standard CRL not accepted: %+v %v", result, err)
	}

	if err := space.SavePreset("", Preset{Name: "HTTPS", Profile: Server, Algorithm: RSA, Days: 60, SAN: "server.edi.test"}); err != nil {
		t.Fatal(err)
	}
	if err := space.Switch(first); err != nil {
		t.Fatal(err)
	}
	if len(space.Active().Certificates()) != 0 || !bytes.Equal(space.Active().Requests()[0].DER, old.DER) {
		t.Fatal("switching CA lost the original journal")
	}
	if err := space.Switch(second); err != nil {
		t.Fatal(err)
	}
	if err := space.Close(); err != nil {
		t.Fatal(err)
	}
	space, err = OpenWorkspace(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer space.Close()
	if space.ActiveID() != second || len(space.Authorities()) != 2 || len(space.Presets()) != 1 ||
		len(space.Active().Certificates()) != 2 {
		t.Fatal("second CA, active selector or presets were not restored")
	}
}

func TestImportSigningAuthority(t *testing.T) {
	for _, a := range []Algorithm{GOST, RSA} {
		t.Run(a.String(), func(t *testing.T) {
			dir := t.TempDir()
			original, err := Open(filepath.Join(dir, "current"))
			if err != nil {
				t.Fatal(err)
			}
			defer original.Close()
			if err := original.InitializeWithAlgorithm("Origin CA", 90, "", a); err != nil {
				t.Fatal(err)
			}
			req, _, err := GenerateRequestWithAlgorithm("nginx.edi.test", Client, "", a)
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := original.Issue(req, Client, "", 30, "")
			if err != nil {
				t.Fatal(err)
			}
			if err := original.Revoke(leaf.Serial, Superseded); err != nil {
				t.Fatal(err)
			}
			key, err := original.PrivateKeyPEM()
			if err != nil {
				t.Fatal(err)
			}
			write := func(name string, data []byte) string {
				t.Helper()
				path := filepath.Join(dir, name)
				if err := os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
				return path
			}
			certFile := write("ca.pem", original.ChainPEM())
			keyFile := write("ca.key", key)
			crlFile := write("ca.crl", original.Authority().CRL)

			space, err := OpenWorkspace(filepath.Join(dir, "imported"))
			if err != nil {
				t.Fatal(err)
			}
			defer space.Close()
			if err := space.Import(certFile, keyFile, ""); err != nil {
				t.Fatal(err)
			}
			imported := space.Active()
			if err := space.Import(certFile, keyFile, ""); err == nil {
				t.Fatal("duplicate signing CA import accepted")
			}
			if err := imported.RefreshCRL(); err == nil {
				t.Fatal("created empty replacement for imported CA without its baseline")
			}
			if err := imported.ImportBaseline(crlFile); err != nil {
				t.Fatal(err)
			}
			record, err := imported.ImportCertificate(write("leaf.cer", leaf.DER))
			if err != nil || record.External || record.RevokedAt.IsZero() {
				t.Fatalf("import did not recognize the revoked certificate: %v", err)
			}
			if err := imported.RefreshCRL(); err != nil {
				t.Fatal(err)
			}
			list, err := x509.ParseRevocationList(imported.Authority().CRL)
			if err != nil || len(list.RevokedCertificateEntries) != 1 ||
				list.RevokedCertificateEntries[0].SerialNumber.Text(16) != leaf.Serial ||
				list.Number.Int64() != original.Authority().CRLNumber+1 {
				t.Fatalf("republication lost its baseline: %+v %v", list, err)
			}
		})
	}
}

func TestOfficialCatalogSignatures(t *testing.T) {
	catalog := OfficialCatalog()
	if len(catalog) != 8 {
		t.Fatalf("wrong catalog size: %d", len(catalog))
	}
	var roots []*x509.Certificate
	for i, entry := range catalog {
		cert, err := x509.ParseCertificate(entry.DER)
		if err != nil || !cert.IsCA {
			t.Fatalf("invalid public CA %s: %v", entry.Edition, err)
		}
		if i < 3 {
			if !verifyGost(cert, cert.Raw) {
				t.Errorf("root signature did not verify: %s", entry.Edition)
			}
			roots = append(roots, cert)
			continue
		}
		parent := false
		for _, root := range roots {
			parent = parent || matchesIssuer(cert, root)
		}
		if !parent {
			t.Errorf("no verified issuer in catalog for %s", entry.Edition)
		}
	}
}
