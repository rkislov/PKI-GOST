package pki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestImportAndCheckCRL(t *testing.T) {
	dir := t.TempDir()
	store, err := Open(filepath.Join(dir, "store"))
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
	const aia = "https://issuer.example.org/root.cer"
	const cdp = "https://issuer.example.org/root.crl"
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := nowUTC()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Independent test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(0, 0, 7),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true}
	makeCert := func(template, parent *x509.Certificate) []byte {
		t.Helper()
		der, err := x509.CreateCertificate(rand.Reader, template, parent, &private.PublicKey, private)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	caDER := makeCert(ca, ca)
	ca, err = x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(23), Subject: pkix.Name{CommonName: "independent.test"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(0, 0, 2),
		IssuingCertificateURL: []string{aia}, CRLDistributionPoints: []string{cdp}}
	leafDER := makeCert(leaf, ca)
	leafPath := write("external.pem", CertificatePEM(leafDER))
	external, err := store.ImportCertificate(leafPath)
	if err != nil || !external.External {
		t.Fatalf("external import: %+v %v", external, err)
	}
	_, err = store.ImportCertificate(write("same.cer", leafDER))
	if err != nil || len(store.Certificates()) != 1 {
		t.Fatalf("duplicate import: %v", err)
	}
	req, _, err := GenerateRequest("preinit.test", Client, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddRequest(req); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = Open(filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.Initialize("Independent Lab CA", 90, ""); err != nil ||
		len(store.Requests()) != 1 || len(store.Certificates()) != 1 {
		t.Fatalf("initialized empty state discarded imports: %v", err)
	}
	if err := store.Revoke(external.Serial, Superseded); err == nil {
		t.Fatal("foreign certificate was revoked by the local CA")
	}
	if err := store.RejectRequest(req.ID, "Wrong subject"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Issue(req, Client, "", 7, ""); err == nil {
		t.Fatal("rejected CSR was issued")
	}
	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: leaf.SerialNumber, RevocationTime: now.Add(-time.Minute)}},
	}, ca, private)
	if err != nil {
		t.Fatal(err)
	}
	query, err := store.CRLQuery(external)
	if err != nil || !query.HasOnlineSources() {
		t.Fatalf("issuer lookup: %v", err)
	}
	crlPath := write("external.crl.pem", CRLPEM(crl))
	if _, err := query.CheckFile(crlPath); err == nil {
		t.Fatal("signature check succeeded without the issuer")
	}
	var calls []string
	online, err := query.checkOnline(func(address string, _ int64) ([]byte, error) {
		calls = append(calls, address)
		switch address {
		case aia:
			return caDER, nil
		case cdp:
			return crl, nil
		default:
			return nil, errors.New("unexpected source")
		}
	})
	if err != nil || online.RevokedAt.IsZero() || len(calls) != 2 || calls[0] != aia || calls[1] != cdp {
		t.Fatalf("AIA/CDP online sequence: %+v, %v, %v", online, calls, err)
	}
	if _, err := store.ImportCertificate(write("root.cer", caDER)); err != nil {
		t.Fatal(err)
	}
	query, err = store.CRLQuery(external)
	if err != nil {
		t.Fatal(err)
	}
	manual, err := query.CheckFile(crlPath)
	if err != nil || manual.RevokedAt.IsZero() || !bytes.Equal(manual.DER, online.DER) {
		t.Fatalf("verified CRL import: %+v, %v", manual, err)
	}
	if _, err := query.CheckFile(write("unrelated.crl", store.Authority().CRL)); err == nil {
		t.Fatal("accepted a CRL signed by an unrelated authority")
	}
	broken := bytes.Clone(crl)
	broken[len(broken)-1] ^= 1
	if _, err := query.CheckFile(write("modified.crl", broken)); err == nil {
		t.Fatal("accepted a CRL with a modified signature")
	}
}

func TestPublicCRLURLs(t *testing.T) {
	for _, raw := range []string{"file:///etc/hosts", "http://localhost/crl", "http://127.0.0.1/crl",
		"https://[::ffff:10.0.0.1]/x", "http://169.254.169.254/", "https://100.64.1.1/l",
		"https://username@example.org/", "http://example.org:8080/a"} {
		u, err := url.Parse(raw)
		if err == nil && publicURL(u) == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	good, _ := url.Parse("https://pki.example.test/crl")
	if err := publicURL(good); err != nil {
		t.Fatal(err)
	}
}

func TestLiveCRL(t *testing.T) {
	path := os.Getenv("EDI_CA_TEST_PUBLIC_CERT")
	if path == "" {
		t.Skip("set EDI_CA_TEST_PUBLIC_CERT to check a public certificate with AIA/CDP")
	}
	store, err := Open(filepath.Join(t.TempDir(), "authority"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	cert, err := store.ImportCertificate(path)
	if err != nil {
		t.Fatal(err)
	}
	query, err := store.CRLQuery(cert)
	if err != nil {
		t.Fatal(err)
	}
	result, err := query.CheckOnline(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Verified public CRL from %s, nextUpdate %s, revoked %v", result.Source, result.NextUpdate, !result.RevokedAt.IsZero())
}
