package pki

import (
	"bytes"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
)

func TestCatalogPaths(t *testing.T) {
	w, err := OpenWorkspace(filepath.Join(t.TempDir(), "ca"))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	for _, a := range OfficialCatalog() {
		c, err := x509.ParseCertificate(a.DER)
		if err != nil {
			t.Fatal(err)
		}
		path, err := w.CertificatePath(c, nil, nil)
		want := 2
		if bytes.Equal(c.RawIssuer, c.RawSubject) {
			want = 1
		}
		if err != nil || !path.Complete || len(path.Entries) != want || !path.Entries[0].Certificate.Equal(c) {
			t.Fatalf("%s: %v %v", a.Edition, path, err)
		}
	}
}

func TestPublicAuthorityPathAndCRL(t *testing.T) {
	dir := t.TempDir()
	w, err := OpenWorkspace(filepath.Join(dir, "view"))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	root, err := Open(filepath.Join(dir, "signer"))
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err = root.InitializeWithAlgorithm("External CA", 90, "https://pki.test/issuer.crl", GOST512); err != nil {
		t.Fatal(err)
	}
	req, _, err := GenerateRequestWithAlgorithm("External client", Client, "", GOST)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := root.Issue(req, Client, "", 30, "")
	if err != nil {
		t.Fatal(err)
	}
	item, err := w.Active().ImportCertificateDER(issued.DER)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(item.DER)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(root.Authority().CertificateDER)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, b []byte) string {
		f := filepath.Join(dir, name)
		if err := os.WriteFile(f, b, 0600); err != nil {
			t.Fatal(err)
		}
		return f
	}
	check := func(complete bool) {
		t.Helper()
		path, err := w.CertificatePath(leaf, nil, nil)
		if err != nil || path.Complete != complete || (!complete && (path.Problem == "" || len(path.Entries) != 1)) {
			t.Fatalf("path %v: %v", path, err)
		}
		q, err := w.CRLQuery(item)
		if err != nil {
			t.Fatal(err)
		}
		result, err := q.CheckFile(write("crl.der", root.Authority().CRL))
		if (err == nil) != complete {
			t.Fatalf("unexpected CRL check: %v", err)
		}
		if complete && (!bytes.Equal(result.IssuerDER, ca.Raw) || len(path.Entries) != 2 || path.Entries[1].Source != "Импортированные УЦ") {
			t.Fatal("public issuer missing")
		}
		if w.Active().Initialized() || w.Active().CanRevoke() || len(w.Active().Certificates()) != 1 {
			t.Fatal("reference changed signing state")
		}
	}
	check(false)
	if _, err = w.ImportPublicAuthority(write("key.pem", pemBytes("PUBLIC KEY", ca.RawSubjectPublicKeyInfo)), ""); err != nil {
		t.Fatal(err)
	}
	check(false)
	if _, err = w.ImportPublicAuthority(write("ca.pem", CertificatePEM(ca.Raw)), ""); err != nil {
		t.Fatal(err)
	}
	check(true)
	forged := bytes.Clone(leaf.Raw)
	forged[len(forged)-1] ^= 1
	bad, err := x509.ParseCertificate(forged)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := w.CertificatePath(bad, nil, ca.Raw); err != nil || p.Complete || len(p.Entries) != 1 {
		t.Fatal("accepted forged certificate")
	}
}

func TestBundlePathPersistence(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "viewer")
	w, err := OpenWorkspace(dir)
	if err != nil {
		t.Fatal(err)
	}
	catalog := OfficialCatalog()
	// The 2025 Bank of Russia certificate is signed by the 2022 root,
	// despite a newer Ministry root with the same subject.
	child := catalog[5].DER
	ca := catalog[1].DER
	if _, err = w.Active().ImportCertificateDER(child); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err = w.Active().ImportPFX(&PFX{certificates: [][]byte{child, catalog[0].DER, ca, ca}}); err != nil {
			t.Fatal(err)
		}
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	w, err = OpenWorkspace(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	s := w.Active()
	if len(s.data.FileIssuers) != 1 || !bytes.Equal(s.data.FileIssuers[0], ca) || len(s.Certificates()) != 1 {
		t.Fatal("unrelated or duplicate certificate saved")
	}
	c, err := x509.ParseCertificate(child)
	if err != nil {
		t.Fatal(err)
	}
	path, err := w.CertificatePath(c, nil, nil)
	if err != nil || !path.Complete || path.Entries[1].Source != "Из PEM или PFX" || !bytes.Equal(path.PEM(), append(CertificatePEM(child), CertificatePEM(ca)...)) {
		t.Fatal("wrong PEM order or saved issuer")
	}
}
