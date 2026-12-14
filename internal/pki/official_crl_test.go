package pki

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestOfficialListCache(t *testing.T) {
	space, err := OpenWorkspace(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer space.Close()
	if err = space.Create("Test CA", 30, "", ECDSA); err != nil {
		t.Fatal(err)
	}
	issuer := space.Active().Authority()
	ca := OfficialCA{DER: issuer.CertificateDER, CRLURL: "https://ca.example.test/issuer.crl"}
	if _, err = space.cacheList(ca, CRLPEM(issuer.CRL)); err != nil {
		t.Fatal(err)
	}
	if _, err = space.cacheList(OfficialCatalog()[0], issuer.CRL); err == nil {
		t.Fatal("unrelated issuer accepted")
	}
	if err = space.Active().RefreshCRL(); err != nil {
		t.Fatal(err)
	}
	if _, err = space.cacheList(ca, space.Active().Authority().CRL); err != nil {
		t.Fatal(err)
	}
	if _, err = space.cacheList(ca, issuer.CRL); err == nil {
		t.Fatal("rollback accepted")
	}
	if _, err = space.OfficialList(ca); err != nil {
		t.Fatal(err)
	}
}

func TestPublishedGovernmentLists(t *testing.T) {
	dir := os.Getenv("CUS_GOST_TEST_CRL_DIR")
	if dir == "" {
		t.Skip("set CUS_GOST_TEST_CRL_DIR to a directory with matching official CRLs")
	}
	w, err := OpenWorkspace(filepath.Join(t.TempDir(), "workspace"))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	for _, ca := range OfficialCatalog() {
		if _, err := w.ImportList(ca, filepath.Join(dir, filepath.Base(ca.CRLURL))); err != nil {
			t.Errorf("%s: %v", ca.Edition, err)
		}
	}
	if t.Failed() {
		return
	}
	if len(w.SyncOfficialLists(context.Background(), false)) != 8 {
		t.Fatal("cache incomplete")
	}
}
