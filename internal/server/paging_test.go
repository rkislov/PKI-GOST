package server

import (
	"fmt"
	"log/slog"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rkislov/PKI-GOST/internal/pki"
)

func TestIndependentPages(t *testing.T) {
	req := httptest.NewRequest("GET", "/?requests=3&issued=2&issued_size=5&secret=omit", nil)
	items := make([]int, 23)
	for i := range items {
		items[i] = i
	}
	rows, pg := paginate(req, "requests", items)
	if len(rows) != 3 || rows[0] != 20 || pg.Number != 3 {
		t.Fatal(pg)
	}
	u, e := url.Parse(pg.Links[0].URL)
	if e != nil || u.Query().Get("issued") != "2" || u.Query().Get("secret") != "" {
		t.Fatal(pg.Links)
	}
	for _, value := range []string{"-1", "bad", "999999999999999999999999", "1000"} {
		_, p := paginate(httptest.NewRequest("GET", "/?nodes="+value, nil), "nodes", items)
		if p.Number < 1 || p.Number > 3 {
			t.Fatal(p)
		}
	}
}

func TestWebPageSelection(t *testing.T) {
	store, err := pki.Open(filepath.Join(t.TempDir(), "store"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err = store.InitializeWithAlgorithm("Office Issuer A", 90, "", pki.ECDSA); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 13; i++ {
		n := fmt.Sprintf("web-%02d.example.org", i)
		req, _, err := pki.GenerateRequestWithAlgorithm(n, pki.Server, n, pki.ECDSA)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = store.Issue(req, pki.Server, n, 30, ""); err != nil {
			t.Fatal(err)
		}
	}
	s := &Server{store: store, logger: slog.Default()}
	rec := httptest.NewRecorder()
	s.home(rec, httptest.NewRequest("GET", "/?requests=2&issued=2&issued_size=5", nil), principal{operator: true})
	b := rec.Body.String()
	if !strings.Contains(b, "11–13 из 13") || !strings.Contains(b, "6–10 из 13") || strings.Contains(b, "web-13.example.org") || !strings.Contains(b, "web-03.example.org") || !strings.Contains(b, "web-08.example.org") || !strings.Contains(b, "/revoke?issued=2&amp;issued_size=5&amp;requests=2") {
		t.Fatalf("unexpected page: %s", b)
	}
}
