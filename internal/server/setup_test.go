package server

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rkislov/PKI-GOST/internal/pki"
)

func TestSetupOnly(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	store, err := pki.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	cfg := Config{Origin: "https://ca.example.test", RootCRLFile: "/etc/root.crl", ApplicantGroup: "applicants", OperatorGroup: "operators", CAAdmins: []string{"alice"}, SetupOnly: true, Setup: &Endpoint{"ldaps://dc.example.test", "/missing.pem", "/private.json"}}
	svc, err := New(store, cfg, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	h := svc.Handler()
	call := func(want int, path, user, group, body string) *httptest.ResponseRecorder {
		method := "GET"
		if body != "" {
			method = "POST"
		}
		r := httptest.NewRequest(method, cfg.Origin+path, strings.NewReader(body))
		r.Header.Set("X-CUS-User", user)
		r.Header.Set("X-CUS-Groups", group)
		r.Header.Set("Origin", cfg.Origin)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: %d want %d", method, path, w.Code, want)
		}
		return w
	}
	call(200, "/", "alice", "operators", "")
	call(403, "/directory/setup", "bob", "applicants", "")
	call(403, "/directory/setup", "guest", "operators", "x=y")
	call(409, "/directory/setup/apply", "alice", "operators", "revision=old")
	call(400, "/directory/setup/apply", "alice", "operators", "revision="+svc.revision)
	call(400, "/directory/setup/apply", "alice", "operators", "revision="+svc.revision+"&publication=test&confirm=yes&write=yes")
	call(200, "/directory/setup", "alice", "operators", "revision="+svc.revision+"&provider=samba&applicant=bob&base=dc%3Dtest")
	if _, err := os.Stat(svc.setupFile()); !os.IsNotExist(err) {
		t.Fatal("failed probe changed setup")
	}
	call(404, "/pki/issuer.crl", "alice", "operators", "")
	call(404, "/requests", "alice", "operators", "x=y")
	call(404, "/directory/publish", "alice", "operators", "x=y")
	body := "cn=Issuer&algorithm=ecdsa&confirm=yes"
	call(403, "/ca/new", "guest", "operators", body)
	call(403, "/ca/new", "alice", "applicants", body)
	call(400, "/ca/new", "alice", "operators", "cn=Issuer&algorithm=rsa")
	result := call(303, "/ca/new", "alice", "operators", body)
	u, _ := url.Parse(result.Header().Get("Location"))
	id := u.Query().Get("id")
	path := "/ca/" + id + "/issuer.csr"
	call(403, path, "guest", "operators", "")
	call(404, "/ca/"+id+"/issuer.key", "alice", "operators", "")
	data := call(200, path, "alice", "operators", "").Body.Bytes()
	req, err := pki.ReadRequest(data)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(req.DER)) != id || strings.Contains(string(data), "PRIVATE") || store.Initialized() {
		t.Fatal("unexpected issuer CSR or mutation")
	}
	info, err := os.Stat(filepath.Join(dir, "issuer-"+id, "issuer.key"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("issuer key permissions")
	}
	saved, _ := json.Marshal(binding{Target: "different-endpoint"})
	if err := pki.Save(svc.setupFile(), saved); err != nil {
		t.Fatal(err)
	}
	if _, err := New(store, cfg, slog.Default()); err == nil {
		t.Fatal("stale config accepted")
	}
	if err := store.InitOfflineRoot("root", pki.ECDSA, 90, 30, "https://dist.example.test/root.crl"); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(svc.setupFile()); err != nil {
		t.Fatal(err)
	}
	if _, err := New(store, cfg, slog.Default()); err == nil {
		t.Fatal("setup enabled on existing CA")
	}
}
