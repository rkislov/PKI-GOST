package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rkislov/PKI-GOST/internal/pki"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/ocsp"
)

func TestACMEAndOCSP(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	store, err := pki.Open(filepath.Join(dir, "store"))
	must(err)
	defer store.Close()
	must(store.InitializeWithAlgorithm("Test CA", 90, "https://pki.test/issuer.crl", pki.ECDSA))
	ca, err := x509.ParseCertificate(store.Authority().CertificateDER)
	must(err)
	crl := filepath.Join(dir, "root.crl")
	must(os.WriteFile(crl, store.Authority().CRL, 0600))
	var h http.Handler
	captured := make(chan []byte, 1)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/acme/new-order" {
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
				return
			}
			r.Body.Close()
			r.Body = io.NopCloser(bytes.NewReader(raw))
			select {
			case captured <- raw:
			default:
			}
		}
		h.ServeHTTP(w, r)
	}))
	defer ts.Close()
	secret := make([]byte, 32)
	rand.Read(secret)
	eab := filepath.Join(dir, "eab")
	data, err := json.Marshal(object{"key": b64.EncodeToString(secret)})
	must(err)
	must(os.WriteFile(eab, data, 0600))
	const domain = "app.example.test"
	cfg := ACMEConfig{Profiles: []string{"web"}, Clients: []ACMEClient{{ID: "web", EABFile: eab, DNSNames: []string{domain}, DNS01: true}}}
	s := &Server{
		store: store, issuer: ca, root: ca, logger: slog.Default(),
		settings: Config{
			Origin: ts.URL, RootCRLFile: crl, OCSPURL: ts.URL + "/ocsp",
			ACME: &cfg, OperatorGroup: "operators", ApplicantGroup: "users",
		},
		profiles: map[string]Profile{"web": {ID: "web", Days: 10, Usage: pki.Server, Algorithm: pki.ECDSA}},
	}
	store.SetOCSPURL(s.settings.OCSPURL)
	other := cfg.Clients[0]
	other.ID = "other"
	if _, err := newACME(s, ACMEConfig{Profiles: cfg.Profiles, Clients: []ACMEClient{cfg.Clients[0], other}}); err == nil {
		t.Fatal("shared EAB accepted")
	}
	must(os.Chmod(eab, 0640))
	if _, err := newACME(s, cfg); err == nil {
		t.Fatal("group-readable EAB accepted")
	}
	must(os.Chmod(eab, 0600))
	s.acme, err = newACME(s, cfg)
	must(err)
	record := make(chan string, 1)
	s.acme.lookupTXT = func(ctx context.Context, name string) ([]string, error) {
		if name != "_acme-challenge."+domain+"." {
			t.Errorf("wrong TXT query %q", name)
			return nil, nil
		}
		select {
		case v := <-record:
			return []string{v}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	h = s.Handler()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	key := func() *ecdsa.PrivateKey { k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); must(e); return k }
	register := func(secret []byte) (*acme.Client, error) {
		c := &acme.Client{DirectoryURL: ts.URL + "/acme/directory", HTTPClient: ts.Client(), Key: key()}
		_, err := c.Register(ctx, &acme.Account{ExternalAccountBinding: &acme.ExternalAccountBinding{KID: "web", Key: secret}}, acme.AcceptTOS)
		return c, err
	}
	if _, err := register(make([]byte, 32)); err == nil {
		t.Fatal("wrong EAB accepted")
	}
	c, err := register(secret)
	must(err)
	if _, err := register(secret); err == nil {
		t.Fatal("second binding accepted")
	}
	must(os.Remove(eab))
	if _, err = c.AuthorizeOrder(ctx, acme.DomainIDs("other.example.test")); err == nil {
		t.Fatal("unapproved name accepted")
	}
	// Even a correctly signed request for a rejected name consumes its nonce.
	replay := httptest.NewRequest("POST", "/acme/new-order", bytes.NewReader(<-captured))
	replay.Header.Set("Content-Type", "application/jose+json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, replay)
	if rec.Code != 400 || !bytes.Contains(rec.Body.Bytes(), []byte("badNonce")) || rec.Header().Get("Replay-Nonce") == "" {
		t.Fatalf("replay: %d %s", rec.Code, rec.Body.String())
	}
	badOrder, err := c.AuthorizeOrder(ctx, acme.DomainIDs(domain))
	must(err)
	badAuth, err := c.GetAuthorization(ctx, badOrder.AuthzURLs[0])
	must(err)
	record <- "wrong-TXT-record"
	_, _ = c.Accept(ctx, badAuth.Challenges[0])
	badOrder, err = c.GetOrder(ctx, badOrder.URI)
	must(err)
	if badOrder.Status != "invalid" {
		t.Fatalf("wrong TXT: %s", badOrder.Status)
	}
	order, err := c.AuthorizeOrder(ctx, acme.DomainIDs(domain))
	must(err)
	csr := func(k *ecdsa.PrivateKey, names ...string) []byte {
		der, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: names}, k)
		must(e)
		return der
	}
	der := csr(key(), domain)
	reject := func(b []byte) {
		t.Helper()
		if _, _, err := c.CreateOrderCert(ctx, order.FinalizeURL, b, true); err == nil {
			t.Fatal("unexpected issuance")
		}
	}
	reject(der)
	auth, err := c.GetAuthorization(ctx, order.AuthzURLs[0])
	must(err)
	challenge := auth.Challenges[0]
	value, err := c.DNS01ChallengeRecord(challenge.Token)
	must(err)
	record <- value
	_, err = c.Accept(ctx, challenge)
	must(err)
	_, err = c.WaitOrder(ctx, order.URI)
	must(err)
	reject(csr(key(), domain, "other.example.test"))
	reject(csr(c.Key.(*ecdsa.PrivateKey), domain))
	chain, _, err := c.CreateOrderCert(ctx, order.FinalizeURL, der, true)
	must(err)
	if len(chain) != 2 || !bytes.Equal(chain[1], ca.Raw) {
		t.Fatal("wrong chain")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	must(err)
	must(leaf.CheckSignatureFrom(ca))
	if len(leaf.OCSPServer) != 1 || leaf.OCSPServer[0] != s.settings.OCSPURL {
		t.Fatal("missing AIA")
	}
	query, err := ocsp.CreateRequest(leaf, ca, nil)
	must(err)
	check := func(status int) {
		t.Helper()
		for _, method := range []string{"GET", "POST"} {
			addr := s.settings.OCSPURL
			var body io.Reader
			if method == "GET" {
				addr += "/" + base64.StdEncoding.EncodeToString(query)
			} else {
				body = bytes.NewReader(query)
			}
			req, err := http.NewRequestWithContext(ctx, method, addr, body)
			must(err)
			req.Header.Set("Content-Type", "application/ocsp-request")
			res, err := ts.Client().Do(req)
			must(err)
			b, err := io.ReadAll(res.Body)
			res.Body.Close()
			must(err)
			if status < 0 {
				if !bytes.Equal(b, ocsp.TryLaterErrorResponse) {
					t.Fatal("expected tryLater")
				}
				continue
			}
			resp, err := ocsp.ParseResponseForCert(b, leaf, ca)
			must(err)
			if resp.Status != status {
				t.Errorf("got OCSP %d, want %d", resp.Status, status)
			}
		}
	}
	check(ocsp.Good)
	must(c.RevokeCert(ctx, nil, leaf.Raw, acme.CRLReasonSuperseded))
	check(ocsp.Revoked)
	must(os.Remove(crl))
	check(-1)
	recovered, err := newACME(s, cfg)
	must(err)
	if recovered.accounts["web"].Key.Key == nil {
		t.Fatal("account missing after reload")
	}
	for group, code := range map[string]int{"users": 403, "operators": 200} {
		req := httptest.NewRequest("GET", "/protocols", nil)
		req.Header.Set("X-CUS-User", "tester")
		req.Header.Set("X-CUS-Groups", group)
		res := httptest.NewRecorder()
		h.ServeHTTP(res, req)
		if res.Code != code || bytes.Contains(res.Body.Bytes(), []byte(eab)) {
			t.Errorf("protocols: %s %d", group, res.Code)
		}
	}
}
