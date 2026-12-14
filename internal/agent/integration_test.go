package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rkislov/PKI-GOST/internal/pki"
	"github.com/rkislov/PKI-GOST/internal/server"
)

func TestOfflineRootTwoIssuers(t *testing.T) {
	temp := t.TempDir()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	now := time.Now().UTC().Truncate(time.Second)
	makeKey := func() *ecdsa.PrivateKey {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	cert := func(subject, parent *x509.Certificate, public any, signer *ecdsa.PrivateKey) *x509.Certificate {
		t.Helper()
		der, err := x509.CreateCertificate(rand.Reader, subject, parent, public, signer)
		if err != nil {
			t.Fatal(err)
		}
		result, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	rootKey := makeKey()
	rootTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Offline root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(2, 0, 0), IsCA: true, BasicConstraintsValid: true,
		MaxPathLen: 1, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	root := cert(rootTemplate, rootTemplate, rootKey.Public(), rootKey)
	crl := func(number int64, revoked []x509.RevocationListEntry) []byte {
		t.Helper()
		data, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
			Number: big.NewInt(number), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.AddDate(0, 1, 0), RevokedCertificateEntries: revoked,
		}, root, rootKey)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	var rootCRL atomic.Value
	rootCRL.Store(crl(1, nil))
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(temp, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	var trust []byte
	type node struct {
		origin      string
		rootCRLPath string
		store       *pki.Store
		address     *httptest.Server
		enabled     *atomic.Bool
		source      Source
		serial      *big.Int
	}
	create := func(name string, serial int64) node {
		t.Helper()
		var result node
		key := makeKey()
		result.serial = big.NewInt(serial)
		issuing := cert(&x509.Certificate{SerialNumber: result.serial, Subject: pkix.Name{CommonName: name},
			NotBefore: now.Add(-30 * time.Minute), NotAfter: now.AddDate(1, 0, 0), IsCA: true, BasicConstraintsValid: true,
			MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}, root, key.Public(), rootKey)
		result.enabled = new(atomic.Bool)
		result.enabled.Store(true)
		ready := make(chan struct{})
		var handler http.Handler
		result.address = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			<-ready
			if !result.enabled.Load() {
				http.Error(w, "offline", http.StatusServiceUnavailable)
				return
			}
			if r.URL.Path == "/root.crl" {
				_, _ = w.Write(rootCRL.Load().([]byte))
				return
			}
			handler.ServeHTTP(w, r)
		}))
		t.Cleanup(result.address.Close)
		trust = append(trust, pki.CertificatePEM(result.address.Certificate().Raw)...)
		result.origin = result.address.URL
		chain := append(pki.CertificatePEM(issuing.Raw), pki.CertificatePEM(root.Raw)...)
		raw, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		store, err := pki.Open(filepath.Join(temp, name))
		if err != nil {
			t.Fatal(err)
		}
		result.store = store
		t.Cleanup(func() { _ = store.Close() })
		if err := store.ImportIssuingCA(write(name+".pem", chain),
			write(name+".key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})),
			"", result.origin+"/pki/issuer.crl", true); err != nil {
			t.Fatal(err)
		}
		token := strings.Repeat(string(name[len(name)-1]), 64)
		hash := sha256.Sum256([]byte(token))
		cn := name + ".example.test"
		result.rootCRLPath = write(name+"-root.crl", rootCRL.Load().([]byte))
		svc, err := server.New(store, server.Config{
			Origin: result.origin, RootCRLFile: result.rootCRLPath, ApplicantGroup: "/PKI/Applicants", OperatorGroup: "/PKI/Operators",
			Profiles: []server.Profile{{ID: "web", Name: "nginx TLS", Algorithm: pki.ECDSA, Usage: pki.Server, Days: 30}},
			Machines: []server.Machine{{Name: name, TokenHash: hex.EncodeToString(hash[:]), CommonName: cn, DNSNames: []string{cn}, Profiles: []string{"web"}}},
		}, logger)
		if err != nil {
			t.Fatal(err)
		}
		handler = svc.Handler()
		close(ready)
		result.source = Source{Name: name, IssuerSHA256: pki.Fingerprint(issuing.Raw), RootSHA256: pki.Fingerprint(root.Raw),
			Servers: []string{result.origin}, RootCRLs: []string{result.origin + "/root.crl"}, Enrollment: &Enrollment{
				Server: result.origin, Token: token, Profile: "web", CommonName: cn, DNSNames: []string{cn},
				Algorithm: pki.ECDSA, Usage: pki.Server, RenewBeforeDays: 14}}
		return result
	}
	a, b := create("issue-a", 2), create("issue-b", 3)
	cfg := Config{TLSCAFile: write("https.pem", trust), Authorities: []Source{a.source, b.source}}
	data := filepath.Join(temp, "agent")
	run := func(operation, name string) error {
		t.Helper()
		return Run(context.Background(), cfg, data, operation, name, logger)
	}
	action := func(n node, method, path, group, origin string, fields url.Values) (*http.Response, []byte) {
		t.Helper()
		client := n.address.Client()
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		req, err := http.NewRequest(method, n.origin+path, strings.NewReader(fields.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-CUS-User", "person")
		req.Header.Set("X-CUS-Groups", group)
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp, body
	}
	if err := run("sync", ""); err != nil {
		t.Fatal(err)
	}
	if err := run("sync", a.source.Name); err != nil || len(a.store.Requests()) != 1 {
		t.Fatalf("retries must not create another request: %v", err)
	}
	for _, n := range []node{a, b} {
		id := n.store.Requests()[0].ID
		if resp, _ := action(n, http.MethodPost, "/requests/"+id+"/approve", "/PKI/Applicants", n.origin, nil); resp.StatusCode != 403 {
			t.Fatalf("applicant could approve: %d", resp.StatusCode)
		}
		if resp, _ := action(n, http.MethodPost, "/requests/"+id+"/approve", "/PKI/Operators", "https://unrelated.test", nil); resp.StatusCode != 403 {
			t.Fatalf("cross-origin approval accepted: %d", resp.StatusCode)
		}
		if resp, body := action(n, http.MethodGet, "/", "/PKI/Operators", "", nil); resp.StatusCode != 200 || !bytes.Contains(body, []byte(n.source.Enrollment.CommonName)) {
			t.Fatalf("operator queue did not render: %d %s", resp.StatusCode, body)
		}
		if resp, body := action(n, http.MethodPost, "/requests/"+id+"/approve", "/PKI/Operators", n.origin, nil); resp.StatusCode != 303 {
			t.Fatalf("could not approve issuing request: %d %s", resp.StatusCode, body)
		}
	}
	if err := run("sync", ""); err != nil {
		t.Fatal(err)
	}
	if err := run("check", ""); err != nil {
		t.Fatal(err)
	}
	a.enabled.Store(false)
	if err := run("sync", ""); err != nil {
		t.Fatalf("verified cached CRLs should cover server outage: %v", err)
	}
	a.enabled.Store(true)
	certA := a.store.Certificates()[0]
	if resp, body := action(a, http.MethodPost, "/certificates/"+certA.Serial+"/revoke", "/PKI/Operators", a.origin, url.Values{"reason": {"1"}}); resp.StatusCode != 303 {
		t.Fatalf("could not revoke: %d %s", resp.StatusCode, body)
	}
	if err := run("sync", a.source.Name); err == nil || !strings.Contains(err.Error(), "отозван") {
		t.Fatalf("agent did not detect leaf revocation: %v", err)
	}
	if err := run("check", b.source.Name); err != nil {
		t.Fatalf("leaf revocation affected the other issuer: %v", err)
	}
	rootCRL.Store(crl(2, []x509.RevocationListEntry{{SerialNumber: b.serial, RevocationTime: now}}))
	if err := run("sync", b.source.Name); err == nil || !strings.Contains(err.Error(), "отозван корнем") {
		t.Fatalf("agent did not detect issuer revocation: %v", err)
	}
	if err := os.WriteFile(b.rootCRLPath, rootCRL.Load().([]byte), 0600); err != nil {
		t.Fatal(err)
	}
	if resp, body := action(b, http.MethodGet, "/", "/PKI/Operators", "", nil); resp.StatusCode != 200 || !bytes.Contains(body, []byte("Выпуск приостановлен")) && !bytes.Contains(body, []byte("выпуск приостановлен")) {
		t.Fatalf("web operator did not see issuing CA suspension: %d %s", resp.StatusCode, body)
	}
}
