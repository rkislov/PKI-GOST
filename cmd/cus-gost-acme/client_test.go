package main

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rkislov/PKI-GOST/internal/pki"
)

func TestStateAndTrust(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "client")
	if err := run([]string{"init", "--state", dir}); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"init", "--state", dir}); err == nil {
		t.Fatal("overwrote config")
	}
	if !nested(dir, filepath.Join(dir, "public")) || !nested(dir, dir) || nested(dir, dir+"2") {
		t.Fatal("webroot overlap")
	}
	c := config{dir: dir, Names: []string{"app.example.test"}, Root: "root.pem", Algorithm: "ecdsa"}
	root, err := keyFile(c.path("ca.key"), "ecdsa", true)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Issuer"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, root.Public(), root)
	if err != nil {
		t.Fatal(err)
	}
	if err = pki.Save(c.path(c.Root), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
		t.Fatal(err)
	}
	key, err := keyFile(c.path("privkey.pem"), "ecdsa", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = keyFile(c.path("privkey.pem"), "rsa", true); err == nil {
		t.Fatal("replaced existing key")
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(8), DNSNames: c.Names, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(8 * time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err = x509.CreateCertificate(rand.Reader, cert, ca, key.Public(), root)
	if err != nil {
		t.Fatal(err)
	}
	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err = pki.Save(c.path("fullchain.pem"), chain); err != nil {
		t.Fatal(err)
	}
	pool, err := roots(c.path(c.Root))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.validate(chain, standardKey{root, pool}, now); err == nil {
		t.Fatal("wrong key")
	}
	if _, err = c.validate(chain, standardKey{key, x509.NewCertPool()}, now); err == nil {
		t.Fatal("wrong CA")
	}
	other := c
	other.Names = []string{"another.example.test"}
	if _, err = other.validate(chain, standardKey{key, pool}, now); err == nil {
		t.Fatal("wrong SAN")
	}
	if err = c.execute(context.Background(), "renew", "", false); err != nil {
		t.Fatal(err)
	}
	if err = c.execute(context.Background(), "revoke", "9", false); err == nil {
		t.Fatal("wrong serial")
	}
	if err = pki.Save(c.path("revoked.txt"), []byte("8")); err != nil {
		t.Fatal(err)
	}
	if err = c.execute(context.Background(), "renew", "", false); err == nil {
		t.Fatal("renewing revoked leaf")
	}
	if _, err = os.Stat(c.path("account.pem")); !os.IsNotExist(err) {
		t.Fatal("unexpected registration")
	}
}

func TestOriginBound(t *testing.T) {
	for _, url := range []string{"http://issuer.test/acme/x", "https://other.test/acme/x", "https://issuer.test/other", "https://issuer.test/acme/../other"} {
		req, err := http.NewRequest("GET", url, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = (transport{origin: "issuer.test"}).RoundTrip(req); err == nil {
			t.Fatal(url)
		}
	}
}
