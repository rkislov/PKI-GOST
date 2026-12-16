package main

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rkislov/PKI-GOST/internal/pki"
)

func TestGOSTLifecycle(t *testing.T) {
	for _, alg := range []pki.Algorithm{pki.GOST, pki.GOST512} {
		t.Run(string(alg), func(t *testing.T) { testGOSTLifecycle(t, alg, alg) })
	}
	t.Run("512-under-256", func(t *testing.T) { testGOSTLifecycle(t, pki.GOST512, pki.GOST) })
	t.Run("256-under-512", func(t *testing.T) { testGOSTLifecycle(t, pki.GOST, pki.GOST512) })
}

func testGOSTLifecycle(t *testing.T, alg, issuerAlg pki.Algorithm) {
	dir := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	write := func(name string, b []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		must(pki.Save(path, b))
		return path
	}
	open := func(name string) *pki.Store {
		t.Helper()
		s, err := pki.Open(filepath.Join(dir, name))
		must(err)
		t.Cleanup(func() { s.Close() })
		return s
	}
	root := open("offline")
	must(root.InitOfflineRoot("Root", issuerAlg, 730, 60, "https://root.example.test/root.crl"))
	req, priv, err := pki.GenerateIssuerCSR("Issuer", issuerAlg)
	must(err)
	inter, err := root.IssueIntermediate(req, 365)
	must(err)
	parent := pki.CertificatePEM(inter.DER)
	rootPEM := root.ChainPEM()
	issuer := open("online")
	must(issuer.ImportIssuingCA(write("ca.pem", bytes.Join([][]byte{parent, rootPEM}, nil)), write("ca.key", priv), "", "https://ca.example.test/crl", true))
	state := filepath.Join(dir, "client")
	must(run([]string{"init", "--state", state}))
	c := config{dir: state, Directory: "https://ca.example.test/acme/directory", ID: "test", Algorithm: string(alg), Names: []string{"web.example.test", "192.0.2.1", "2001:db8::1"}, Root: "root.pem", Challenge: "http-01"}
	data, err := json.Marshal(c)
	must(err)
	must(pki.Save(c.path("client.json"), data))
	must(pki.Save(c.path(c.Root), rootPEM))
	c, err = load(state)
	must(err)
	issue := func(order string, first bool) *x509.Certificate {
		t.Helper()
		key, err := c.certificateKey(first)
		must(err)
		csr, err := key.CSR(c.Names)
		must(err)
		request, err := pki.ReadACMERequest(csr, c.Names)
		must(err)
		if request.Algorithm != alg {
			t.Fatal("not a GOST CSR")
		}
		csrBad := bytes.Clone(csr)
		csrBad[len(csrBad)-1] ^= 1
		if _, e := pki.ReadACMERequest(csrBad, c.Names); e == nil {
			t.Fatal("modified CSR")
		}
		result, err := issuer.IssueACME(request, order, 30)
		must(err)
		chain := append(pki.CertificatePEM(result.DER), parent...)
		leaf, err := c.validate(chain, key, time.Now())
		must(err)
		must(pki.Save(c.path("fullchain.pem"), chain))
		must(run([]string{"status", "--state", state}))
		return leaf
	}
	a := issue("first", true)
	must(run([]string{"renew", "--state", state}))
	b := issue("second", false)
	if a.SerialNumber.Cmp(b.SerialNumber) == 0 || !bytes.Equal(a.RawSubjectPublicKeyInfo, b.RawSubjectPublicKeyInfo) {
		t.Fatal("wrong renewal serial/key")
	}
	key, err := c.certificateKey(false)
	must(err)
	chain, err := readPrivate(c.path("fullchain.pem"))
	must(err)
	reject := func(why string, cc config, raw []byte, k certificateKey) {
		t.Helper()
		if _, err := cc.validate(raw, k, time.Now()); err == nil {
			t.Fatal("accepted " + why)
		}
	}
	csr, err := key.CSR(c.Names)
	must(err)
	request, err := pki.ReadRequest(csr)
	must(err)
	dual, err := issuer.IssueWithEKU(request, request.SAN.String(), 30, "", []string{pki.ServerAuthOID, pki.ClientAuthOID})
	must(err)
	reject("extra clientAuth", c, append(pki.CertificatePEM(dual.DER), parent...), key)
	reject("missing issuer", c, pki.CertificatePEM(b.Raw), key)
	reject("extra root", c, append(bytes.Clone(chain), rootPEM...), key)
	tampered := bytes.Clone(b.Raw)
	tampered[len(tampered)-1] ^= 1
	reject("tampered signature", c, append(pki.CertificatePEM(tampered), parent...), key)
	wrong := c
	wrong.Names = []string{c.Names[0], "192.0.2.2", c.Names[2]}
	reject("wrong IP", wrong, chain, key)
	wrong.Names = []string{"other.example.test", c.Names[1], c.Names[2]}
	reject("wrong DNS", wrong, chain, key)
	otherKey, err := pki.NewACMEGOSTKey(alg)
	must(err)
	other, err := pki.LoadACMEGOSTKey(otherKey, rootPEM, alg)
	must(err)
	reject("wrong key", c, chain, other)
	block, _ := pem.Decode(otherKey)
	size := 32
	if alg == pki.GOST512 {
		size = 64
	}
	clear(block.Bytes[len(block.Bytes)-size:])
	if _, err = pki.LoadACMEGOSTKey(pem.EncodeToMemory(block), rootPEM, alg); err == nil {
		t.Fatal("zero private scalar")
	}
	foreign := open("foreign")
	must(foreign.InitOfflineRoot("Root", issuerAlg, 730, 60, "https://root.example.test/root.crl"))
	raw, err := readPrivate(c.path("privkey.pem"))
	must(err)
	alt, err := pki.LoadACMEGOSTKey(raw, foreign.ChainPEM(), alg)
	must(err)
	reject("untrusted root with same name", c, chain, alt)
	badAlg := c
	badAlg.Algorithm = "gost-512"
	if c.Algorithm == "gost-512" {
		badAlg.Algorithm = "gost-256"
	}
	if _, err = badAlg.certificateKey(true); err == nil {
		t.Fatal("silently changed GOST key size")
	}
	badAlg.Algorithm = "ecdsa"
	if _, err = badAlg.certificateKey(true); err == nil {
		t.Fatal("silently changed algorithm")
	}
	saved, err := readPrivate(c.path("privkey.pem"))
	must(err)
	if !bytes.Equal(raw, saved) {
		t.Fatal("overwrote key")
	}
	var invalid x509.CertificateInvalidError
	if _, err = c.validate(chain, key, b.NotAfter.Add(time.Hour)); !errors.As(err, &invalid) || invalid.Reason != x509.Expired {
		t.Fatal("expired leaf", err)
	}
	if _, err = key.CSR([]string{"*.example.test"}); err != nil {
		t.Fatal(err)
	}
	if err = run([]string{"revoke", "--state", state, "--serial", a.SerialNumber.Text(16)}); err == nil {
		t.Fatal("wrong serial")
	}
	id := b.SerialNumber.Text(16)
	must(issuer.Revoke(id, pki.CessationOfOperation))
	ca, err := x509.ParseCertificate(inter.DER)
	must(err)
	crl, err := pki.ValidatePublishedCRL(issuer.Authority().CRL, ca)
	must(err)
	if len(crl.RevokedCertificateEntries) != 1 || crl.RevokedCertificateEntries[0].SerialNumber.Cmp(b.SerialNumber) != 0 {
		t.Fatal("wrong CRL")
	}
	must(pki.Save(c.path("revoked.txt"), []byte(id)))
	if err = run([]string{"renew", "--state", state, "--force"}); err == nil {
		t.Fatal("renewing revoked leaf")
	}
	if _, err = os.Stat(c.path("account.pem")); !os.IsNotExist(err) {
		t.Fatal("unexpected account registration")
	}
}
