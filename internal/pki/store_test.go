package pki

import (
	"bytes"
	"crypto/x509"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestLifecycle(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if another, err := Open(dir); err == nil {
		another.Close()
		t.Fatal("second process could open the same authority")
	}
	if err := s.Initialize("EDI Lab Test CA", 90, "https://pki.example.test/ca.crl"); err != nil {
		t.Fatal(err)
	}
	req, key, err := GenerateRequest("test-nginx", Client, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddRequest(req); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(key, []byte("BEGIN CERTIFICATE REQUEST")) {
		t.Fatal("expected a PKCS#8 private key")
	}
	broken := bytes.Clone(req.DER)
	broken[len(broken)-1] ^= 1
	if _, err := ReadRequest(broken); err == nil {
		t.Fatal("modified CSR signature was accepted")
	}
	if _, err := s.Issue(req, Server, "", 30, ""); err == nil {
		t.Fatal("serverAuth issued without SAN")
	}
	if _, err := s.Issue(req, Client, "", 365, ""); err == nil {
		t.Fatal("leaf outlived its CA")
	}
	first, err := s.Issue(req, Client, "", 30, "")
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.Issue(req, Client, "", 30, first.Serial)
	if err != nil || first.Serial == second.Serial || second.Previous != first.Serial {
		t.Fatalf("reissue: %v", err)
	}
	if err := s.Revoke(first.Serial, Superseded); err != nil {
		t.Fatal(err)
	}
	crl, err := x509.ParseRevocationList(s.Authority().CRL)
	if err != nil || len(crl.RevokedCertificateEntries) != 1 ||
		crl.RevokedCertificateEntries[0].SerialNumber.Text(16) != first.Serial ||
		crl.RevokedCertificateEntries[0].ReasonCode != int(Superseded) {
		t.Fatalf("revocation list: %+v, %v", crl, err)
	}
	if err := s.Revoke(first.Serial, Superseded); err == nil {
		t.Fatal("duplicate revocation succeeded")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Certificates()) != 2 || s.Certificates()[0].RevokedAt.IsZero() || len(s.Requests()) != 1 ||
		s.Authority().CRLNumber != 2 {
		t.Fatal("restart lost issuance or revocation")
	}
}

func TestOpenSSLInterop(t *testing.T) {
	for _, alg := range []Algorithm{GOST, GOST512} {
		t.Run(string(alg), func(t *testing.T) { testOpenSSLInterop(t, alg) })
	}
}

func testOpenSSLInterop(t *testing.T, alg Algorithm) {
	conf := os.Getenv("EDI_CA_TEST_OPENSSL_CONF")
	if conf == "" {
		t.Skip("set EDI_CA_TEST_OPENSSL_CONF to run the independent GOST interoperability test")
	}
	dir := t.TempDir()
	openssl := func(wantFailure string, args ...string) string {
		t.Helper()
		cmd := exec.Command("openssl", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "OPENSSL_CONF="+conf, "LC_ALL=C")
		data, err := cmd.CombinedOutput()
		if wantFailure == "" && err != nil ||
			wantFailure != "" && (err == nil || !strings.Contains(string(data), wantFailure)) {
			t.Fatalf("openssl %v: %s (%v)", args, data, err)
		}
		return string(data)
	}
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	store, err := Open(filepath.Join(dir, "ca"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.InitializeWithAlgorithm("EDI Lab Test CA", 90, "https://pki.example.test/ca.crl", alg); err != nil {
		t.Fatal(err)
	}
	write("ca.pem", CertificatePEM(store.Authority().CertificateDER))
	req, key, err := GenerateRequestWithAlgorithm("nginx.stg.test", Client, "", alg)
	if err != nil {
		t.Fatal(err)
	}
	write("client.key", key)
	write("client.csr", RequestPEM(req))
	write("client-req.der", req.DER)
	openssl("", "req", "-in", "client.csr", "-noout", "-verify")
	openssl("", "req", "-in", "client-req.der", "-inform", "DER", "-noout", "-verify")
	keyPublic := openssl("", "pkey", "-in", "client.key", "-pubout")
	client, err := store.Issue(req, Client, "", 30, "")
	if err != nil {
		t.Fatal(err)
	}
	write("client.pem", CertificatePEM(client.DER))
	write("client.cer", client.DER)
	openssl("", "verify", "-purpose", "sslclient", "-CAfile", "ca.pem", "client.pem")
	openssl("unsuitable certificate purpose", "verify", "-purpose", "sslserver", "-CAfile", "ca.pem", "client.pem")
	if keyPublic != openssl("", "x509", "-in", "client.cer", "-inform", "DER", "-noout", "-pubkey") {
		t.Fatal("exported client key does not match the issued certificate")
	}
	bits, param := "256", "TCA"
	if alg == GOST512 {
		bits, param = "512", "A"
	}
	openssl("", "genpkey", "-algorithm", "gost2012_"+bits, "-pkeyopt", "paramset:"+param, "-out", "external.key")
	openssl("", "req", "-new", "-md_gost12_"+bits, "-key", "external.key", "-subj", "/CN=edi.stg.test",
		"-addext", "subjectAltName=DNS:edi.stg.test,IP:192.0.2.5,IP:2001:db8::5",
		"-addext", "extendedKeyUsage=serverAuth", "-addext", "basicConstraints=critical,CA:TRUE", "-outform", "DER", "-out", "external.csr")
	ext, err := RequestFile(filepath.Join(dir, "external.csr"))
	if err != nil {
		t.Fatal(err)
	}
	if ext.Algorithm != alg {
		t.Fatalf("external CSR algorithm %s, expected %s", ext.Algorithm, alg)
	}
	server, err := store.Issue(ext, ext.Profile, ext.SAN.String(), 30, "")
	if err != nil {
		t.Fatal(err)
	}
	write("server.pem", CertificatePEM(server.DER))
	checked, err := x509.ParseCertificate(server.DER)
	if err != nil || checked.IsCA || len(checked.CRLDistributionPoints) != 1 || checked.CRLDistributionPoints[0] != "https://pki.example.test/ca.crl" {
		t.Fatalf("external basicConstraints were copied: %v", err)
	}
	openssl("", "verify", "-purpose", "sslserver", "-verify_hostname", "edi.stg.test", "-CAfile", "ca.pem", "server.pem")
	openssl("", "verify", "-purpose", "sslserver", "-verify_ip", "2001:db8::5", "-CAfile", "ca.pem", "server.pem")
	reissued, err := store.Issue(req, Client, "", 30, client.Serial)
	if err != nil || reissued.Serial == client.Serial {
		t.Fatalf("repeat issuance: %v", err)
	}
	write("reissued.pem", CertificatePEM(reissued.DER))
	write("before.crl", CRLPEM(store.Authority().CRL))
	openssl("", "verify", "-crl_check", "-purpose", "sslclient", "-CAfile", "ca.pem", "-CRLfile", "before.crl", "client.pem")
	if err := store.Revoke(client.Serial, Superseded); err != nil {
		t.Fatal(err)
	}
	write("ca.crl.pem", CRLPEM(store.Authority().CRL))
	write("ca.crl", store.Authority().CRL)
	query, err := store.CRLQuery(client)
	if err != nil {
		t.Fatal(err)
	}
	lookup, err := query.CheckFile(filepath.Join(dir, "ca.crl"))
	if err != nil || lookup.RevokedAt.IsZero() {
		t.Fatalf("local verification of GOST CRL: %+v, %v", lookup, err)
	}
	openssl("", "crl", "-in", "ca.crl", "-inform", "DER", "-CAfile", "ca.pem", "-noout", "-verify")
	openssl("certificate revoked", "verify", "-crl_check", "-purpose", "sslclient", "-CAfile", "ca.pem", "-CRLfile", "ca.crl.pem", "client.pem")
	openssl("", "verify", "-crl_check", "-purpose", "sslclient", "-CAfile", "ca.pem", "-CRLfile", "ca.crl.pem", "reissued.pem")
	t.Log("OpenSSL accepted both CSR encodings, the generated key, clientAuth, external serverAuth with SAN and the renewed certificate. The signed CRL blocks the revoked serial.")
}
