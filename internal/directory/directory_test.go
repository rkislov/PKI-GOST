package directory

import (
	"crypto/x509"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/PKI-GOST/internal/pki"
)

func TestRoles(t *testing.T) {
	d := &Client{}
	if d.ValidateRoles("cn=a,dc=test", "CN=A,DC=test") == nil || d.ValidateRoles("plain", "cn=o,dc=test") == nil || d.ValidateRoles("cn=a,dc=test", "cn=o,dc=test") != nil {
		t.Fatal("group DN validation")
	}
}

// Run only in disposable containers. These fixtures never use production URLs.
func TestContainer(t *testing.T) {
	var cfg Config
	var suffix string
	switch os.Getenv("CUS_TEST_DC") {
	case "samba":
		cfg = Config{"samba", "ldaps://dc.pki.test", "dc=pki,dc=test", "/var/lib/samba/private/tls/ca.pem", "/root/bind.json", ""}
		suffix = ",cn=Users," + cfg.BaseDN
	case "freeipa":
		cfg = Config{"freeipa", "ldaps://ipa.idm.test", "dc=idm,dc=test", "/etc/ipa/ca.crt", "/tmp/bind.json", ""}
		suffix = ",cn=groups,cn=accounts," + cfg.BaseDN
	default:
		t.Skip("requires disposable Samba or FreeIPA container")
	}
	cfg.PublicationID = fmt.Sprintf("test-%d", time.Now().UnixNano())
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"alice", "bob", "missing", "*", "blocked"} {
		id, err := d.Resolve(name, "cn=pki-applicants"+suffix, "cn=pki-operators"+suffix)
		if err != nil || id.Operator != (name == "alice") || (id.ID != "") != (name == "alice" || name == "bob") {
			t.Fatalf("login %q: %+v %v", name, id, err)
		}
	}
	for i := 0; i < 2; i++ {
		s, err := pki.Open(t.TempDir() + "/issuer")
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if err = s.InitializeWithAlgorithm("Test CA", 30, "https://pki.test/issuer.crl", pki.GOST); err != nil {
			t.Fatal(err)
		}
		ca := s.Authority()
		cert, err := x509.ParseCertificate(ca.CertificateDER)
		if err != nil {
			t.Fatal(err)
		}
		err = d.Publish(cert, ca.CRL)
		if i == 1 {
			if err == nil {
				t.Fatal("replaced another CA")
			}
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if err = d.Publish(cert, ca.CRL); err != nil {
			t.Fatal(err)
		}
		if err = s.RefreshCRL(); err != nil {
			t.Fatal(err)
		}
		if err = d.Publish(cert, s.Authority().CRL); err != nil {
			t.Fatal(err)
		}
		if err = d.Publish(cert, ca.CRL); err == nil {
			t.Fatal("accepted rollback")
		}
	}
	inv, err := d.Inspect()
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range inv.Nodes {
		t.Log(item.Exists, item.DN)
		if !item.Exists && strings.Contains(item.DN, cfg.PublicationID) {
			t.Fatal("missing publication")
		}
	}
}

func TestUnsafeDirectorySettings(t *testing.T) {
	cfg := Config{Provider: "samba", BaseDN: "dc=pki,dc=test", CAFile: "/missing/ca", BindFile: "/missing/bind"}
	for _, address := range []string{"ldap://dc.pki.test", "ldaps://user@dc.pki.test", "ldaps://dc.pki.test/dc=pki", "ldaps://dc.pki.test?search=x"} {
		cfg.URL = address
		if _, err := New(cfg); err == nil || !strings.Contains(err.Error(), "LDAPS") {
			t.Errorf("accepted URL %s", address)
		}
	}
	cfg.URL = "ldaps://dc.pki.test"
	cfg.PublicationID = "issuer,CN=other"
	if _, err := New(cfg); err == nil || !strings.Contains(err.Error(), "publication_id") {
		t.Fatal("accepted injected DN")
	}
}
