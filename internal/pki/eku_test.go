package pki

import (
	"bytes"
	"crypto/x509"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const exampleEKU = "1.2.3.4.5.6"

func TestEKUPresetMigrationAndValidation(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "presets.json")
	if err := os.WriteFile(path, []byte(`[{"Name":"Legacy HTTPS","Algorithm":"ecdsa","Profile":"serverAuth","Days":30}]`), 0600); err != nil {
		t.Fatal(err)
	}
	space, err := OpenWorkspace(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { space.Close() }()
	first := space.Presets()[0]
	if !slices.Equal(DefaultEKU(first.Profile, first.ExtendedKeyUsages), []string{ServerAuthOID}) {
		t.Fatal("legacy TLS preset lost its default usage")
	}
	usages := []string{ServerAuthOID, ClientAuthOID, "  " + exampleEKU, ServerAuthOID}
	item := Preset{Name: first.Name, Algorithm: ECDSA, Days: 90, ExtendedKeyUsages: usages}
	if err := space.SavePreset(first.Name, item); err != nil {
		t.Fatal(err)
	}
	if err := space.Close(); err != nil {
		t.Fatal(err)
	}
	space, err = OpenWorkspace(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := space.Presets()[0]; !slices.Equal(got.ExtendedKeyUsages, []string{ServerAuthOID, ClientAuthOID, exampleEKU}) {
		t.Fatalf("incorrect saved usages: %v", got.ExtendedKeyUsages)
	}
	for _, oid := range []string{"3.1.2", "1.40", "1..2", "1.02", "1.3.x", "1.3.-1", "1.3.2147483648", "2.2147483647"} {
		item.ExtendedKeyUsages = []string{oid}
		if err := space.SavePreset(first.Name, item); err == nil {
			t.Errorf("accepted malformed OID %q", oid)
		}
	}
	item.ExtendedKeyUsages = []string{}
	if err := space.SavePreset(first.Name, item); err == nil {
		t.Error("accepted a preset without any usage")
	}
}

func TestIssueWithMultipleEKUs(t *testing.T) {
	usages := []string{ServerAuthOID, ClientAuthOID, exampleEKU}
	san := "DNS:api.edi.test"
	if _, _, err := GenerateRequestWithEKU("api.edi.test", "", ECDSA, usages); err == nil {
		t.Fatal("serverAuth with additional usages allowed no SAN")
	}
	for _, algorithm := range []Algorithm{GOST, ECDSA} {
		t.Run(algorithm.String(), func(t *testing.T) {
			dir := t.TempDir()
			store, err := Open(filepath.Join(dir, "ca"))
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			if err := store.InitializeWithAlgorithm("Test CA", 90, "", algorithm); err != nil {
				t.Fatal(err)
			}
			req, _, err := GenerateRequestWithEKU("api.edi.test", san, algorithm, usages)
			if err != nil || !req.LocallyGenerated || !slices.Equal(req.ExtendedKeyUsages, usages) {
				t.Fatalf("generated CSR usages: %v, %v", req.ExtendedKeyUsages, err)
			}
			external, err := ReadRequest(RequestPEM(req))
			if err != nil || external.LocallyGenerated || !slices.Equal(external.ExtendedKeyUsages, usages) {
				t.Fatalf("external CSR usages: %v, %v", external.ExtendedKeyUsages, err)
			}

			cert, err := store.IssueWithEKU(external, san, 30, "", usages)
			if err != nil {
				t.Fatal(err)
			}
			reissued, err := store.IssueWithEKU(external, san, 30, cert.Serial, cert.ExtendedKeyUsages)
			if err != nil {
				t.Fatal(err)
			}

			for _, issued := range []Certificate{cert, reissued} {
				parsed, err := x509.ParseCertificate(issued.DER)
				if err != nil {
					t.Fatal(err)
				}
				if got := readEKU(parsed.Extensions); !slices.Equal(got, usages) {
					t.Fatalf("certificate EKU: got %v, want %v", got, usages)
				}
				if err := parsed.VerifyHostname("api.edi.test"); err != nil {
					t.Fatal(err)
				}
				if len(parsed.UnknownExtKeyUsage) != 1 || parsed.UnknownExtKeyUsage[0].String() != exampleEKU {
					t.Fatalf("custom usage lost: %v", parsed.UnknownExtKeyUsage)
				}
				if !algorithm.IsGOST() {
					roots := x509.NewCertPool()
					roots.AppendCertsFromPEM(store.ChainPEM())
					for _, purpose := range []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth} {
						if _, err := parsed.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{purpose}}); err != nil {
							t.Fatalf("verify purpose %v: %v", purpose, err)
						}
					}
				}
			}

			if conf := os.Getenv("EDI_CA_TEST_OPENSSL_CONF"); conf != "" {
				cmd := exec.Command("openssl", "x509", "-noout", "-ext", "extendedKeyUsage")
				cmd.Env = append(os.Environ(), "OPENSSL_CONF="+conf, "LC_ALL=C")
				cmd.Stdin = bytes.NewReader(CertificatePEM(cert.DER))
				out, err := cmd.CombinedOutput()
				decoded := string(out)
				for _, item := range []string{"TLS Web Server Authentication", "TLS Web Client Authentication", exampleEKU} {
					if err != nil || !strings.Contains(decoded, item) {
						t.Fatalf("OpenSSL did not report %s: %s (%v)", item, decoded, err)
					}
				}
				t.Log(strings.TrimSpace(decoded))
			}
		})
	}
}

func TestExternalCSRDoesNotSetIssuanceEKU(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "authority"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.InitializeWithAlgorithm("TLS CA", 90, "", ECDSA); err != nil {
		t.Fatal(err)
	}
	req, _, err := GenerateRequestWithEKU("client.edi.test", "", ECDSA, []string{ClientAuthOID, CodeSigningOID, exampleEKU})
	if err != nil {
		t.Fatal(err)
	}
	external, err := ReadRequest(req.DER)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := store.Issue(external, Client, "", 30, "")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(cert.DER)
	if err != nil {
		t.Fatal(err)
	}
	if got := readEKU(parsed.Extensions); !slices.Equal(got, []string{ClientAuthOID}) {
		t.Fatalf("external CSR changed the chosen EKU: %v", got)
	}
}
