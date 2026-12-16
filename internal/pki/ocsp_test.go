package pki

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

func TestOCSP(t *testing.T) {
	for _, alg := range []Algorithm{RSA, ECDSA, GOST, GOST512} {
		t.Run(alg.String(), func(t *testing.T) {
			s, err := Open(filepath.Join(t.TempDir(), "store"))
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if err = s.InitializeWithAlgorithm("test", 100, "https://pki.test/issuer.crl", alg); err != nil {
				t.Fatal(err)
			}
			s.SetOCSPURL("https://pki.test/ocsp")
			csr, _, err := GenerateRequestWithAlgorithm("app.pki.test", Server, "app.pki.test", alg)
			if err != nil {
				t.Fatal(err)
			}
			req, err := ReadACMERequest(csr.DER, []string{"app.pki.test"})
			if err != nil {
				t.Fatal(err)
			}
			c, err := s.IssueACME(req, "test", 20)
			if err != nil {
				t.Fatal(err)
			}
			ca, _ := x509.ParseCertificate(s.Authority().CertificateDER)
			leaf, err := x509.ParseCertificate(c.DER)
			if err != nil || len(leaf.OCSPServer) != 1 || leaf.OCSPServer[0] != "https://pki.test/ocsp" || !matchesIssuer(leaf, ca) {
				t.Fatalf("AIA or signature: %v", err)
			}
			request := func(sn *big.Int, h crypto.Hash) []byte {
				data, e := ocsp.CreateRequest(&x509.Certificate{SerialNumber: sn}, ca, &ocsp.RequestOptions{Hash: h})
				if e != nil {
					t.Fatal(e)
				}
				return data
			}
			check := func(raw []byte, want int) {
				t.Helper()
				der, e := s.OCSPResponse(raw)
				if e != nil {
					t.Fatal(e)
				}
				if alg.IsGOST() {
					var envelope struct {
						Status asn1.Enumerated
						Body   struct {
							OID asn1.ObjectIdentifier
							Raw []byte
						} `asn1:"explicit,tag:0"`
					}
					if decode(der, &envelope) != nil || !verifyGost(ca, envelope.Body.Raw) {
						t.Fatalf("bad GOST response %x", der)
					}
				}
				resp, e := ocsp.ParseResponse(der, func() *x509.Certificate {
					if alg.IsGOST() {
						return nil
					}
					return ca
				}())
				if e != nil || resp.Status != want || !resp.NextUpdate.After(resp.ThisUpdate) || want == ocsp.Revoked && resp.RevocationReason != ocsp.KeyCompromise {
					t.Fatalf("status: %d response: %+v %v", want, resp, e)
				}
			}
			check(request(leaf.SerialNumber, crypto.SHA1), ocsp.Good)
			raw := request(leaf.SerialNumber, crypto.SHA256)
			check(raw, ocsp.Good)
			check(request(big.NewInt(9), crypto.SHA256), ocsp.Unknown)
			var in statusRequest
			if err := decode(raw, &in); err != nil {
				t.Fatal(err)
			}
			in.TBS.List[0].ID.Name[0] ^= 1
			foreign, _ := asn1.Marshal(in)
			if b, _ := s.OCSPResponse(foreign); !bytes.Equal(b, ocsp.UnauthorizedErrorResponse) {
				t.Fatal("foreign issuer")
			}
			in.TBS.List[0].ID.Name[0] ^= 1
			for _, size := range []int{0, 16, 32, 128, 129} {
				val, _ := asn1.Marshal(bytes.Repeat([]byte{77}, size))
				in.TBS.Extensions = []pkix.Extension{{Id: nonceOID, Value: val}}
				q, _ := asn1.Marshal(in)
				b, e := s.OCSPResponse(q)
				if size == 0 || size > 128 {
					if !bytes.Equal(b, ocsp.MalformedRequestErrorResponse) {
						t.Fatal("invalid nonce")
					}
				} else if e != nil || !bytes.Contains(b, val) {
					t.Fatal("nonce was not echoed")
				}
			}
			if err := s.Revoke(c.Serial, KeyCompromise); err != nil {
				t.Fatal(err)
			}
			check(raw, ocsp.Revoked)
			s.data.CRLNext = time.Now().Add(-time.Hour)
			if b, _ := s.OCSPResponse(raw); !bytes.Equal(b, ocsp.TryLaterErrorResponse) {
				t.Fatal("stale CRL")
			}
		})
	}
}
