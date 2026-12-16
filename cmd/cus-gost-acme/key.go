package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"time"

	"github.com/rkislov/PKI-GOST/internal/pki"
)

// The ACME account signs JWS with ECDSA regardless of the certificate key.
type certificateKey interface {
	CSR(names []string) ([]byte, error)
	Verify(leaf *x509.Certificate, parents []*x509.Certificate, names []string, now time.Time) error
}

func (c config) certificateKey(create bool) (certificateKey, error) {
	path := c.path("privkey.pem")
	algorithm := pki.Algorithm(c.Algorithm)
	if algorithm != pki.GOST && algorithm != pki.GOST512 {
		pool, err := roots(c.path(c.Root))
		if err != nil {
			return nil, err
		}
		key, err := keyFile(path, c.Algorithm, create)
		if err != nil {
			return nil, err
		}
		return standardKey{key, pool}, nil
	}
	root, err := os.ReadFile(c.path(c.Root))
	if err != nil {
		return nil, err
	}
	raw, err := readPrivate(path)
	fresh := create && os.IsNotExist(err)
	if fresh {
		if _, e := os.Lstat(path); !os.IsNotExist(e) {
			return nil, errors.New("путь ключа занят")
		}
		raw, err = pki.NewACMEGOSTKey(algorithm)
	}
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	key, err := pki.LoadACMEGOSTKey(raw, root, algorithm)
	if err != nil {
		return nil, err
	}
	if fresh {
		if err = pki.Save(path, raw); err != nil {
			return nil, err
		}
	}
	return key, nil
}

type standardKey struct {
	signer crypto.Signer
	roots  *x509.CertPool
}

func (k standardKey) CSR(names []string) ([]byte, error) {
	var csr x509.CertificateRequest
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			csr.IPAddresses = append(csr.IPAddresses, ip)
		} else {
			csr.DNSNames = append(csr.DNSNames, n)
		}
	}
	return x509.CreateCertificateRequest(rand.Reader, &csr, k.signer)
}

func (k standardKey) Verify(leaf *x509.Certificate, parents []*x509.Certificate, names []string, now time.Time) error {
	mid := x509.NewCertPool()
	for _, cert := range parents {
		mid.AddCert(cert)
	}
	pub, err := x509.MarshalPKIXPublicKey(k.signer.Public())
	if err != nil || leaf.IsCA || !bytes.Equal(leaf.RawSubjectPublicKeyInfo, pub) || len(leaf.DNSNames)+len(leaf.IPAddresses) != len(names) || len(leaf.URIs)+len(leaf.EmailAddresses) > 0 {
		return errors.New("проверьте ключ и имена сертификата")
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			if !slices.ContainsFunc(leaf.IPAddresses, ip.Equal) {
				return fmt.Errorf("в SAN отсутствует адрес %s", n)
			}
		} else if !slices.Contains(leaf.DNSNames, n) {
			return fmt.Errorf("в SAN отсутствует %s", n)
		}
	}
	_, err = leaf.Verify(x509.VerifyOptions{Roots: k.roots, Intermediates: mid, CurrentTime: now, DNSName: names[0], KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return err
}
