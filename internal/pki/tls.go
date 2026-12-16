package pki

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"net"
	"strings"
	"time"
)

type Algorithm string

const (
	GOST    Algorithm = "gost-256"
	GOST512 Algorithm = "gost-512"
	RSA     Algorithm = "rsa"
	ECDSA   Algorithm = "ecdsa"
	Ed25519 Algorithm = "ed25519"
)

func (a Algorithm) String() string {
	switch a {
	case RSA:
		return "RSA"
	case ECDSA:
		return "ECDSA"
	case Ed25519:
		return "Ed25519"
	case GOST512:
		return "ГОСТ 2012/512"
	case GOST, "":
		return "ГОСТ 2012/256"
	default:
		return string(a)
	}
}

func (a Algorithm) IsGOST() bool { return a.gostProfile() != nil }

func standardKey(a Algorithm) (crypto.Signer, error) {
	switch a {
	case RSA:
		return rsa.GenerateKey(rand.Reader, 2048)
	case ECDSA:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	default:
		return nil, errors.New("выберите поддерживаемый алгоритм ключа")
	}
}

func keyAlgorithm(key any) Algorithm {
	switch key := key.(type) {
	case *rsa.PublicKey:
		if key.N.BitLen() >= 2048 {
			return RSA
		}
	case *ecdsa.PublicKey:
		if key.Curve.Params().BitSize >= 256 {
			return ECDSA
		}
	case ed25519.PublicKey:
		return Ed25519
	}
	return ""
}

func certificateAlgorithm(cert *x509.Certificate) Algorithm {
	if a := keyAlgorithm(cert.PublicKey); a != "" {
		return a
	}
	var info publicKeyInfo
	if decode(cert.RawSubjectPublicKeyInfo, &info) == nil && info.profile() != nil {
		return info.profile().algorithm
	}
	return Algorithm(cert.PublicKeyAlgorithm.String())
}

func validateRequest(der []byte) (*x509.CertificateRequest, publicKeyInfo, Algorithm, error) {
	return validateCSR(der, false)
}
func validateCSR(der []byte, allowEmptyCN bool) (*x509.CertificateRequest, publicKeyInfo, Algorithm, error) {
	parsed, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, publicKeyInfo{}, "", err
	}
	if parsed.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm {
		parsed, key, err := verifyRequest(der)
		if err != nil {
			return nil, publicKeyInfo{}, "", err
		}
		return parsed, key, key.profile().algorithm, nil
	}
	algorithm := keyAlgorithm(parsed.PublicKey)
	if algorithm == "" {
		return nil, publicKeyInfo{}, "", errors.New("ожидается RSA от 2048 бит, ECDSA от 256 бит или Ed25519")
	}
	if err := parsed.CheckSignature(); err != nil {
		return nil, publicKeyInfo{}, "", err
	}
	if _, err := subjectName(parsed.Subject.CommonName); err != nil && !(allowEmptyCN && parsed.Subject.CommonName == "") {
		return nil, publicKeyInfo{}, "", err
	}
	return parsed, publicKeyInfo{}, algorithm, nil
}

func (names Names) ipAddresses() []net.IP {
	var ips []net.IP
	for _, ip := range names.IP {
		ips = append(ips, net.ParseIP(ip))
	}
	return ips
}

func generateStandardRequest(cn string, san Names, algorithm Algorithm, usages []asn1.ObjectIdentifier) (Request, []byte, error) {
	if _, err := subjectName(cn); err != nil {
		return Request{}, nil, err
	}
	key, err := standardKey(algorithm)
	if err != nil {
		return Request{}, nil, err
	}
	eku, err := extension(oidEKU, false, usages)
	if err != nil {
		return Request{}, nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: strings.TrimSpace(cn)},
		DNSNames: san.DNS, IPAddresses: san.ipAddresses(), ExtraExtensions: []pkix.Extension{eku},
	}, key)
	if err != nil {
		return Request{}, nil, err
	}
	req, err := ReadRequest(der)
	if err != nil {
		return Request{}, nil, err
	}
	req.LocallyGenerated = true
	private, err := x509.MarshalPKCS8PrivateKey(key)
	return req, pemBytes("PRIVATE KEY", private), err
}

func issueRoot(cn string, algorithm Algorithm, serial *big.Int, from, until time.Time) ([]byte, []byte, error) {
	return issueRootWithPathLen(cn, algorithm, serial, from, until, 0)
}

func issueRootWithPathLen(cn string, algorithm Algorithm, serial *big.Int, from, until time.Time, pathLen int) ([]byte, []byte, error) {
	subject, err := subjectName(cn)
	if err != nil {
		return nil, nil, err
	}
	if algorithm.IsGOST() {
		key, err := algorithm.gostProfile().newKey()
		if err != nil {
			return nil, nil, err
		}
		der, err := issueCertificate(subject, subject, key.public, key.public, serial, from, until,
			key.private, pathLen, nil, Names{}, "", "")
		return der, key.private, err
	}
	key, err := standardKey(algorithm)
	if err != nil {
		return nil, nil, err
	}
	cert := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: strings.TrimSpace(cn)},
		NotBefore: from, NotAfter: until, IsCA: true, BasicConstraintsValid: true, MaxPathLen: pathLen, MaxPathLenZero: pathLen == 0,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, key.Public(), key)
	if err != nil {
		return nil, nil, err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	return der, private, err
}

func parseSigningCertificate(data record) (*x509.Certificate, error) {
	cert, err := x509.ParseCertificate(data.CertificateDER)
	if err != nil || !cert.IsCA || !cert.BasicConstraintsValid || !cert.NotAfter.Equal(data.NotAfter) ||
		len(cert.UnhandledCriticalExtensions) != 0 ||
		(cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageCertSign == 0) {
		return nil, errors.New("некорректный сертификат подписывающего УЦ")
	}
	return cert, nil
}

func standardIssuer(data record) (*x509.Certificate, crypto.Signer, error) {
	cert, err := parseSigningCertificate(data)
	if err != nil {
		return nil, nil, err
	}
	key, err := x509.ParsePKCS8PrivateKey(data.Private)
	if err != nil {
		return nil, nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok || keyAlgorithm(signer.Public()) == "" {
		return nil, nil, errors.New("неподдерживаемый ключ УЦ")
	}
	pub, err := x509.MarshalPKIXPublicKey(signer.Public())
	expected, parseErr := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil || parseErr != nil || !bytes.Equal(pub, expected) {
		return nil, nil, errors.New("ключ не соответствует сертификату УЦ")
	}
	return cert, signer, nil
}

func issueLeaf(data record, parsed *x509.CertificateRequest, public publicKeyInfo, serial *big.Int, from, until time.Time,
	usages []asn1.ObjectIdentifier, san Names, algorithm Algorithm, ocspURL string) ([]byte, error) {
	if data.Algorithm.IsGOST() != algorithm.IsGOST() {
		return nil, errors.New("для этого запроса выберите УЦ того же семейства: ГОСТ или обычный TLS")
	}
	if data.Algorithm.IsGOST() {
		issuer, issuerKey, err := caMaterial(data)
		if err != nil {
			return nil, err
		}
		return issueCertificate(asn1.RawValue{FullBytes: parsed.RawSubject}, issuer, public, issuerKey, serial, from,
			until, data.Private, -1, usages, san, data.CRLURL, ocspURL)
	}
	issuer, key, err := standardIssuer(data)
	if err != nil {
		return nil, err
	}
	usage := x509.KeyUsageDigitalSignature
	if algorithm == RSA {
		for _, oid := range usages {
			if oid.Equal(oidServer) {
				usage |= x509.KeyUsageKeyEncipherment
				break
			}
		}
	}
	eku, err := extension(oidEKU, false, usages)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{SerialNumber: serial, RawSubject: parsed.RawSubject, Subject: parsed.Subject,
		NotBefore: from, NotAfter: until, BasicConstraintsValid: true, KeyUsage: usage,
		ExtraExtensions: []pkix.Extension{eku}, DNSNames: san.DNS, IPAddresses: san.ipAddresses()}
	if ocspURL != "" {
		template.OCSPServer = []string{ocspURL}
	}
	if data.CRLURL != "" {
		template.CRLDistributionPoints = []string{data.CRLURL}
	}
	return x509.CreateCertificate(rand.Reader, template, issuer, parsed.PublicKey, key)
}

func signRevocationList(data record, entries []pkix.RevokedCertificate, number int64, now, next time.Time) ([]byte, error) {
	if data.Algorithm.IsGOST() {
		issuer, key, err := caMaterial(data)
		if err != nil {
			return nil, err
		}
		return makeCRL(issuer, key, data.Private, entries, number, now, next)
	}
	issuer, key, err := standardIssuer(data)
	if err != nil {
		return nil, err
	}
	template := &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: now, NextUpdate: next}
	for _, entry := range entries {
		template.RevokedCertificateEntries = append(template.RevokedCertificateEntries, x509.RevocationListEntry{
			SerialNumber: entry.SerialNumber, RevocationTime: entry.RevocationTime, ReasonCode: int(revocationReason(entry.Extensions)),
		})
	}
	return x509.CreateRevocationList(rand.Reader, template, issuer, key)
}

func revocationReason(extensions []pkix.Extension) Reason {
	for _, ext := range extensions {
		if ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 21}) {
			var reason asn1.Enumerated
			if decode(ext.Value, &reason) == nil {
				return Reason(reason)
			}
		}
	}
	return Unspecified
}
