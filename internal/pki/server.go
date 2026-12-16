package pki

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"net"
	"slices"
	"strings"
	"time"
)

// ImportIssuingCA initializes a dedicated online store. Fresh must only be
// asserted for a signing key that has never been used to issue certificates.
func (s *Store) ImportIssuingCA(chainPath, keyPath, baselinePath, crlURL string, fresh bool) error {
	if s.Initialized() || (fresh == (baselinePath != "")) {
		return errors.New("требуется пустое хранилище и ровно один режим: новый УЦ или исходный CRL")
	}
	next, err := readAuthority(chainPath, keyPath)
	if err != nil {
		return err
	}
	if _, _, err := IssuingChain(next.CertificateDER, next.ChainDER); err != nil {
		return err
	}
	next.CRLURL, err = validateCRLURL(crlURL)
	if err != nil || !strings.HasPrefix(next.CRLURL, "https://") {
		return errors.New("для выпускающего УЦ необходим HTTPS-адрес CRL")
	}
	if !fresh {
		if err := readBaseline(&next, baselinePath); err != nil {
			return err
		}
	}
	return s.commitCRLWithInitial(next, fresh)
}

// IssuingChain checks the two-tier topology before an online signer starts.
func IssuingChain(der []byte, parents [][]byte) (issuer, root *x509.Certificate, err error) {
	return issuingChainAt(der, parents, nowUTC())
}

func issuingChainAt(der []byte, parents [][]byte, now time.Time) (issuer, root *x509.Certificate, err error) {
	if len(parents) != 1 {
		return nil, nil, errors.New("требуется цепочка выпускающий УЦ → автономный корень")
	}
	issuer, err = x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	root, err = x509.ParseCertificate(parents[0])
	if err != nil {
		return nil, nil, err
	}
	required := x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	if !issuer.IsCA || !issuer.MaxPathLenZero || issuer.KeyUsage&required != required ||
		root.KeyUsage&required != required || root.MaxPathLenZero ||
		bytes.Equal(issuer.RawSubject, root.RawSubject) || !matchesIssuer(issuer, root) || !matchesIssuer(root, root) ||
		now.Before(issuer.NotBefore) || !now.Before(issuer.NotAfter) ||
		now.Before(root.NotBefore) || !now.Before(root.NotAfter) || issuer.NotAfter.After(root.NotAfter) {
		return nil, nil, errors.New("цепочка должна содержать действующий корень и выпускающий УЦ с pathLen=0 и подписями сертификатов и CRL")
	}
	return issuer, root, nil
}

func ParseIssuingChain(pem []byte) (issuer, root *x509.Certificate, err error) {
	certs, err := readChain(pem)
	if err != nil || len(certs) != 2 {
		return nil, nil, errors.New("ожидается PEM-цепочка из выпускающего УЦ и корня")
	}
	return IssuingChain(certs[0].Raw, [][]byte{certs[1].Raw})
}

func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

func ParsePublishedCertificate(data []byte) (*x509.Certificate, error) {
	der, err := objectDER(data, "CERTIFICATE")
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// CheckIssued binds the downloaded leaf to the issuer and its original CSR.
func CheckIssued(cert, issuer *x509.Certificate, csr []byte) error {
	req, _, _, err := validateRequest(csr)
	now := nowUTC()
	if err != nil || cert.IsCA || !matchesIssuer(cert, issuer) ||
		now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) ||
		!bytes.Equal(cert.RawSubjectPublicKeyInfo, req.RawSubjectPublicKeyInfo) ||
		!bytes.Equal(cert.RawSubject, req.RawSubject) ||
		!slices.Equal(cert.DNSNames, req.DNSNames) ||
		!slices.EqualFunc(cert.IPAddresses, req.IPAddresses, net.IP.Equal) ||
		!slices.Equal(readEKU(cert.Extensions), readEKU(req.Extensions)) {
		return errors.New("сертификат не соответствует запросу или выпускающему УЦ")
	}
	return nil
}

// ValidatePublishedCRL accepts only current, complete, direct CRLs from the pinned issuer.
func ValidatePublishedCRL(data []byte, issuer *x509.Certificate) (*x509.RevocationList, error) {
	return validateIssuerCRL(data, issuer, "")
}

func validateIssuerCRL(data []byte, issuer *x509.Certificate, point string) (*x509.RevocationList, error) {
	der, err := objectDER(data, "X509 CRL")
	if err != nil {
		return nil, err
	}
	list, err := x509.ParseRevocationList(der)
	if err != nil {
		return nil, err
	}
	now := nowUTC()
	// Some external government CRLs omit the optional CRL number.
	if (point == "" && list.Number == nil) || (list.Number != nil && list.Number.Sign() <= 0) || list.ThisUpdate.After(now) ||
		!list.NextUpdate.After(now) || !verifyCRLIssuer(list, issuer) {
		return nil, errors.New("CRL имеет неверную подпись, номер или срок действия")
	}
	for _, ext := range list.Extensions {
		if point != "" && ext.Id.Equal(oidCRLScope) {
			var fields []asn1.RawValue
			if decode(ext.Value, &fields) != nil || len(fields) != 1 || !slices.Contains(pointURIs(fields[0]), point) {
				return nil, errors.New("список выдан для другой точки распространения")
			}
			continue
		}
		if ext.Critical || ext.Id.Equal(oidCRLScope) || ext.Id.Equal(oidDeltaCRL) {
			return nil, errors.New("ожидается полный прямой CRL")
		}
	}
	for _, rev := range list.RevokedCertificateEntries {
		for _, ext := range rev.Extensions {
			if ext.Critical || ext.Id.String() == "2.5.29.29" || rev.ReasonCode == 8 {
				return nil, errors.New("неподдерживаемая запись CRL")
			}
		}
	}
	return list, nil
}

func GenerateIssuerCSR(name string, algorithm Algorithm) (Request, []byte, error) {
	if algorithm == GOST || algorithm == GOST512 {
		// The parent defines all CA extensions. This request contains only the subject and key.
		subject, err := subjectName(name)
		if err != nil {
			return Request{}, nil, err
		}
		key, err := algorithm.gostProfile().newKey()
		if err != nil {
			return Request{}, nil, err
		}
		der, err := key.public.profile().sign(requestInfo{Version: 0, Subject: subject, PublicKey: key.public}, key.private)
		if err != nil {
			return Request{}, nil, err
		}
		req, err := ReadRequest(der)
		if err != nil {
			return Request{}, nil, err
		}
		encoded, err := key.pkcs8()
		return req, pemBytes("PRIVATE KEY", encoded), err
	}
	if _, err := subjectName(name); err != nil {
		return Request{}, nil, err
	}
	key, err := standardKey(algorithm)
	if err != nil {
		return Request{}, nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: strings.TrimSpace(name)},
	}, key)
	if err != nil {
		return Request{}, nil, err
	}
	req, err := ReadRequest(der)
	if err != nil {
		return Request{}, nil, err
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(key)
	return req, pemBytes("PRIVATE KEY", encoded), err
}

// CanReplacePublishedCRL authenticates the previous DER list even if it has
// expired. The caller must validate next with ValidatePublishedCRL first.
func CanReplacePublishedCRL(previous []byte, issuer *x509.Certificate, next *x509.RevocationList) bool {
	old, err := x509.ParseRevocationList(previous)
	return err == nil && len(old.Raw) == len(previous) && old.Number != nil && next.Number.Cmp(old.Number) > 0 && !next.ThisUpdate.Before(old.ThisUpdate) && verifyCRLIssuer(old, issuer)
}
