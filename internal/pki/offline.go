package pki

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"strings"
	"time"
)

func (s *Store) InitOfflineRoot(cn string, algorithm Algorithm, days, crlDays int, crlURL string) error {
	if s.Initialized() || days < 2 || days > 3650 || crlDays < 1 || crlDays > 365 {
		return errors.New("требуется пустое хранилище, срок корня 2–3650 дней и срок его CRL 1–365 дней")
	}
	crlURL, err := validateCRLURL(crlURL)
	if err != nil || !strings.HasPrefix(crlURL, "https://") {
		return errors.New("корню нужен стабильный HTTPS-адрес публичного CRL")
	}
	serial, err := randomSerial()
	if err != nil {
		return err
	}
	now := nowUTC()
	until := now.AddDate(0, 0, days)
	cert, key, err := issueRootWithPathLen(cn, algorithm, serial, now.Add(-time.Minute), until, 1)
	if err != nil {
		return err
	}
	next := s.data
	next.Authority = Authority{Algorithm: algorithm, CN: strings.TrimSpace(cn), CertificateDER: cert, CRLURL: crlURL, NotAfter: until}
	next.Private, next.OfflineCRLDays = key, crlDays
	return s.commitCRL(next)
}

func (s *Store) RequireOfflineRoot() error {
	if s.data.OfflineCRLDays < 1 || s.data.OfflineCRLDays > 365 {
		return errors.New("команда требует отдельное хранилище автономного корня")
	}
	return nil
}

// IssueIntermediate issues only CA certificates with pathLen=0. Repeating the
// same CSR returns the existing certificate, so an export can safely be retried.
func (s *Store) IssueIntermediate(req Request, days int) (Certificate, error) {
	if err := s.RequireOfflineRoot(); err != nil {
		return Certificate{}, err
	}
	req, err := ReadRequest(req.DER)
	if err != nil {
		return Certificate{}, err
	}
	for _, existing := range s.data.Certificates {
		if existing.RequestID == req.ID {
			if !existing.RevokedAt.IsZero() {
				return Certificate{}, errors.New("УЦ отозван. Создайте новый ключ и CSR")
			}
			return existing, nil
		}
	}
	now := nowUTC()
	until := now.AddDate(0, 0, days)
	if days < 1 || days > 3650 || until.After(s.data.NotAfter) || !s.Accepts(req.Algorithm) {
		return Certificate{}, errors.New("срок промежуточного УЦ или семейство его ключа несовместимы с корнем")
	}
	parsed, public, algorithm, err := validateRequest(req.DER)
	if err != nil {
		return Certificate{}, err
	}
	root, err := parseSigningCertificate(s.data)
	if err != nil || root.MaxPathLen != 1 {
		return Certificate{}, errors.New("сертификат корня должен иметь pathLen=1")
	}
	if bytes.Equal(parsed.RawSubject, root.RawSubject) || bytes.Equal(parsed.RawSubjectPublicKeyInfo, root.RawSubjectPublicKeyInfo) {
		return Certificate{}, errors.New("выпускающему УЦ нужны отдельные имя и ключ")
	}
	from := now.Add(-time.Minute)
	if from.Before(root.NotBefore) {
		from = root.NotBefore
	}
	serial, err := randomSerial()
	if err != nil {
		return Certificate{}, err
	}
	var der []byte
	if algorithm.IsGOST() {
		issuer, key, err := caMaterial(s.data)
		if err != nil {
			return Certificate{}, err
		}
		der, err = issueCertificate(asn1.RawValue{FullBytes: parsed.RawSubject}, issuer, public, key,
			serial, from, until, s.data.Private, 0, nil, Names{}, s.data.CRLURL, "")
		if err != nil {
			return Certificate{}, err
		}
	} else {
		issuer, key, err := standardIssuer(s.data)
		if err != nil {
			return Certificate{}, err
		}
		der, err = x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: serial, RawSubject: parsed.RawSubject, Subject: parsed.Subject,
			NotBefore: from, NotAfter: until, IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, CRLDistributionPoints: []string{s.data.CRLURL},
		}, issuer, parsed.PublicKey, key)
		if err != nil {
			return Certificate{}, err
		}
	}
	cert := Certificate{Algorithm: algorithm, CN: req.CN, Subject: req.Subject, DER: der,
		RequestID: req.ID, Serial: serial.Text(16), NotBefore: from, NotAfter: until}
	next := s.data
	next.Certificates = append(append([]Certificate(nil), next.Certificates...), cert)
	return cert, s.commit(next)
}
