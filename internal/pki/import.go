package pki

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"slices"
)

const maxCertificateBytes = 512 * 1024

var ErrPKCS12File = errors.New("это контейнер PKCS#12 (.pfx/.p12)")

func readFile(path string, limit int64) ([]byte, error) {
	file, err := openReadFile(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("выберите обычный файл")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if len(data) > int(limit) {
		return nil, errors.New("файл превышает допустимый размер")
	}
	return data, err
}

func objectDER(input []byte, typ string) ([]byte, error) {
	block, rest, isPEM := decodeImportPEM(input)
	if !isPEM {
		if isPKCS12(input) {
			return nil, ErrPKCS12File
		}
		return input, nil
	}
	if block == nil || block.Type != typ || len(bytes.TrimSpace(rest)) != 0 || len(block.Headers) != 0 {
		return nil, errors.New("выберите один объект PEM или DER")
	}
	return block.Bytes, nil
}

// OpenSSL's PKCS#12 command can write Bag Attributes and certificate names
// before each PEM block. Decode one block at a time so a malformed block
// cannot be silently skipped in favor of a later certificate or key.
func decodeImportPEM(input []byte) (*pem.Block, []byte, bool) {
	data := bytes.TrimSpace(input)
	marker := []byte("-----BEGIN ")
	if !bytes.HasPrefix(data, marker) {
		line, _, _ := bytes.Cut(data, []byte("\n"))
		line = bytes.TrimSpace(line)
		if !bytes.Equal(line, []byte("Bag Attributes")) && !bytes.HasPrefix(line, []byte("Bag Attributes:")) {
			return nil, input, false
		}
		at := bytes.Index(data, []byte("\n-----BEGIN "))
		if at < 0 {
			return nil, nil, true
		}
		data = data[at+1:]
	}
	candidate := data
	if at := bytes.Index(data, []byte("\n-----BEGIN ")); at >= 0 {
		candidate = data[:at+1]
	}
	block, tail := pem.Decode(candidate)
	if block == nil {
		return nil, nil, true
	}
	return block, data[len(candidate)-len(tail):], true
}

func isPKCS12(input []byte) bool {
	var envelope struct {
		Version  int
		AuthSafe struct {
			Type    asn1.ObjectIdentifier
			Content asn1.RawValue
		}
	}
	if decode(input, &envelope) != nil || envelope.Version != 3 ||
		envelope.AuthSafe.Content.Class != asn1.ClassContextSpecific ||
		envelope.AuthSafe.Content.Tag != 0 || !envelope.AuthSafe.Content.IsCompound {
		return false
	}
	switch envelope.AuthSafe.Type.String() {
	case "1.2.840.113549.1.7.1", "1.2.840.113549.1.7.2": // CMS data or signedData
		return true
	}
	return false
}

// ReadCertificateFile opens a PEM certificate chain or one DER certificate.
func ReadCertificateFile(path string) ([]*x509.Certificate, error) {
	data, err := readFile(path, maxPFXBytes)
	if err != nil {
		return nil, err
	}
	if len(data) > maxCertificateBytes && !isPKCS12(data) {
		return nil, errors.New("файл сертификата превышает допустимый размер")
	}
	return readChain(data)
}

func (s *Store) ImportCertificate(path string) (Certificate, error) {
	data, err := readFile(path, maxCertificateBytes)
	if err != nil {
		return Certificate{}, err
	}
	der, err := objectDER(data, "CERTIFICATE")
	if err != nil {
		return Certificate{}, err
	}
	return s.ImportCertificateDER(der)
}

func (s *Store) ImportCertificateDER(der []byte) (Certificate, error) {
	return s.ImportCertificateBundle(der, nil)
}

// ImportCertificateBundle retains only the selected journal entry and the
// public issuers that verify it. Reimport can complete a previous leaf-only import.
func (s *Store) ImportCertificateBundle(der []byte, bundle []*x509.Certificate) (Certificate, error) {
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return Certificate{}, fmt.Errorf("не удалось прочитать сертификат X.509: %w", err)
	}
	next := s.data
	if len(bundle) > 0 {
		pool := newIssuerPool()
		for _, c := range bundle {
			pool.add(c, "")
		}
		for _, entry := range pool.path(parsed).Entries[1:] {
			raw := entry.Certificate.Raw
			if !slices.ContainsFunc(next.FileIssuers, func(der []byte) bool { return bytes.Equal(der, raw) }) {
				next.FileIssuers = append(next.FileIssuers, raw)
			}
		}
	}
	for _, existing := range next.Certificates {
		if bytes.Equal(existing.DER, der) {
			if len(next.FileIssuers) != len(s.data.FileIssuers) {
				return existing, s.commit(next)
			}
			return existing, nil
		}
	}
	item := DescribeCertificate(parsed)
	item.External = true
	if s.Initialized() && !parsed.IsCA {
		ca, err := x509.ParseCertificate(s.data.CertificateDER)
		if err != nil {
			return Certificate{}, err
		}
		item.External = !matchesIssuer(parsed, ca)
	}

	next.Certificates = append(append([]Certificate(nil), next.Certificates...), item)
	markRevoked(next.Certificates[len(next.Certificates)-1:], next.Baseline)
	return next.Certificates[len(next.Certificates)-1], s.commit(next)
}

// DescribeCertificate reports the actual extensions and subject from an X.509 certificate.
func DescribeCertificate(parsed *x509.Certificate) Certificate {
	item := Certificate{Algorithm: certificateAlgorithm(parsed), DER: parsed.Raw, Serial: parsed.SerialNumber.Text(16), CN: parsed.Subject.CommonName,
		Subject: parsed.Subject.String(), NotBefore: parsed.NotBefore, NotAfter: parsed.NotAfter, SAN: Names{DNS: parsed.DNSNames}}
	if item.Subject == "" {
		item.Subject = "Сертификат № " + item.Serial
	}
	for _, ip := range parsed.IPAddresses {
		item.SAN.IP = append(item.SAN.IP, ip.String())
	}
	item.ExtendedKeyUsages = readEKU(parsed.Extensions)
	item.Profile = UsageProfile(item.ExtendedKeyUsages)

	return item
}

func (s *Store) RequestFor(cert Certificate) (Request, bool) {
	parsed, err := x509.ParseCertificate(cert.DER)
	if err != nil || cert.External {
		return Request{}, false
	}
	for _, req := range s.data.Requests {
		if !req.RejectedAt.IsZero() {
			continue
		}
		if req.ID == cert.RequestID {
			return req, true
		}
		raw, err := x509.ParseCertificateRequest(req.DER)
		if err == nil && bytes.Equal(raw.RawSubjectPublicKeyInfo, parsed.RawSubjectPublicKeyInfo) &&
			bytes.Equal(raw.RawSubject, parsed.RawSubject) {
			return req, true
		}
	}
	return Request{}, false
}
