package pki

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
)

type CertificateFormat string

const (
	CertificatePEMFormat CertificateFormat = "PEM"
	CertificateDERFormat CertificateFormat = "DER"
	PublicKeyPEMFormat   CertificateFormat = "PUBLIC KEY"
)

// ExportCA selects the input CA itself or the direct issuer of the first
// certificate. Never substitute an unrelated CA or the leaf's public key.
func ExportCA(certs []*x509.Certificate) (*x509.Certificate, error) {
	if len(certs) == 0 {
		return nil, errors.New("нет сертификатов для экспорта")
	}
	if certs[0].IsCA {
		return certs[0], nil
	}
	var issuer *x509.Certificate
	for _, candidate := range certs[1:] {
		if !matchesIssuer(certs[0], candidate) {
			continue
		}
		if issuer != nil && !bytes.Equal(issuer.Raw, candidate.Raw) {
			return nil, errors.New("найдено несколько сертификатов издателя. Выберите нужный УЦ в просмотре файла")
		}
		issuer = candidate
	}
	if issuer == nil {
		return nil, errors.New("в файле нет подтверждённого сертификата издателя. Откройте сертификат УЦ отдельно")
	}
	return issuer, nil
}

// ExportCertificatePart preserves the original signed certificate or its
// exact SubjectPublicKeyInfo, including GOST curve and digest parameters.
func ExportCertificatePart(path string, cert *x509.Certificate, format CertificateFormat, overwrite bool) error {
	var data []byte
	switch format {
	case CertificatePEMFormat:
		data = CertificatePEM(cert.Raw)
	case CertificateDERFormat:
		data = cert.Raw
	case PublicKeyPEMFormat:
		if len(cert.RawSubjectPublicKeyInfo) == 0 {
			return errors.New("в сертификате нет открытого ключа")
		}
		data = pemBytes("PUBLIC KEY", cert.RawSubjectPublicKeyInfo)
	default:
		return errors.New("неизвестный формат экспорта")
	}
	if overwrite {
		if err := Save(path, data); err != nil {
			return err
		}
	} else if err := saveNew(path, data); err != nil {
		return err
	}
	saved, err := readFile(path, maxPFXBytes)
	if err != nil {
		return fmt.Errorf("не удалось проверить записанный файл: %w", err)
	}
	if format == PublicKeyPEMFormat {
		key, tail := pem.Decode(saved)
		if key == nil || key.Type != "PUBLIC KEY" || len(tail) > 0 || !bytes.Equal(key.Bytes, cert.RawSubjectPublicKeyInfo) {
			return errors.New("записанный открытый ключ отличается от выбранного")
		}
		return nil
	}
	check, err := readChain(saved)
	if err != nil {
		return fmt.Errorf("не удалось проверить записанный сертификат: %w", err)
	}
	if len(check) != 1 || !bytes.Equal(check[0].Raw, cert.Raw) {
		return errors.New("записанный сертификат отличается от выбранного")
	}
	return nil
}

func saveNew(path string, data []byte) error {
	f, err := createPrivateFile(path)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return errors.Join(err, os.Remove(path))
	}
	return nil
}
