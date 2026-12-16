package pki

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
)

func readAuthority(certPath, keyPath string) (record, error) {
	certData, err := readFile(certPath, maxCertificateBytes)
	if err != nil {
		return record{}, err
	}
	if block, _, _ := decodeImportPEM(certData); block != nil && block.Type == "PUBLIC KEY" {
		return record{}, errors.New("для выпуска нужен сертификат УЦ (CERTIFICATE). Открытый ключ укажите в поле сверки")
	}
	certs, err := readChain(certData)
	if err != nil {
		return record{}, err
	}
	private, err := readFile(keyPath, 128*1024)
	if err != nil {
		return record{}, err
	}
	defer clear(private)
	return authorityMaterial(certs, private)
}

func authorityMaterial(certs []*x509.Certificate, private []byte) (record, error) {
	cert := certs[0]
	if cert.NotBefore.After(nowUTC()) || !cert.NotAfter.After(nowUTC()) {
		return record{}, errors.New("срок действия импортируемого УЦ не включает текущую дату")
	}
	data := record{Authority: Authority{CertificateDER: cert.Raw, CN: cert.Subject.CommonName,
		NotAfter: cert.NotAfter, Algorithm: certificateAlgorithm(cert), Imported: true}}
	if data.CN == "" {
		data.CN = cert.Subject.String()
	}
	if data.CN == "" {
		return record{}, errors.New("у сертификата УЦ отсутствует имя")
	}
	for i, parent := range certs[1:] {
		if !matchesIssuer(certs[i], parent) {
			return record{}, errors.New("цепочка должна начинаться с сертификата подписывающего УЦ и идти к корню")
		}
		data.ChainDER = append(data.ChainDER, parent.Raw)
	}
	private, err := importPrivate(private, data.Algorithm)
	if err != nil {
		return record{}, err
	}
	data.Private = bytes.Clone(private)
	if data.Algorithm.IsGOST() {
		_, _, err = caMaterial(data)
	} else {
		_, _, err = standardIssuer(data)
	}
	return data, err
}

func readChain(data []byte) ([]*x509.Certificate, error) {
	block, tail, isPEM := decodeImportPEM(data)
	if !isPEM {
		if isPKCS12(data) {
			return nil, ErrPKCS12File
		}
		cert, err := x509.ParseCertificate(data)
		if err != nil {
			return nil, fmt.Errorf("не удалось прочитать сертификат X.509: %w", err)
		}
		return []*x509.Certificate{cert}, nil
	}
	var certs []*x509.Certificate
	for {
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, errors.New("некорректный PEM сертификата")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("не удалось прочитать сертификат X.509: %w", err)
		}
		certs = append(certs, cert)
		if len(bytes.TrimSpace(tail)) == 0 {
			return certs, nil
		}
		if len(certs) >= 16 {
			return nil, errors.New("слишком много сертификатов в файле")
		}
		block, tail, _ = decodeImportPEM(tail)
	}
}

type keyEnvelope struct {
	Version   int
	Algorithm pkix.AlgorithmIdentifier
	Private   []byte
}

func importPrivate(data []byte, algorithm Algorithm) ([]byte, error) {
	if block, tail, isPEM := decodeImportPEM(data); isPEM {
		if block == nil || len(bytes.TrimSpace(tail)) != 0 || len(block.Headers) != 0 || block.Type == "ENCRYPTED PRIVATE KEY" {
			return nil, errors.New("для импорта нужен один незашифрованный закрытый ключ PEM или DER")
		}
		data = block.Bytes
	} else if isPKCS12(data) {
		return nil, ErrPKCS12File
	}
	if algorithm.IsGOST() {
		var key keyEnvelope
		p := algorithm.gostProfile()
		if decode(data, &key) != nil || key.Version != 0 {
			return nil, errors.New("ожидается ключ ГОСТ в PKCS#8")
		}
		oid, err := p.parameters(key.Algorithm)
		if err != nil || !oid.Equal(p.curve) {
			return nil, fmt.Errorf("ожидается ключ %s, набор параметров A в PKCS#8", algorithm)
		}
		if len(key.Private) == p.size {
			return key.Private, nil
		}
		var scalar []byte
		if decode(key.Private, &scalar) == nil && len(scalar) == p.size {
			return scalar, nil
		}
		return nil, errors.New("неподдерживаемая упаковка закрытого ключа ГОСТ")
	}
	if _, err := x509.ParsePKCS8PrivateKey(data); err == nil {
		return data, nil
	}
	if key, err := x509.ParsePKCS1PrivateKey(data); err == nil {
		return x509.MarshalPKCS8PrivateKey(key)
	}
	if key, err := x509.ParseECPrivateKey(data); err == nil {
		return x509.MarshalPKCS8PrivateKey(key)
	}
	return nil, errors.New("ожидается закрытый ключ PKCS#8, PKCS#1 или SEC1")
}

func (s *Store) ChainPEM() []byte {
	out := CertificatePEM(s.data.CertificateDER)
	for _, cert := range s.data.ChainDER {
		out = append(out, CertificatePEM(cert)...)
	}
	return out
}

func (s *Store) PrivateKeyPEM() ([]byte, error) {
	if !s.Initialized() {
		return nil, errors.New("сначала создайте или импортируйте УЦ")
	}
	if !s.data.Algorithm.IsGOST() {
		return pemBytes("PRIVATE KEY", s.data.Private), nil
	}
	_, info, err := caMaterial(s.data)
	if err != nil {
		return nil, err
	}
	der, err := (keyPair{private: s.data.Private, public: info}).pkcs8()
	return pemBytes("PRIVATE KEY", der), err
}

func (s *Store) ImportBaseline(path string) error {
	if !s.Initialized() || !s.data.Imported || s.data.CRLNumber != 0 {
		return errors.New("исходный CRL можно загрузить один раз для импортированного УЦ")
	}
	next := s.data
	if err := readBaseline(&next, path); err != nil {
		return err
	}
	next.Certificates = append([]Certificate(nil), next.Certificates...)
	markRevoked(next.Certificates, next.Baseline)
	return s.commit(next)
}

func readBaseline(data *record, path string) error {
	content, err := readFile(path, maxCRLBytes)
	if err != nil {
		return err
	}
	der, err := objectDER(content, "X509 CRL")
	if err != nil {
		return err
	}
	list, err := x509.ParseRevocationList(der)
	if err != nil {
		return err
	}
	ca, err := parseSigningCertificate(*data)
	if err != nil {
		return err
	}
	if list.Number == nil || !list.Number.IsInt64() || list.Number.Sign() <= 0 ||
		list.Number.Int64() == (1<<63)-1 || list.ThisUpdate.After(nowUTC()) ||
		!verifyCRLIssuer(list, ca) {
		return errors.New("исходный CRL должен быть подписан этим УЦ и иметь корректный номер и дату выпуска")
	}
	for _, ext := range list.Extensions {
		if ext.Critical || ext.Id.Equal(oidCRLScope) || ext.Id.Equal(oidDeltaCRL) {
			return errors.New("исходный список должен быть полным прямым CRL")
		}
	}
	for _, rev := range list.RevokedCertificateEntries {
		for _, ext := range rev.Extensions {
			if ext.Critical || ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 29}) {
				return errors.New("неподдерживаемое расширение записи отзыва")
			}
		}
		if rev.ReasonCode == 8 {
			return fmt.Errorf("запись removeFromCRL недопустима в полном CRL")
		}
		data.Baseline = append(data.Baseline, pkix.RevokedCertificate{SerialNumber: rev.SerialNumber,
			RevocationTime: rev.RevocationTime, Extensions: rev.Extensions})
	}
	data.CRL, data.CRLNumber, data.CRLThis, data.CRLNext = der, list.Number.Int64(), list.ThisUpdate, list.NextUpdate
	return nil
}

func markRevoked(items []Certificate, baseline []pkix.RevokedCertificate) {
	if len(baseline) == 0 {
		return
	}
	revoked := make(map[string]pkix.RevokedCertificate, len(baseline))
	for _, entry := range baseline {
		revoked[entry.SerialNumber.Text(16)] = entry
	}
	for i := range items {
		item := &items[i]
		if entry, ok := revoked[item.Serial]; ok && !item.External && item.RevokedAt.IsZero() {
			item.RevokedAt, item.RevokeReason = entry.RevocationTime, revocationReason(entry.Extensions)
		}
	}
}
