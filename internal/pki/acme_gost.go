package pki

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/tarantool/go-gostcrypto/gost3410curves"
)

// ACMEGOSTKey is the server certificate key, never the ACME account key.
type ACMEGOSTKey struct {
	pair keyPair
	root *x509.Certificate
}

// NewACMEGOSTKey generates the same PKCS#8 TC26 paramSetA key used by the desktop and CA.
func NewACMEGOSTKey(algorithm Algorithm) ([]byte, error) {
	if algorithm == "" {
		return nil, errors.New("укажите алгоритм ключа ГОСТ для ACME")
	}
	k, err := algorithm.gostProfile().newKey()
	if err != nil {
		return nil, err
	}
	der, err := k.pkcs8()
	if err != nil {
		return nil, err
	}
	return pemBytes("PRIVATE KEY", der), nil
}

func LoadACMEGOSTKey(private, rootPEM []byte, algorithm Algorithm) (*ACMEGOSTKey, error) {
	p := algorithm.gostProfile()
	if algorithm == "" || p == nil {
		return nil, errors.New("для ACME требуется ключ ГОСТ")
	}
	root, err := ParsePublishedCertificate(rootPEM)
	if err != nil || !certificateAlgorithm(root).IsGOST() || !matchesIssuer(root, root) || root.MaxPathLenZero || nowUTC().Before(root.NotBefore) || !nowUTC().Before(root.NotAfter) {
		return nil, errors.New("issuer_root должен указывать на действующий корневой сертификат ГОСТ 2012/256 или 2012/512")
	}
	block, rest, _ := decodeImportPEM(private)
	if block == nil || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("ожидается один ключ ГОСТ в PKCS#8 PEM")
	}
	raw, err := importPrivate(block.Bytes, algorithm)
	if err != nil {
		return nil, err
	}
	curve, err := gost3410curves.CurveByOID(p.curve.String())
	if err != nil {
		return nil, err
	}
	reverse(raw)
	pair, err := p.keyPair(curve, new(big.Int).SetBytes(raw))
	if err != nil {
		return nil, err
	}
	// Only accept the exact encoding produced by NewACMEGOSTKey.
	canonical, err := pair.pkcs8()
	if err != nil || !bytes.Equal(canonical, block.Bytes) {
		return nil, errors.New("неверные параметры PKCS#8 ГОСТ, набор A")
	}
	return &ACMEGOSTKey{pair, root}, nil
}

func (k *ACMEGOSTKey) CSR(names []string) ([]byte, error) {
	var cn string
	for _, n := range names {
		if ACMEIdentifierType(n) == "" {
			return nil, errors.New("недопустимый идентификатор ACME")
		}
		if cn == "" && len(n) <= 64 {
			cn = n
		}
	}
	subject, err := subjectName(cn)
	if err != nil {
		return nil, errors.New("для CN ГОСТ требуется хотя бы одно имя или IP длиной до 64 символов")
	}
	san, err := parseNames(strings.Join(names, ","), true)
	if err != nil {
		return nil, err
	}
	der, err := k.pair.request(subject, san, []asn1.ObjectIdentifier{oidServer})
	if err != nil {
		return nil, err
	}
	if _, err = ReadACMERequest(der, names); err != nil {
		return nil, err
	}
	return der, nil
}

// Verify accepts only PKI-GOST's two-tier hierarchy. The server supplies
// the leaf and issuing CA. The offline root comes only from issuer_root.
func (k *ACMEGOSTKey) Verify(leaf *x509.Certificate, parents []*x509.Certificate, names []string, now time.Time) error {
	if leaf == nil || len(parents) != 1 || parents[0] == nil || !certificateAlgorithm(parents[0]).IsGOST() {
		return errors.New("ожидается один промежуточный УЦ ГОСТ после сертификата сервера")
	}
	issuer, root, err := issuingChainAt(parents[0].Raw, [][]byte{k.root.Raw}, now)
	if err != nil {
		return err
	}
	for _, ca := range []*x509.Certificate{issuer, root} {
		for _, ext := range ca.Extensions {
			// Fail closed on CA restrictions not implemented for this profile.
			switch ext.Id.String() {
			case "2.5.29.30", "2.5.29.33", "2.5.29.36", "2.5.29.54":
				return errors.New("ограничения цепочки ГОСТ вне профиля ЦУС")
			}
		}
		if len(ca.ExtKeyUsage)+len(ca.UnknownExtKeyUsage) > 0 && !slices.Contains(ca.ExtKeyUsage, x509.ExtKeyUsageServerAuth) && !slices.Contains(ca.ExtKeyUsage, x509.ExtKeyUsageAny) {
			return errors.New("УЦ не разрешает serverAuth")
		}
	}
	pub, err := asn1.Marshal(k.pair.public)
	if err != nil || !bytes.Equal(pub, leaf.RawSubjectPublicKeyInfo) || !matchesIssuer(leaf, issuer) {
		return errors.New("подпись или открытый ключ сертификата ГОСТ не совпадает")
	}
	if leaf.IsCA || !leaf.BasicConstraintsValid || len(leaf.UnhandledCriticalExtensions) > 0 || leaf.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(leaf.UnknownExtKeyUsage) != 0 || !slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) ||
		!slices.Contains(names, leaf.Subject.CommonName) || leaf.SerialNumber.Sign() <= 0 || !leaf.NotAfter.After(leaf.NotBefore) || leaf.NotAfter.After(issuer.NotAfter) {
		return errors.New("сертификат ГОСТ не соответствует профилю TLS serverAuth")
	}
	if _, err = acmeSAN(leaf.Extensions, names); err != nil {
		return err
	}
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return x509.CertificateInvalidError{Cert: leaf, Reason: x509.Expired, Detail: "сертификат ГОСТ вне срока действия"}
	}
	return nil
}
