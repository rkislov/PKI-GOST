package pki

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// PublicAuthority is reference material only. It never becomes a signer or
// a trust anchor, even when a certificate is added to a previously saved key.
type PublicAuthority struct {
	SPKI        []byte
	Certificate *x509.Certificate
}

func (a PublicAuthority) Fingerprint() string { return fmt.Sprintf("%x", sha256.Sum256(a.SPKI)) }
func (a PublicAuthority) KeyPEM() []byte      { return pemBytes("PUBLIC KEY", a.SPKI) }

func validSPKI(der []byte) bool {
	if _, err := x509.ParsePKIXPublicKey(der); err == nil {
		return true
	}
	var info publicKeyInfo
	if decode(der, &info) != nil {
		return false
	}
	_, _, err := publicMaterial(info)
	return err == nil
}

func checkPublicKey(spki []byte, path string) error {
	data, err := readFile(path, maxCertificateBytes)
	if err != nil {
		return err
	}
	key, err := objectDER(data, "PUBLIC KEY")
	if err != nil || !bytes.Equal(key, spki) {
		return errors.New("открытый ключ не совпадает с ключом сертификата УЦ. Проверьте файл PUBLIC KEY")
	}
	return nil
}

func readPublicAuthority(path string) (PublicAuthority, error) {
	data, err := readFile(path, maxCertificateBytes)
	if err != nil {
		return PublicAuthority{}, err
	}
	return parsePublicAuthority(data)
}

func parsePublicAuthority(data []byte) (PublicAuthority, error) {
	var a PublicAuthority
	if block, tail, _ := decodeImportPEM(data); block != nil && block.Type == "PUBLIC KEY" {
		if len(block.Headers) != 0 || len(bytes.TrimSpace(tail)) != 0 {
			return a, errors.New("выберите один открытый ключ PEM без дополнительных блоков")
		}
		a.SPKI = block.Bytes
	} else {
		certs, err := readChain(data)
		if err != nil {
			return a, err
		}
		if len(certs) != 1 {
			return a, errors.New("для просмотра выберите один сертификат УЦ или его открытый ключ")
		}
		cert := certs[0]
		if !cert.IsCA || !cert.BasicConstraintsValid || (cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageCertSign == 0) {
			return a, errors.New("выберите сертификат удостоверяющего центра с правом выпуска сертификатов")
		}
		a.Certificate = cert
		a.SPKI = cert.RawSubjectPublicKeyInfo
	}
	if !validSPKI(a.SPKI) {
		return a, errors.New("некорректный или неподдерживаемый открытый ключ УЦ")
	}
	return a, nil
}

func (w *Workspace) ImportPublicAuthority(path, publicPath string) (PublicAuthority, error) {
	a, err := readPublicAuthority(path)
	if err != nil {
		return PublicAuthority{}, err
	}
	if publicPath != "" {
		if a.Certificate == nil {
			return PublicAuthority{}, errors.New("для сверки укажите в первом поле сертификат УЦ")
		}
		if err := checkPublicKey(a.SPKI, publicPath); err != nil {
			return PublicAuthority{}, err
		}
	}
	return w.savePublicAuthority(a)
}

// ImportOfficialAuthority copies a public certificate into this workspace.
// Use the same validation, key matching and duplicate checks as file import.
func (w *Workspace) ImportOfficialAuthority(ca OfficialCA) (PublicAuthority, error) {
	a, err := parsePublicAuthority(ca.DER)
	if err != nil {
		return PublicAuthority{}, err
	}
	if a.Certificate == nil {
		return PublicAuthority{}, errors.New("в каталоге нет сертификата УЦ")
	}
	return w.savePublicAuthority(a)
}

func (w *Workspace) savePublicAuthority(a PublicAuthority) (PublicAuthority, error) {
	dir := filepath.Join(w.dir, "public-authorities")
	if err := ensurePrivateDirectory(dir); err != nil {
		return PublicAuthority{}, err
	}
	dest := filepath.Join(dir, a.Fingerprint()+".pem")
	old, err := readPublicAuthority(dest)
	if err == nil {
		if !bytes.Equal(old.SPKI, a.SPKI) {
			return PublicAuthority{}, errors.New("неверный отпечаток сохранённого ключа")
		}
		if a.Certificate == nil || (old.Certificate != nil && old.Certificate.Equal(a.Certificate)) {
			return old, nil
		}
		if old.Certificate != nil {
			return PublicAuthority{}, errors.New("в каталоге уже есть другой сертификат с тем же открытым ключом")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return PublicAuthority{}, err
	}
	data := a.KeyPEM()
	if a.Certificate != nil {
		data = CertificatePEM(a.Certificate.Raw)
	}
	return a, Save(dest, data)
}

func (w *Workspace) PublicAuthorities() ([]PublicAuthority, error) {
	dir := filepath.Join(w.dir, "public-authorities")
	if err := ensurePrivateDirectory(dir); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var list []PublicAuthority
	for _, entry := range entries {
		if filepath.Ext(entry.Name()) != ".pem" || !entry.Type().IsRegular() {
			continue
		}
		a, err := readPublicAuthority(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", entry.Name(), err)
		}
		if entry.Name() != a.Fingerprint()+".pem" {
			return nil, errors.New("отпечаток открытого ключа УЦ не совпадает с именем файла")
		}
		list = append(list, a)
	}
	return list, nil
}
