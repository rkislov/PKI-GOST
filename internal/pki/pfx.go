package pki

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/rkislov/PKI-GOST/internal/gostssl"
)

const maxPFXBytes = 1024 * 1024

type PFX struct {
	certificates [][]byte
	privateKey   []byte
	source       os.FileInfo
}

func OpenPFX(path string, password []byte) (*PFX, error) {
	data, err := readFile(path, maxPFXBytes)
	if err != nil {
		return nil, err
	}
	identity, err := gostssl.DecodePKCS12(data, password)
	if err != nil {
		return nil, err
	}
	if len(identity.Certificates) == 0 {
		clear(identity.PrivateKey)
		return nil, errors.New("в PKCS#12 нет сертификата")
	}
	if _, err := x509.ParseCertificate(identity.Certificates[0]); err != nil {
		clear(identity.PrivateKey)
		return nil, fmt.Errorf("не удалось прочитать сертификат X.509 из PKCS#12: %w", err)
	}
	source, _ := os.Stat(path)
	return &PFX{certificates: identity.Certificates, privateKey: identity.PrivateKey, source: source}, nil
}

func (p *PFX) Close() {
	clear(p.privateKey)
	p.privateKey = nil
}

func (p *PFX) CertificateDER() []byte {
	return p.certificates[0]
}

func (p *PFX) CertificatesDER() [][]byte {
	return slices.Clone(p.certificates)
}

func (p *PFX) HasKey() bool {
	return len(p.privateKey) != 0
}

func (p *PFX) PrivateKeyPEM() []byte {
	return pemBytes("PRIVATE KEY", p.privateKey)
}

func (p *PFX) IsSource(path string) bool {
	info, err := os.Stat(path)
	return err == nil && p.source != nil && os.SameFile(p.source, info)
}

func (p *PFX) SaveTK26(path string, password []byte) error {
	if p.IsSource(path) {
		return errors.New("выберите новое имя, чтобы сохранить исходный PKCS#12")
	}
	data, err := gostssl.EncodeTK26(gostssl.Identity{
		Certificates: p.certificates,
		PrivateKey:   p.privateKey,
	}, password)
	if err != nil {
		return err
	}
	return Save(path, data)
}

func (s *Store) ImportPFX(p *PFX) (Certificate, error) {
	certs, err := p.ParseCertificates()
	if err != nil {
		return Certificate{}, err
	}
	return s.ImportCertificateBundle(p.CertificateDER(), certs)
}

func (w *Workspace) ImportPFX(p *PFX, crlPath string) error {
	if !p.HasKey() {
		return errors.New("в PKCS#12 отсутствует закрытый ключ УЦ")
	}
	certs, err := p.authorityChain()
	if err != nil {
		return err
	}
	data, err := authorityMaterial(certs, p.privateKey)
	if err != nil {
		return err
	}
	return w.importAuthority(data, crlPath)
}

func (p *PFX) ParseCertificates() ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for _, der := range p.certificates {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("некорректный сертификат из цепочки PKCS#12: %w", err)
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

func (p *PFX) authorityChain() ([]*x509.Certificate, error) {
	certs, err := p.ParseCertificates()
	if err != nil {
		return nil, err
	}
	ordered := certs[:1:1]
	remaining := certs[1:]
	for len(remaining) != 0 {
		child := ordered[len(ordered)-1]
		if bytes.Equal(child.RawIssuer, child.RawSubject) && matchesIssuer(child, child) {
			break
		}
		parent := -1
		for i, candidate := range remaining {
			if matchesIssuer(child, candidate) {
				if parent >= 0 {
					return nil, errors.New("в PKCS#12 несколько возможных издателей одного сертификата УЦ")
				}
				parent = i
			}
		}
		if parent == -1 {
			break
		}
		ordered = append(ordered, remaining[parent])
		remaining = append(remaining[:parent], remaining[parent+1:]...)
	}
	return ordered, nil
}

// SavePEMKeys exports the PKCS#8 identity. Write the optional public part
// first, so a collision on either path never leaves an unwanted private key.
func (p *PFX) SavePEMKeys(privatePath, publicPath string) error {
	if !p.HasKey() {
		return errors.New("в PFX нет закрытого ключа")
	}
	if privatePath == "" || privatePath == publicPath || p.IsSource(privatePath) || (publicPath != "" && p.IsSource(publicPath)) {
		return errors.New("выберите разные имена новых файлов для экспорта ключей")
	}
	if publicPath != "" {
		data, err := publicKeyPEM(p.CertificateDER())
		if err != nil {
			return err
		}
		if err := saveNew(publicPath, data); err != nil {
			return err
		}
	}
	key := p.PrivateKeyPEM()
	defer clear(key)
	err := saveNew(privatePath, key)
	if err != nil && publicPath != "" {
		return errors.Join(err, os.Remove(publicPath))
	}
	return err
}
