package pki

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func (s *Store) PublicationDir() string { return s.data.PublicationDir }

func (s *Store) PublicationStatus() (string, error) {
	if s.data.PublicationDir == "" {
		return "", nil
	}
	name := fmt.Sprintf("%x", sha256.Sum256(s.data.CertificateDER))
	return filepath.Join(s.data.PublicationDir, name), s.publicationErr
}

func (s *Store) SetPublicationDir(dir string) error {
	if !s.Initialized() {
		return errors.New("сначала создайте или импортируйте УЦ")
	}
	dir = strings.TrimSpace(dir)
	if dir != "" {
		if !filepath.IsAbs(dir) {
			return errors.New("укажите абсолютный путь к существующему каталогу публикации")
		}
		var err error
		dir, err = filepath.EvalSymlinks(dir)
		if err != nil {
			return fmt.Errorf("открыть каталог публикации: %w", err)
		}
		if err := s.checkPublicationRoot(dir); err != nil {
			return err
		}
	}
	if dir == s.data.PublicationDir {
		_ = s.Publish()
		return nil
	}
	next := s.data
	next.PublicationDir = dir
	return s.commit(next)
}

func (s *Store) checkPublicationRoot(dir string) error {
	if err := checkPublicDir(dir); err != nil {
		return err
	}
	private, err := filepath.Abs(s.dir)
	if err != nil {
		return err
	}
	private, err = filepath.EvalSymlinks(private)
	if err != nil {
		return err
	}
	if authorityID.MatchString(filepath.Base(private)) && filepath.Base(filepath.Dir(private)) == "authorities" {
		private = filepath.Dir(filepath.Dir(private))
	}
	contains := func(parent, path string) bool {
		rel, err := filepath.Rel(parent, path)
		return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
	}
	if contains(private, dir) || contains(dir, private) {
		return errors.New("выберите отдельный каталог вне рабочей области ЦУС-ГОСТ")
	}
	return nil
}

func checkPublicDir(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || !ok || owner.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("каталог %s должен принадлежать текущему пользователю и разрешать запись только владельцу", path)
	}
	return nil
}

// Publish updates the public files independently of the already committed CA state.
func (s *Store) Publish() (result error) {
	defer func() { s.publicationErr = result }()
	path, _ := s.PublicationStatus()
	if path == "" {
		return nil
	}
	if err := s.checkPublicationRoot(s.data.PublicationDir); err != nil {
		return err
	}
	keys := filepath.Join(path, "keys")
	for _, dir := range []string{path, keys} {
		if err := os.Mkdir(dir, 0755); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		if err := checkPublicDir(dir); err != nil {
			return err
		}
	}
	issuerDir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer issuerDir.Close()
	if err := syscall.Flock(int(issuerDir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("каталог УЦ уже используется для публикации: %w", err)
	}
	if len(s.data.CRL) != 0 {
		file := filepath.Join(path, "issuer.crl")
		if existing, err := readFile(file, 32<<20); err == nil {
			if list, err := x509.ParseRevocationList(existing); err == nil && list.Number != nil &&
				list.Number.Cmp(big.NewInt(s.data.CRLNumber)) > 0 {
				return errors.New("в каталоге уже опубликован CRL с более высоким номером")
			}
		}
		if err := writePublic(file, s.data.CRL); err != nil {
			return err
		}
	}
	issuerKey, err := publicKeyPEM(s.data.CertificateDER)
	if err != nil {
		return err
	}
	if err := writePublic(filepath.Join(path, "ca-public-key.pem"), issuerKey); err != nil {
		return err
	}
	if err := writePublic(filepath.Join(path, "ca-chain.pem"), s.ChainPEM()); err != nil {
		return err
	}
	for _, item := range s.data.Certificates {
		if item.External {
			continue
		}
		cert, err := x509.ParseCertificate(item.DER)
		if err != nil {
			return err
		}
		if err := writePublic(filepath.Join(keys, cert.SerialNumber.Text(16)+".pem"),
			pemBytes("PUBLIC KEY", cert.RawSubjectPublicKeyInfo)); err != nil {
			return err
		}
	}
	return nil
}

func publicKeyPEM(der []byte) ([]byte, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return pemBytes("PUBLIC KEY", cert.RawSubjectPublicKeyInfo), nil
}

func writePublic(path string, data []byte) error {
	if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() && info.Mode().Perm() == 0644 {
		if existing, err := readFile(path, int64(len(data))+1); err == nil && bytes.Equal(existing, data) {
			return nil
		}
	}
	return saveWithMode(path, data, 0644)
}
