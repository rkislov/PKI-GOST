package pki

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
)

const mainAuthority = "main"

var authorityID = regexp.MustCompile(`^ca-[a-zA-Z0-9]+$`)

type AuthorityRef struct {
	ID        string
	CN        string
	Algorithm Algorithm
}

type Workspace struct {
	presets []Preset
	dir     string
	active  string
	ids     []string
	stores  map[string]*Store
}

func OpenWorkspace(dir string) (_ *Workspace, result error) {
	first, err := Open(dir)
	if err != nil {
		return nil, err
	}
	w := &Workspace{dir: dir, active: mainAuthority, ids: []string{mainAuthority}, stores: map[string]*Store{mainAuthority: first}}
	defer func() {
		if result != nil {
			w.Close()
		}
	}()
	path := filepath.Join(dir, "authorities")
	if err := ensurePrivateDirectory(path); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		id := entry.Name()
		if !entry.IsDir() || !authorityID.MatchString(id) {
			continue
		}
		store, err := Open(filepath.Join(path, id))
		if err != nil {
			return nil, fmt.Errorf("открыть УЦ %s: %w", id, err)
		}
		if !store.Initialized() {
			store.Close()
			continue
		}
		w.ids = append(w.ids, id)
		w.stores[id] = store
	}
	if data, err := readFile(filepath.Join(dir, ".active-ca"), 128); err == nil && w.stores[string(data)] != nil {
		w.active = string(data)
	}
	if err := w.readPresets(); err != nil {
		return nil, fmt.Errorf("прочитать пресеты: %w", err)
	}
	return w, nil
}

func (w *Workspace) Active() *Store   { return w.stores[w.active] }
func (w *Workspace) ActiveID() string { return w.active }

func (w *Workspace) Authorities() []AuthorityRef {
	refs := make([]AuthorityRef, 0, len(w.ids))
	for _, id := range w.ids {
		auth := w.stores[id].Authority()
		name := auth.CN
		if name == "" {
			name = "Без УЦ"
		}
		refs = append(refs, AuthorityRef{ID: id, CN: name, Algorithm: auth.Algorithm})
	}
	return refs
}

func (w *Workspace) Switch(id string) error {
	if w.stores[id] == nil {
		return errors.New("УЦ отсутствует в рабочей области")
	}
	if err := Save(filepath.Join(w.dir, ".active-ca"), []byte(id)); err != nil {
		return err
	}
	w.active = id
	return nil
}

func (w *Workspace) Close() error {
	var errs []error
	for _, id := range w.ids {
		errs = append(errs, w.stores[id].Close())
	}
	return errors.Join(errs...)
}

func (w *Workspace) Create(cn string, days int, url string, algorithm Algorithm) error {
	return w.add(func(s *Store) error { return s.InitializeWithAlgorithm(cn, days, url, algorithm) })
}

func (w *Workspace) Import(certPath, keyPath, crlPath string) error {
	return w.ImportSigningAuthority(certPath, keyPath, "", crlPath)
}

func (w *Workspace) ImportSigningAuthority(certPath, keyPath, publicPath, crlPath string) error {
	data, err := readAuthority(certPath, keyPath)
	if err != nil {
		return err
	}
	if publicPath != "" {
		cert, err := x509.ParseCertificate(data.CertificateDER)
		if err != nil {
			return err
		}
		if err := checkPublicKey(cert.RawSubjectPublicKeyInfo, publicPath); err != nil {
			return err
		}
	}
	return w.importAuthority(data, crlPath)
}

func (w *Workspace) importAuthority(data record, crlPath string) error {
	for _, store := range w.stores {
		if bytes.Equal(store.data.CertificateDER, data.CertificateDER) {
			return errors.New("этот УЦ уже добавлен")
		}
	}
	return w.add(func(s *Store) error {
		next := s.data
		next.Authority, next.Private = data.Authority, data.Private
		if crlPath != "" {
			if err := readBaseline(&next, crlPath); err != nil {
				return err
			}
			next.Certificates = append([]Certificate(nil), next.Certificates...)
			markRevoked(next.Certificates, next.Baseline)
		}
		return s.commit(next)
	})
}

func (w *Workspace) add(initialize func(*Store) error) error {
	id := mainAuthority
	store := w.stores[id]
	var dir string
	if store.Initialized() {
		var err error
		dir, err = makeAuthorityDirectory(filepath.Join(w.dir, "authorities"))
		if err != nil {
			return err
		}
		id = filepath.Base(dir)
		store, err = Open(dir)
		if err != nil {
			os.RemoveAll(dir)
			return err
		}
	}
	err := initialize(store)
	if !store.Initialized() {
		if dir != "" {
			store.Close()
			os.RemoveAll(dir)
		}
		return err
	}
	if dir != "" {
		w.ids = append(w.ids, id)
		slices.Sort(w.ids[1:])
		w.stores[id] = store
	}
	return errors.Join(err, w.Switch(id))
}
