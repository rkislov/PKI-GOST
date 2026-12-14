package pki

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
)

func (ca OfficialCA) verifyList(data []byte) (*x509.RevocationList, error) {
	issuer, err := x509.ParseCertificate(ca.DER)
	if err != nil {
		return nil, err
	}
	return validateIssuerCRL(data, issuer, ca.CRLURL)
}

func (w *Workspace) listPath(ca OfficialCA) string {
	return filepath.Join(w.dir, "public-crl", ca.Fingerprint()+".crl")
}

func (w *Workspace) OfficialList(ca OfficialCA) (*x509.RevocationList, error) {
	data, err := readFile(w.listPath(ca), maxCRLBytes)
	if err != nil {
		return nil, err
	}
	return ca.verifyList(data)
}

func (w *Workspace) ImportList(ca OfficialCA, path string) (*x509.RevocationList, error) {
	data, err := readFile(path, maxCRLBytes)
	if err != nil {
		return nil, err
	}
	return w.cacheList(ca, data)
}

func (w *Workspace) cacheList(ca OfficialCA, data []byte) (*x509.RevocationList, error) {
	list, err := ca.verifyList(data)
	if err != nil {
		return nil, err
	}
	path := w.listPath(ca)
	if err := ensurePrivateDirectory(filepath.Dir(path)); err != nil {
		return nil, err
	}
	if old, err := w.OfficialList(ca); err == nil {
		if bytes.Equal(list.Raw, old.Raw) {
			return old, nil
		}
		if list.ThisUpdate.Before(old.ThisUpdate) || (old.Number != nil && (list.Number == nil || list.Number.Cmp(old.Number) <= 0)) || (list.ThisUpdate.Equal(old.ThisUpdate) && list.Number == nil) {
			return nil, errors.New("уже есть более свежий или конфликтующий список")
		}
	} else if errors.Is(err, os.ErrPermission) {
		return nil, err
	}
	return list, Save(path, list.Raw)
}

// SyncOfficialLists runs before releasing the workspace lock. Only pinned public
// issuers are contacted. A failed transfer leaves previously verified files intact.
func (w *Workspace) SyncOfficialLists(ctx context.Context, force bool) map[string]string {
	client := publicClient()
	defer client.CloseIdleConnections()
	status := make(map[string]string)
	for _, ca := range OfficialCatalog() {
		if ctx.Err() != nil {
			break
		}
		list, err := w.OfficialList(ca)
		if force || err != nil {
			data, fetchErr := download(ctx, client, ca.CRLURL, maxCRLBytes)
			if fetchErr == nil {
				list, fetchErr = w.cacheList(ca, data)
			}
			if fetchErr != nil {
				status[ca.CRLURL] = "Нет свежей загрузки · доступен импорт из файла"
				if cached, e := w.OfficialList(ca); e == nil {
					status[ca.CRLURL] = "Сохранённый CRL до " + cached.NextUpdate.Local().Format("02.01.2006 15:04")
				}
				continue
			}
		}
		status[ca.CRLURL] = "CRL проверен · до " + list.NextUpdate.Local().Format("02.01.2006 15:04")
	}
	return status
}

func (w *Workspace) CheckCachedList(q CRLQuery) (CRLResult, error) {
	for _, ca := range OfficialCatalog() {
		for _, issuer := range q.issuers {
			if bytes.Equal(issuer.Raw, ca.DER) {
				return q.CheckFile(w.listPath(ca))
			}
		}
	}
	return CRLResult{}, errors.New("нет списка для этого издателя")
}
