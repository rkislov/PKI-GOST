package server

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/rkislov/PKI-GOST/internal/pki"
)

type caView struct {
	User, CN, ID, Error string
	Admin               bool
}

func (s *Server) newIssuer(w http.ResponseWriter, r *http.Request, p principal) {
	v := caView{User: p.login, Admin: slices.Contains(s.settings.CAAdmins, p.login)}
	if r.Method == http.MethodGet {
		if id := r.URL.Query().Get("id"); id != "" && v.Admin {
			req, ok := s.issuerRequest(id)
			if !ok {
				http.NotFound(w, r)
				return
			}
			v.ID, v.CN = id, req.CN
		}
		s.render(w, "issuer", v)
		return
	}
	if !v.Admin {
		http.Error(w, "требуется администратор УЦ", 403)
		return
	}
	if r.ParseForm() != nil {
		http.Error(w, "ошибка формы", 400)
		return
	}
	v.CN = strings.TrimSpace(r.PostFormValue("cn"))
	alg := pki.Algorithm(r.PostFormValue("algorithm"))
	if !slices.Contains([]pki.Algorithm{pki.RSA, pki.ECDSA, pki.GOST, pki.GOST512}, alg) || r.PostFormValue("confirm") != "yes" || v.CN == "" || len([]rune(v.CN)) > 64 {
		http.Error(w, "проверьте CN, алгоритм и подтверждение", 400)
		return
	}
	req, key, err := pki.GenerateIssuerCSR(v.CN, alg)
	defer clear(key)
	if err != nil {
		v.Error = err.Error()
		s.render(w, "issuer", v)
		return
	}
	// One private, non-overwriting staging directory per request. The active
	// authority is never replaced by this operation.
	v.ID = fmt.Sprintf("%x", sha256.Sum256(req.DER))
	dir := filepath.Join(s.store.DataDir(), "issuer-"+v.ID)
	if err = os.Mkdir(dir, 0700); err != nil {
		http.Error(w, "не удалось создать каталог запроса", 500)
		return
	}
	if pki.Save(filepath.Join(dir, "issuer.key"), key) != nil || pki.Save(filepath.Join(dir, "issuer.csr"), pki.RequestPEM(req)) != nil {
		os.RemoveAll(dir)
		http.Error(w, "не удалось записать запрос и ключ", 500)
		return
	}
	s.logger.Info("issuer CSR created", "actor", p.name, "id", v.ID)
	http.Redirect(w, r, "/ca/new?id="+v.ID, http.StatusSeeOther)
}

func (s *Server) issuerRequest(id string) (pki.Request, bool) {
	if len(id) != 64 || strings.Trim(id, "0123456789abcdef") != "" {
		return pki.Request{}, false
	}
	raw, err := os.ReadFile(filepath.Join(s.store.DataDir(), "issuer-"+id, "issuer.csr"))
	if err != nil {
		return pki.Request{}, false
	}
	req, err := pki.ReadRequest(raw)
	return req, err == nil && id == fmt.Sprintf("%x", sha256.Sum256(req.DER))
}

func (s *Server) getIssuerCSR(w http.ResponseWriter, r *http.Request, p principal) {
	if !slices.Contains(s.settings.CAAdmins, p.login) {
		http.Error(w, "нет доступа", 403)
		return
	}
	req, ok := s.issuerRequest(r.PathValue("id"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/pkcs10")
	w.Header().Set("Content-Disposition", "attachment; filename=issuer.csr")
	_, _ = w.Write(pki.RequestPEM(req))
}
