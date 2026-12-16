package server

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/rkislov/PKI-GOST/internal/deployment"
	"github.com/rkislov/PKI-GOST/internal/directory"
	"github.com/rkislov/PKI-GOST/internal/pki"
)

//go:embed index.html setup.html style.css
var site embed.FS

var page = template.Must(template.ParseFS(site, "index.html", "setup.html"))

type Profile struct {
	ID        string        `json:"id"`
	Name      string        `json:"name"`
	Algorithm pki.Algorithm `json:"algorithm"`
	Usage     pki.Profile   `json:"usage"`
	Days      int           `json:"days"`
}

type Machine struct {
	Name       string   `json:"name"`
	TokenHash  string   `json:"token_sha256"`
	CommonName string   `json:"common_name"`
	DNSNames   []string `json:"dns_names"`
	Profiles   []string `json:"profiles"`
}

type Config struct {
	ACME           *ACMEConfig       `json:"acme,omitempty"`
	OCSPURL        string            `json:"ocsp_url,omitempty"`
	SetupOnly      bool              `json:"setup_only,omitempty"`
	CAAdmins       []string          `json:"ca_admins,omitempty"`
	Setup          *Endpoint         `json:"directory_setup,omitempty"`
	Directory      *directory.Config `json:"directory,omitempty"`
	Origin         string            `json:"origin"`
	RootCRLFile    string            `json:"root_crl_file"`
	ApplicantGroup string            `json:"applicant_group"`
	OperatorGroup  string            `json:"operator_group"`
	Profiles       []Profile         `json:"profiles"`
	Machines       []Machine         `json:"machines"`
}

type principal struct {
	login    string
	name     string
	operator bool
	machine  *Machine
}

type Server struct {
	acme         *acmeServer
	access       sync.RWMutex
	endpoint     *Endpoint
	revision     string
	directory    *directory.Client
	publish      chan struct{}
	publication  publicationStatus
	mu           sync.Mutex
	store        *pki.Store
	settings     Config
	profiles     map[string]Profile
	logger       *slog.Logger
	issuer, root *x509.Certificate
}

func New(store *pki.Store, cfg Config, logger *slog.Logger) (*Server, error) {
	if u, err := deployment.HTTPS(cfg.Origin); err != nil || u.Path != "" || !filepath.IsAbs(cfg.RootCRLFile) ||
		cfg.ApplicantGroup == "" || cfg.OperatorGroup == "" || cfg.ApplicantGroup == cfg.OperatorGroup {
		return nil, errors.New("нужны HTTPS origin, абсолютный путь к CRL корня и две разные группы доступа")
	}
	if cfg.SetupOnly {
		if store.Initialized() || len(cfg.CAAdmins) == 0 {
			return nil, errors.New("для setup_only нужны пустое хранилище и ca_admins")
		}
		svc := &Server{store: store, settings: cfg, logger: logger}
		return svc, svc.initAccess()
	}
	ca := store.Authority()
	issuer, root, err := pki.IssuingChain(ca.CertificateDER, ca.ChainDER)
	if err != nil {
		return nil, err
	}
	u, err := deployment.HTTPS(ca.CRLURL)
	if err != nil || u.Path == "" {
		return nil, errors.New("адрес CRL выпускающего УЦ должен содержать HTTPS URL файла")
	}
	if !store.CanRevoke() || len(cfg.Profiles) == 0 {
		return nil, errors.New("требуются подписанный CRL и хотя бы один профиль")
	}
	profiles := make(map[string]Profile, len(cfg.Profiles))
	for _, p := range cfg.Profiles {
		if !identifier(p.ID) || p.Name == "" || profiles[p.ID].ID != "" || p.Days < 1 || p.Days > 397 ||
			(p.Usage != pki.Client && p.Usage != pki.Server) ||
			(p.Algorithm != pki.RSA && p.Algorithm != pki.ECDSA && p.Algorithm != pki.GOST && p.Algorithm != pki.GOST512 && p.Algorithm != pki.Ed25519) ||
			!store.Accepts(p.Algorithm) {
			return nil, errors.New("недопустимый или несовместимый профиль выпуска: " + p.ID)
		}
		profiles[p.ID] = p
	}
	names, hashes := make(map[string]bool), make(map[string]bool)
	for _, m := range cfg.Machines {
		hash, err := hex.DecodeString(m.TokenHash)
		dns, namesErr := pki.ParseNames(strings.Join(m.DNSNames, ","))
		if !identifier(m.Name) || names[m.Name] || len(hash) != 32 || err != nil ||
			m.TokenHash != strings.ToLower(m.TokenHash) || hashes[m.TokenHash] ||
			m.CommonName == "" || len(m.Profiles) == 0 || namesErr != nil ||
			len(dns.IP) != 0 || len(dns.DNS) != len(m.DNSNames) {
			return nil, errors.New("недопустимая настройка машины: " + m.Name)
		}
		names[m.Name], hashes[m.TokenHash] = true, true
		for _, profile := range m.Profiles {
			p, ok := profiles[profile]
			if !ok || (p.Usage == pki.Server && len(m.DNSNames) == 0) {
				return nil, errors.New("профиль или DNS машины не настроен: " + m.Name)
			}
		}
	}
	if err := checkOCSPURL(cfg.OCSPURL); err != nil {
		return nil, err
	}
	store.SetOCSPURL(cfg.OCSPURL)
	svc := &Server{store: store, settings: cfg, profiles: profiles, logger: logger, issuer: issuer, root: root}
	if cfg.ACME != nil {
		svc.acme, err = newACME(svc, *cfg.ACME)
		if err != nil {
			return nil, err
		}
	}
	return svc, svc.initAccess()
}

func (s *Server) initAccess() error {
	if err := s.loadSetup(); err != nil {
		return err
	}
	cfg := s.settings
	if s.endpoint != nil && !cfg.SetupOnly {
		s.publish = make(chan struct{}, 1)
	}
	if cfg.Directory != nil {
		client, err := directory.New(*cfg.Directory)
		if err != nil {
			return err
		}
		if err = client.ValidateRoles(cfg.ApplicantGroup, cfg.OperatorGroup); err != nil {
			return err
		}
		s.directory = client
		s.queuePublication()
	}
	return nil
}

func (s *Server) verifyRoot() error {
	file, err := os.Open(s.settings.RootCRLFile)
	if err != nil {
		return errors.New("выпуск приостановлен. Корневой CRL недоступен")
	}
	defer file.Close()
	const limit = 16 << 20
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return errors.New("выпуск приостановлен. Некорректный файл корневого CRL")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(data) > limit {
		return errors.New("выпуск приостановлен. Корневой CRL недоступен")
	}
	list, err := pki.ValidatePublishedCRL(data, s.root)
	if err != nil {
		return fmt.Errorf("выпуск приостановлен. Корневой CRL: %w", err)
	}
	for _, entry := range list.RevokedCertificateEntries {
		if entry.SerialNumber.Cmp(s.issuer.SerialNumber) == 0 {
			return errors.New("выпуск приостановлен. Сертификат этого УЦ отозван корнем")
		}
	}
	return nil
}

func identifier(s string) bool {
	return s != "" && len(s) <= 64 && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_')
	}) < 0
}

func (s *Server) Handler() http.Handler {
	routes := http.NewServeMux()
	if s.settings.SetupOnly {
		routes.HandleFunc("GET /{$}", s.authorized(func(w http.ResponseWriter, r *http.Request, p principal) {
			s.render(w, "bootstrap", p.login)
		}, true))
	} else {
		routes.HandleFunc("GET /{$}", s.web(s.home, false))
		routes.HandleFunc("GET /protocols", s.authorized(s.protocols, true))
		routes.HandleFunc("POST /directory/publish", s.web(s.publishForm, true))
	}
	routes.HandleFunc("GET /directory", s.authorized(s.inventory, true))
	routes.HandleFunc("GET /directory/setup", s.authorized(s.setup, true))
	routes.HandleFunc("POST /directory/setup", s.authorized(s.setup, true))
	routes.HandleFunc("POST /directory/setup/apply", s.authorized(s.setup, true))
	routes.HandleFunc("GET /ca/new", s.authorized(s.newIssuer, true))
	routes.HandleFunc("POST /ca/new", s.web(s.newIssuer, true))
	routes.HandleFunc("GET /ca/{id}/issuer.csr", s.authorized(s.getIssuerCSR, true))
	routes.HandleFunc("GET /style.css", s.style)
	if !s.settings.SetupOnly {
		if s.acme != nil {
			routes.Handle("/acme/", s.acme)
		}
		routes.HandleFunc("POST /requests", s.web(s.submitForm, false))
		routes.HandleFunc("POST /requests/{id}/approve", s.web(s.approve, true))
		routes.HandleFunc("POST /requests/{id}/reject", s.web(s.reject, true))
		routes.HandleFunc("GET /requests/{id}/certificate.pem", s.web(s.download, false))
		routes.HandleFunc("POST /certificates/{serial}/revoke", s.web(s.revoke, true))
		routes.HandleFunc("POST /crl", s.web(s.refresh, true))
		routes.HandleFunc("GET /pki/chain.pem", s.chain)
		routes.HandleFunc("GET /pki/issuer.crl", s.crl)
		routes.HandleFunc("POST /api/v1/requests", s.api(s.submitAPI))
		routes.HandleFunc("GET /api/v1/requests/{id}", s.api(s.statusAPI))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		// no-referrer makes browsers send Origin: null on form POSTs.
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Cache-Control", "no-store")
		// ServeMux canonicalization would corrupt Base64 GET requests containing "//".
		if s.settings.OCSPURL != "" && !s.settings.SetupOnly && (r.URL.Path == "/ocsp" || strings.HasPrefix(r.URL.Path, "/ocsp/")) {
			s.ocsp(w, r)
			return
		}
		routes.ServeHTTP(w, r)
	})
}

type action func(http.ResponseWriter, *http.Request, principal)

func (s *Server) web(fn action, operator bool) http.HandlerFunc {
	return s.authorized(func(w http.ResponseWriter, r *http.Request, p principal) {
		s.mu.Lock()
		defer s.mu.Unlock()
		fn(w, r, p)
	}, operator)
}

func (s *Server) authorized(fn action, operator bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := r.Header.Get("X-CUS-User")
		if name == "" || len(name) > 256 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
			http.Error(w, "требуется доменная авторизация", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodPost && (r.Header.Get("Origin") != s.settings.Origin ||
			!strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded")) {
			http.Error(w, "недопустимый источник формы", http.StatusForbidden)
			return
		}
		if r.Pattern == "POST /directory/setup/apply" {
			if !slices.Contains(s.settings.CAAdmins, name) {
				http.Error(w, "нет доступа", http.StatusForbidden)
				return
			}
			s.access.Lock()
			defer s.access.Unlock()
		} else {
			s.access.RLock()
			defer s.access.RUnlock()
		}
		actor := principal{login: name, name: "domain:" + name}
		var allowed bool
		if s.directory != nil {
			id, err := s.directory.Resolve(name, s.settings.ApplicantGroup, s.settings.OperatorGroup)
			if err != nil {
				s.logger.Error("directory lookup failed", "error", err)
				http.Error(w, "доменная проверка недоступна", http.StatusServiceUnavailable)
				return
			}
			actor.name = "directory:" + id.ID
			actor.operator = id.Operator
			allowed = id.ID != ""
		} else {
			groups := strings.Split(r.Header.Get("X-CUS-Groups"), ",")
			for i := range groups {
				groups[i] = strings.TrimSpace(groups[i])
			}
			actor.operator = slices.Contains(groups, s.settings.OperatorGroup)
			allowed = actor.operator || slices.Contains(groups, s.settings.ApplicantGroup)
		}
		if !allowed || (operator && !actor.operator) {
			http.Error(w, "нет доступа", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 512<<10)
		fn(w, r, actor)
	}
}

func (s *Server) api(fn action) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || len(token) != 64 {
			http.Error(w, "доступ машины запрещён", http.StatusUnauthorized)
			return
		}
		hash := sha256.Sum256([]byte(token))
		for i := range s.settings.Machines {
			m := &s.settings.Machines[i]
			if subtle.ConstantTimeCompare([]byte(m.TokenHash), []byte(hex.EncodeToString(hash[:]))) == 1 {
				r.Body = http.MaxBytesReader(w, r.Body, 192<<10)
				s.mu.Lock()
				defer s.mu.Unlock()
				fn(w, r, principal{name: "machine:" + m.Name, machine: m})
				return
			}
		}
		http.Error(w, "доступ машины запрещён", http.StatusUnauthorized)
	}
}

func (s *Server) add(p principal, profile string, csr []byte) (pki.Request, error) {
	rule, ok := s.profiles[profile]
	if !ok {
		return pki.Request{}, errors.New("неизвестный профиль")
	}
	req, err := pki.ReadRequest(csr)
	if err != nil {
		return pki.Request{}, err
	}
	if req.Algorithm != rule.Algorithm {
		return pki.Request{}, errors.New("алгоритм запроса отличается от профиля")
	}
	if rule.Usage == pki.Server && len(req.SAN.DNS)+len(req.SAN.IP) == 0 {
		return pki.Request{}, errors.New("для серверного профиля необходим SAN")
	}
	if rule.Usage == pki.Client && len(req.SAN.DNS)+len(req.SAN.IP) != 0 {
		return pki.Request{}, errors.New("профиль TLS клиента не принимает SAN")
	}
	if m := p.machine; m != nil {
		allowedSubject := pkix.Name{CommonName: m.CommonName}
		if !slices.Contains(m.Profiles, profile) || req.CN != m.CommonName || req.Subject != allowedSubject.String() || len(req.SAN.IP) != 0 {
			return pki.Request{}, errors.New("профиль или имя запрещены для этой машины")
		}
		for _, name := range req.SAN.DNS {
			if !slices.Contains(m.DNSNames, name) {
				return pki.Request{}, errors.New("DNS-имя запрещено для этой машины")
			}
		}
	}
	if existing, exists := s.request(req.ID); exists {
		if existing.Owner != p.name || existing.PresetName != profile {
			return pki.Request{}, errors.New("этот CSR уже зарегистрирован")
		}
		return existing, nil
	}
	req.Owner, req.PresetName = p.name, profile
	if s.directory != nil {
		req.OwnerLogin = p.login
	}
	if err := s.store.AddRequest(req); err != nil {
		return pki.Request{}, err
	}
	s.logger.Info("request submitted", "actor", p.name, "id", req.ID, "profile", profile)
	return req, nil
}

func (s *Server) request(id string) (pki.Request, bool) {
	for _, req := range s.store.Requests() {
		if req.ID == id {
			return req, true
		}
	}
	return pki.Request{}, false
}

func (s *Server) status(req pki.Request) deployment.EnrollmentStatus {
	result := deployment.EnrollmentStatus{ID: req.ID, State: "pending"}
	if !req.RejectedAt.IsZero() {
		result.State, result.Rejection = "rejected", req.Rejection
		return result
	}
	for _, cert := range s.store.Certificates() {
		if req.IssuedSerial != "" && cert.Serial == req.IssuedSerial && cert.RequestID == req.ID {
			if !cert.RevokedAt.IsZero() {
				result.State = "revoked"
			} else {
				result.State, result.Certificate = "issued", pki.CertificatePEM(cert.DER)
			}
			break
		}
	}
	return result
}

func (s *Server) submitAPI(w http.ResponseWriter, r *http.Request, p principal) {
	var input deployment.EnrollmentRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&input); err != nil || dec.Decode(new(any)) != io.EOF {
		http.Error(w, "некорректный запрос JSON", http.StatusBadRequest)
		return
	}
	req, err := s.add(p, input.Profile, input.CSR)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	sendJSON(w, s.status(req))
}

func (s *Server) statusAPI(w http.ResponseWriter, r *http.Request, p principal) {
	req, ok := s.request(r.PathValue("id"))
	if !ok || req.Owner != p.name {
		http.NotFound(w, r)
		return
	}
	sendJSON(w, s.status(req))
}

func sendJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

func (s *Server) chain(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w.Header().Set("Content-Type", "application/x-pem-file")
	_, _ = w.Write(s.store.ChainPEM())
}

func (s *Server) crl(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data := s.store.Authority()
	if !data.CRLNext.After(time.Now()) {
		http.Error(w, "свежий CRL недоступен", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/pkix-crl")
	_, _ = w.Write(data.CRL)
}

func (s *Server) RefreshDue() error {
	if s.settings.SetupOnly {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Until(s.store.Authority().CRLNext) < 24*time.Hour {
		return s.refreshAndQueue()
	}
	return nil
}

func (s *Server) style(w http.ResponseWriter, _ *http.Request) {
	data, _ := site.ReadFile("style.css")
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = w.Write(data)
}

type row struct {
	pki.Request
	State string
}

func (s *Server) home(w http.ResponseWriter, r *http.Request, p principal) {
	var visible []pki.Request
	for _, req := range s.store.Requests() {
		if p.operator || p.name == req.Owner {
			visible = append(visible, req)
		}
	}
	slices.Reverse(visible)
	visible, reqPage := paginate(r, "requests", visible)
	var rows []row
	for _, req := range visible {
		rows = append(rows, row{req, s.status(req).State})
	}
	profiles, profilePage := paginate(r, "profiles", s.settings.Profiles)
	var certs []pki.Certificate
	if p.operator {
		certs = slices.Clone(s.store.Certificates())
		slices.Reverse(certs)
	}
	certs, certPage := paginate(r, "issued", certs)
	var issuanceStatus string
	if p.operator {
		if err := s.verifyRoot(); err != nil {
			issuanceStatus = err.Error()
		}
	}
	view := struct {
		RequestPage, CertPage, ProfilePage  pagination
		Query                               template.URL
		Directory                           *directory.Config
		Publication                         publicationStatus
		Name, User, CRLNext, IssuanceStatus string
		Operator                            bool
		Profiles                            []Profile
		Rows                                []row
		Certificates                        []pki.Certificate
	}{
		reqPage, certPage, profilePage, template.URL(pageParams(r).Encode()), s.settings.Directory, s.publication, s.store.Authority().CN, p.login,
		s.store.Authority().CRLNext.UTC().Format("2006-01-02 15:04 UTC"),
		issuanceStatus, p.operator, profiles, rows, certs,
	}
	var output bytes.Buffer
	if err := page.ExecuteTemplate(&output, "index.html", view); err != nil {
		s.logger.Error("render UI", "error", err)
		http.Error(w, "ошибка интерфейса", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = output.WriteTo(w)
}

func (s *Server) submitForm(w http.ResponseWriter, r *http.Request, p principal) {
	_, err := s.add(p, r.FormValue("profile"), []byte(r.FormValue("csr")))
	s.finish(w, r, p, "register", "", err)
}

func (s *Server) approve(w http.ResponseWriter, r *http.Request, p principal) {
	id := r.PathValue("id")
	req, ok := s.request(id)
	rule, permitted := s.profiles[req.PresetName]
	if !ok || !permitted || rule.Algorithm != req.Algorithm {
		http.NotFound(w, r)
		return
	}
	if err := s.verifyRoot(); err != nil {
		s.finish(w, r, p, "approve", id, err)
		return
	}
	_, err := s.store.Issue(req, rule.Usage, req.SAN.String(), rule.Days, "")
	s.finish(w, r, p, "approve", id, err)
}

func (s *Server) reject(w http.ResponseWriter, r *http.Request, p principal) {
	id := r.PathValue("id")
	s.finish(w, r, p, "reject", id, s.store.RejectRequest(id, r.FormValue("reason")))
}

func (s *Server) revoke(w http.ResponseWriter, r *http.Request, p principal) {
	serial := r.PathValue("serial")
	reason, err := strconv.Atoi(r.FormValue("reason"))
	if err == nil {
		err = s.store.Revoke(serial, pki.Reason(reason))
	}
	if err == nil {
		s.queuePublication()
	}
	s.finish(w, r, p, "revoke", serial, err)
}

func (s *Server) refresh(w http.ResponseWriter, r *http.Request, p principal) {
	s.finish(w, r, p, "refresh-crl", "", s.refreshAndQueue())
}

func (s *Server) download(w http.ResponseWriter, r *http.Request, p principal) {
	req, ok := s.request(r.PathValue("id"))
	if !ok || (!p.operator && req.Owner != p.name) {
		http.NotFound(w, r)
		return
	}
	result := s.status(req)
	if result.State != "issued" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="certificate.pem"`)
	_, _ = w.Write(result.Certificate)
}

func (s *Server) finish(w http.ResponseWriter, r *http.Request, p principal, operation, id string, err error) {
	if err != nil {
		s.logger.Warn("operation failed", "actor", p.name, "operation", operation, "id", id, "error", err)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.logger.Info("operation completed", "actor", p.name, "operation", operation, "id", id)
	target := "/"
	if q := pageParams(r).Encode(); q != "" {
		anchor := "requests"
		if operation == "revoke" {
			anchor = "issued"
		}
		target += "?" + q + "#" + anchor
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}
