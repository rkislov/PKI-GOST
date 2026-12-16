package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/rkislov/PKI-GOST/internal/deployment"
	"github.com/rkislov/PKI-GOST/internal/pki"
)

const maxCRL = 16 << 20

type Config struct {
	TLSCAFile   string   `json:"tls_ca_file"`
	Authorities []Source `json:"authorities"`
}

type Source struct {
	Name         string      `json:"name"`
	IssuerSHA256 string      `json:"issuer_sha256"`
	RootSHA256   string      `json:"root_sha256"`
	Servers      []string    `json:"servers"`
	RootCRLs     []string    `json:"root_crls"`
	Enrollment   *Enrollment `json:"enrollment,omitempty"`
}

type Enrollment struct {
	Server          string        `json:"server"`
	Token           string        `json:"token"`
	Profile         string        `json:"profile"`
	CommonName      string        `json:"common_name"`
	DNSNames        []string      `json:"dns_names"`
	Algorithm       pki.Algorithm `json:"algorithm"`
	Usage           pki.Profile   `json:"usage"`
	RenewBeforeDays int           `json:"renew_before_days"`
}

type state struct {
	CSR       []byte `json:"csr"`
	Key       []byte `json:"key"`
	Rejection string `json:"rejection,omitempty"`
}

type materials struct {
	chain              []byte
	issuer, root       *x509.Certificate
	issuerCRL, rootCRL *x509.RevocationList
}

type runner struct {
	logger *slog.Logger
	client *http.Client
}

func Run(ctx context.Context, cfg Config, dir, operation, selected string, logger *slog.Logger) error {
	if err := cfg.validate(); err != nil {
		return err
	}
	if len(cfg.Authorities) == 0 {
		return errors.New("не задан ни один УЦ")
	}
	if err := privateDir(dir); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(dir, ".lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("другой экземпляр уже обрабатывает хранилище")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	defer transport.CloseIdleConnections()
	if cfg.TLSCAFile != "" {
		data, err := os.ReadFile(cfg.TLSCAFile)
		if err != nil {
			return err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(data) {
			return errors.New("tls_ca_file не содержит сертификатов HTTPS в PEM")
		}
		transport.TLSClientConfig.RootCAs = pool
	}
	a := runner{logger: logger, client: &http.Client{Transport: transport, Timeout: 12 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	var failures []error
	found := false
	for _, src := range cfg.Authorities {
		if selected != "" && selected != src.Name {
			continue
		}
		found = true
		if err := a.runSource(ctx, filepath.Join(dir, src.Name), operation, src); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", src.Name, err))
		}
	}
	if !found {
		return errors.New("нет такого УЦ в конфигурации")
	}
	return errors.Join(failures...)
}

func (cfg Config) validate() error {
	seen := make(map[string]bool)
	for _, s := range cfg.Authorities {
		if !safeName(s.Name) || seen[s.Name] || !fingerprint(s.IssuerSHA256) || !fingerprint(s.RootSHA256) ||
			len(s.Servers) == 0 || len(s.RootCRLs) == 0 || len(s.Servers) > 8 || len(s.RootCRLs) > 8 {
			return errors.New("нужно уникальное имя УЦ, отпечатки SHA-256, серверы публикации и URL корневого CRL")
		}
		seen[s.Name] = true
		for i, addr := range append(append([]string{}, s.Servers...), s.RootCRLs...) {
			u, err := deployment.HTTPS(addr)
			if err != nil || (i < len(s.Servers) && u.Path != "") || (i >= len(s.Servers) && u.Path == "") {
				return errors.New("сервер публикации задаётся как HTTPS origin, корневой CRL как HTTPS URL файла")
			}
		}
		if e := s.Enrollment; e != nil {
			u, err := deployment.HTTPS(e.Server)
			if err != nil || u.Path != "" || !fingerprint(e.Token) || !safeName(e.Profile) || e.CommonName == "" ||
				e.RenewBeforeDays < 1 || e.RenewBeforeDays > 60 || (e.Usage != pki.Client && e.Usage != pki.Server) ||
				(e.Algorithm != pki.GOST && e.Algorithm != pki.GOST512 && e.Algorithm != pki.ECDSA && e.Algorithm != pki.RSA) {
				return errors.New("некорректная настройка регистрации сертификата для " + s.Name)
			}
		}
	}
	return nil
}

func safeName(s string) bool {
	return s != "" && len(s) <= 64 && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_')
	}) < 0
}

func fingerprint(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32 && strings.ToLower(s) == s
}

func privateDir(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("каталог агента должен принадлежать пользователю службы и иметь права 0700")
	}
	return nil
}

func (a runner) runSource(ctx context.Context, dir, operation string, src Source) error {
	if err := privateDir(dir); err != nil {
		return err
	}
	pendingPath := filepath.Join(dir, "pending.json")
	if operation == "retry" {
		var pending state
		if err := deployment.ReadPrivateJSON(pendingPath, &pending); err != nil {
			return err
		}
		if pending.Rejection == "" {
			return errors.New("повтор разрешён только после отклонения заявки")
		}
		return os.Remove(pendingPath)
	}
	sync := operation == "sync"
	m, err := a.loadMaterials(ctx, dir, src, sync)
	if err != nil {
		return err
	}
	a.logger.Info("CRL verified", "authority", src.Name, "issuer_number", m.issuerCRL.Number.String(),
		"issuer_next", m.issuerCRL.NextUpdate, "root_number", m.rootCRL.Number.String(), "root_next", m.rootCRL.NextUpdate)
	if src.Enrollment == nil {
		return nil
	}

	currentPath := filepath.Join(dir, "current")
	current, err := loadCurrent(currentPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if current != nil {
		if revoked(m.issuerCRL, current) {
			return errors.New("действующий локальный сертификат отозван")
		}
		expiresIn := time.Until(current.NotAfter)
		if expiresIn > 0 {
			csr, err := os.ReadFile(filepath.Join(currentPath, "request.der"))
			if err != nil || pki.CheckIssued(current, m.issuer, csr) != nil {
				return errors.New("установленный сертификат не прошёл проверку по локальному CSR")
			}
		}
		if !sync {
			if expiresIn <= 0 {
				return errors.New("срок локального сертификата истёк")
			}
			a.logger.Info("local certificate verified", "authority", src.Name, "serial", current.SerialNumber.Text(16), "expires", current.NotAfter)
			return nil
		}
		if err := clearActivated(currentPath, pendingPath); err != nil {
			return err
		}
		renewWindow := min(time.Duration(src.Enrollment.RenewBeforeDays)*24*time.Hour, current.NotAfter.Sub(current.NotBefore)/2)
		if expiresIn > renewWindow {
			return nil
		}
	} else if !sync {
		return errors.New("выпущенный сертификат ещё не загружен")
	}
	return a.enroll(ctx, dir, pendingPath, src, m)
}

func clearActivated(currentPath, pendingPath string) error {
	var pending state
	if err := deployment.ReadPrivateJSON(pendingPath, &pending); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer clear(pending.Key)
	csr, err := os.ReadFile(filepath.Join(currentPath, "request.der"))
	if err != nil {
		return err
	}
	if bytes.Equal(pending.CSR, csr) {
		return os.Remove(pendingPath)
	}
	return nil
}

func loadCurrent(currentPath string) (*x509.Certificate, error) {
	data, err := os.ReadFile(filepath.Join(currentPath, "certificate.pem"))
	if err != nil {
		return nil, err
	}
	return pki.ParsePublishedCertificate(data)
}

func revoked(list *x509.RevocationList, cert *x509.Certificate) bool {
	for _, entry := range list.RevokedCertificateEntries {
		if entry.SerialNumber.Cmp(cert.SerialNumber) == 0 {
			return true
		}
	}
	return false
}

func (a runner) loadMaterials(ctx context.Context, dir string, src Source, sync bool) (materials, error) {
	var m materials
	chainPath := filepath.Join(dir, "chain.pem")
	chain, _ := os.ReadFile(chainPath)
	checkChain := func(data []byte) (*x509.Certificate, *x509.Certificate, error) {
		issuer, root, err := pki.ParseIssuingChain(data)
		if err != nil {
			return nil, nil, err
		}
		if pki.Fingerprint(issuer.Raw) != src.IssuerSHA256 || pki.Fingerprint(root.Raw) != src.RootSHA256 {
			return nil, nil, errors.New("отпечаток издателя или корня отличается от настройки")
		}
		return issuer, root, nil
	}
	issuer, root, chainErr := checkChain(chain)
	var issuerURLs []string
	if sync {
		for _, base := range src.Servers {
			issuerURLs = append(issuerURLs, base+"/pki/issuer.crl")
			if chainErr == nil {
				continue
			}
			data, err := a.fetch(ctx, http.MethodGet, base+"/pki/chain.pem", "", nil, 512<<10)
			if err != nil {
				continue
			}
			issuer, root, chainErr = checkChain(data)
			if chainErr == nil {
				if err := pki.Save(chainPath, data); err != nil {
					return m, err
				}
				chain = data
			}
		}
	}
	if chainErr != nil {
		return m, fmt.Errorf("цепочка УЦ недоступна: %w", chainErr)
	}
	m.chain, m.issuer, m.root = chain, issuer, root
	var err error
	var rootURLs []string
	if sync {
		rootURLs = src.RootCRLs
	}
	m.rootCRL, err = a.updateCRL(ctx, filepath.Join(dir, "root.crl"), root, rootURLs)
	if err != nil {
		return m, fmt.Errorf("CRL корня: %w", err)
	}
	if revoked(m.rootCRL, issuer) {
		return m, errors.New("сертификат выпускающего УЦ отозван корнем")
	}
	m.issuerCRL, err = a.updateCRL(ctx, filepath.Join(dir, "issuer.crl"), issuer, issuerURLs)
	if err != nil {
		return m, fmt.Errorf("CRL выпускающего УЦ: %w", err)
	}
	return m, nil
}

func (a runner) updateCRL(ctx context.Context, path string, issuer *x509.Certificate, urls []string) (*x509.RevocationList, error) {
	cached, _ := os.ReadFile(path)
	previous, _ := x509.ParseRevocationList(cached)
	best, err := pki.ValidatePublishedCRL(cached, issuer)
	for _, address := range urls {
		data, fetchErr := a.fetch(ctx, http.MethodGet, address, "", nil, maxCRL)
		if fetchErr != nil {
			a.logger.Warn("CRL endpoint unavailable", "url", address, "error", fetchErr)
			continue
		}
		list, validationErr := pki.ValidatePublishedCRL(data, issuer)
		if validationErr != nil {
			a.logger.Warn("CRL rejected", "url", address, "error", validationErr)
			continue
		}
		if previous != nil && previous.Number != nil &&
			(list.Number.Cmp(previous.Number) < 0 || (list.Number.Cmp(previous.Number) == 0 && !bytes.Equal(list.Raw, previous.Raw))) {
			a.logger.Warn("CRL rollback or number collision", "url", address)
			continue
		}
		if best == nil || list.Number.Cmp(best.Number) > 0 {
			best = list
		} else if list.Number.Cmp(best.Number) == 0 && !bytes.Equal(list.Raw, best.Raw) {
			return nil, errors.New("зеркала вернули разные подписанные списки с одинаковым номером")
		}
	}
	if best == nil {
		return nil, fmt.Errorf("нет актуального подписанного списка: %w", err)
	}
	if !bytes.Equal(best.Raw, cached) {
		if err := pki.Save(path, best.Raw); err != nil {
			return nil, err
		}
	}
	return best, nil
}

func (a runner) enroll(ctx context.Context, dir, pendingPath string, src Source, m materials) error {
	e := src.Enrollment
	var pending state
	err := deployment.ReadPrivateJSON(pendingPath, &pending)
	if errors.Is(err, os.ErrNotExist) {
		req, key, err := pki.GenerateRequestWithAlgorithm(e.CommonName, e.Usage, strings.Join(e.DNSNames, ","), e.Algorithm)
		if err != nil {
			return err
		}
		pending.CSR, pending.Key = req.DER, key
		if err := saveState(pendingPath, pending); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	defer clear(pending.Key)
	if pending.Rejection != "" {
		return errors.New("заявка отклонена: " + pending.Rejection)
	}
	req, err := pki.ReadRequest(pending.CSR)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(deployment.EnrollmentRequest{Profile: e.Profile, CSR: pending.CSR})
	if err != nil {
		return err
	}
	data, err := a.fetch(ctx, http.MethodPost, e.Server+"/api/v1/requests", e.Token, payload, 256<<10)
	if err != nil {
		return err
	}
	var result deployment.EnrollmentStatus
	if err := json.Unmarshal(data, &result); err != nil || result.ID != req.ID {
		return errors.New("ответ сервера относится к другой заявке")
	}
	switch result.State {
	case "pending":
		a.logger.Info("waiting for approval", "authority", src.Name, "request", req.ID)
		return nil
	case "rejected":
		pending.Rejection = result.Rejection
		if pending.Rejection == "" {
			pending.Rejection = "причина не указана"
		}
		if err := saveState(pendingPath, pending); err != nil {
			return err
		}
		return errors.New("заявка отклонена: " + pending.Rejection)
	case "issued":
		cert, err := pki.ParsePublishedCertificate(result.Certificate)
		if err != nil || pki.CheckIssued(cert, m.issuer, pending.CSR) != nil || revoked(m.issuerCRL, cert) {
			return errors.New("сертификат не соответствует запросу, издателю или проверке отзыва")
		}
		if err := installCertificate(dir, req.ID, pending, result.Certificate, m.chain); err != nil {
			return err
		}
		a.logger.Info("certificate installed", "authority", src.Name, "serial", cert.SerialNumber.Text(16), "expires", cert.NotAfter)
		return os.Remove(pendingPath)
	default:
		return errors.New("сервер вернул недоступный сертификат")
	}
}

func saveState(path string, value state) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	defer clear(data)
	return pki.Save(path, data)
}

func installCertificate(dir, id string, pending state, cert, chain []byte) error {
	versions := filepath.Join(dir, "versions")
	if err := privateDir(versions); err != nil {
		return err
	}
	gen := filepath.Join(versions, id)
	if err := privateDir(gen); err != nil {
		return err
	}
	identity := bytes.Join([][]byte{cert, chain, pending.Key}, nil)
	defer clear(identity)
	for _, file := range []struct {
		name string
		data []byte
	}{
		{"certificate.pem", cert}, {"issuer-chain.pem", chain}, {"identity.pem", identity}, {"request.der", pending.CSR},
	} {
		if err := pki.Save(filepath.Join(gen, file.name), file.data); err != nil {
			return err
		}
	}
	next := filepath.Join(dir, ".current-next")
	if err := os.Remove(next); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Symlink(filepath.Join("versions", id), next); err != nil {
		return err
	}
	return os.Rename(next, filepath.Join(dir, "current"))
}

func (a runner) fetch(ctx context.Context, method, uri, token string, payload []byte, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, uri, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("сервер %s вернул HTTP %d", req.URL.Host, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("не удалось прочитать ответ или превышен лимит размера")
	}
	return data, nil
}
