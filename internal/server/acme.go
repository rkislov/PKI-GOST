package server

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/rkislov/PKI-GOST/internal/deployment"
	"github.com/rkislov/PKI-GOST/internal/pki"
)

// The ACME API has separate authentication and a narrower issuance policy
// than the operator UI. Enrollment never trusts identity headers.
type ACMEConfig struct {
	Profiles []string     `json:"profiles"`
	Clients  []ACMEClient `json:"clients"`
}

type ACMEClient struct {
	ID          string       `json:"id"`
	EABFile     string       `json:"eab_file"`
	DNSNames    []string     `json:"dns_names"`
	IPAddresses []netip.Addr `json:"ip_addresses,omitempty"`
	TLSIPs      []netip.Addr `json:"tls_alpn_01_ips,omitempty"`
	DNSAccount  bool         `json:"dns_account_01,omitempty"`
	DNS01       bool         `json:"dns_01,omitempty"`
	HTTPIPs     []netip.Addr `json:"http_01_ips,omitempty"`
}

type account struct {
	Key      jose.JSONWebKey
	Contact  []string
	Disabled bool
}

type acmeServer struct {
	parent      *Server
	prefix, dir string
	mu          sync.Mutex
	nonces      map[string]time.Time
	clients     map[string]ACMEClient
	accounts    map[string]account
	rules       map[pki.Algorithm]Profile
	validation  chan struct{}
	lookupTXT   func(context.Context, string) ([]string, error)
}

type object = map[string]any

var b64 = base64.RawURLEncoding.Strict()

func acmeToken() string {
	var b [32]byte
	rand.Read(b[:])
	return b64.EncodeToString(b[:])
}

func thumb(j jose.JSONWebKey) string {
	t, err := j.Thumbprint(crypto.SHA256)
	if err != nil {
		return ""
	}
	return b64.EncodeToString(t)
}

func allowedKey(j jose.JSONWebKey) bool {
	if !j.IsPublic() || !j.Valid() {
		return false
	}
	switch k := j.Key.(type) {
	case *rsa.PublicKey:
		return k.N.BitLen() >= 2048 && k.N.BitLen() <= 8192
	case *ecdsa.PublicKey:
		return k.Curve.Params().BitSize >= 256
	}
	return false
}

func readEAB(path string) ([]byte, error) {
	var secret struct {
		Key string `json:"key"`
	}
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode().Perm()&0077 != 0 || !filepath.IsAbs(path) || deployment.ReadPrivateJSON(path, &secret) != nil {
		return nil, errors.New("закрытый файл EAB недоступен")
	}
	raw, e := b64.DecodeString(secret.Key)
	if e != nil || len(raw) != 32 {
		return nil, errors.New("нужен 256-битный EAB в base64url")
	}
	return raw, nil
}

func newACME(s *Server, cfg ACMEConfig) (*acmeServer, error) {
	if len(cfg.Profiles) == 0 || len(cfg.Clients) == 0 {
		return nil, errors.New("ACME требует profiles и clients")
	}
	a := &acmeServer{
		parent: s, prefix: s.settings.Origin + "/acme/",
		dir:    filepath.Join(s.store.DataDir(), "acme-"+pki.Fingerprint(s.issuer.Raw)),
		nonces: map[string]time.Time{}, clients: map[string]ACMEClient{},
		accounts: map[string]account{}, rules: map[pki.Algorithm]Profile{},
		validation: make(chan struct{}, 8), lookupTXT: net.DefaultResolver.LookupTXT,
	}
	for _, name := range cfg.Profiles {
		p := s.profiles[name]
		if p.Usage != pki.Server || a.rules[p.Algorithm].ID != "" {
			return nil, errors.New("ACME требует один профиль serverAuth на каждый алгоритм")
		}
		a.rules[p.Algorithm] = p
	}
	if err := os.MkdirAll(a.dir, 0700); err != nil {
		return nil, err
	}
	if fi, e := os.Lstat(a.dir); e != nil || !fi.IsDir() || fi.Mode().Perm()&0077 != 0 {
		return nil, errors.New("требуется отдельный каталог ACME 0700")
	}
	used := make(map[[32]byte]bool)
	for _, c := range cfg.Clients {
		if !identifier(c.ID) || a.clients[c.ID].ID != "" || len(c.DNSNames)+len(c.IPAddresses) == 0 {
			return nil, errors.New("ACME требует уникальный id, список имён или адресов и способ проверки")
		}
		for _, n := range c.DNSNames {
			if pki.ACMEIdentifierType(n) != "dns" || len(c.methods(n)) == 0 {
				return nil, fmt.Errorf("ACME: укажите точное DNS-имя в нижнем регистре: %s", n)
			}
		}
		for _, ip := range c.IPAddresses {
			if pki.ACMEIdentifierType(ip.String()) != "ip" || len(c.methods(ip.String())) == 0 {
				return nil, errors.New("для IP укажите совпадающий адрес HTTP-01 или TLS-ALPN-01")
			}
		}
		for _, ip := range append(append([]netip.Addr{}, c.HTTPIPs...), c.TLSIPs...) {
			if !ip.IsGlobalUnicast() || ip.Is4In6() || ip.Zone() != "" {
				return nil, errors.New("недопустимый адрес проверки ACME")
			}
		}
		a.clients[c.ID] = c
		var acc account
		err := deployment.ReadPrivateJSON(a.accountFile(c.ID), &acc)
		if os.IsNotExist(err) {
			secret, e := readEAB(c.EABFile)
			if e != nil {
				return nil, fmt.Errorf("ACME %s: %w", c.ID, e)
			}
			digest := sha256.Sum256(secret)
			clear(secret)
			if used[digest] {
				return nil, errors.New("для каждого клиента ACME нужен отдельный ключ EAB")
			}
			used[digest] = true
			continue
		}
		if err != nil || !allowedKey(acc.Key) {
			return nil, fmt.Errorf("не удалось прочитать аккаунт ACME %s", c.ID)
		}
		a.accounts[c.ID] = acc
	}
	return a, nil
}

func (a *acmeServer) accountFile(id string) string {
	return filepath.Join(a.dir, "account-"+id+".json")
}

func (a *acmeServer) saveAccount(id string, acc account) error {
	data, e := json.Marshal(acc)
	if e != nil {
		return e
	}
	if e = pki.Save(a.accountFile(id), data); e == nil {
		a.accounts[id] = acc
	}
	return e
}

func problem(typ, detail string, status int) object {
	return object{"type": "urn:ietf:params:acme:error:" + typ, "detail": detail, "status": status}
}

func respond(w http.ResponseWriter, code int, v any) {
	if code >= 400 {
		w.Header().Set("Content-Type", "application/problem+json")
	} else {
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, typ, detail string) {
	respond(w, status, problem(typ, detail, status))
}

func malformed(w http.ResponseWriter) {
	fail(w, 400, "malformed", "Некорректный запрос ACME")
}

func denied(w http.ResponseWriter) {
	fail(w, 403, "unauthorized", "Недостаточно прав для этой операции")
}

func unavailable(w http.ResponseWriter) {
	fail(w, 503, "serverInternal", "Операция временно недоступна")
}

func (a *acmeServer) nonce(w http.ResponseWriter) {
	now := time.Now()
	for n, t := range a.nonces {
		if !t.After(now) {
			delete(a.nonces, n)
		}
	}
	if len(a.nonces) >= 4096 {
		for n := range a.nonces {
			delete(a.nonces, n)
			break
		}
	}
	n := acmeToken()
	a.nonces[n] = now.Add(10 * time.Minute)
	w.Header().Set("Replay-Nonce", n)
}

// Use only flattened JSON with a single protected header. No unprotected
// fields, detached payloads, unencoded payloads or remote key references.
func parseJWS(raw []byte, mac bool) (*jose.JSONWebSignature, error) {
	var envelope map[string]json.RawMessage
	bad := errors.New("некорректный JWS")
	if json.Unmarshal(raw, &envelope) != nil || len(envelope) != 3 {
		return nil, bad
	}
	for _, k := range []string{"protected", "payload", "signature"} {
		var v string
		if len(envelope[k]) == 0 || envelope[k][0] != '"' || json.Unmarshal(envelope[k], &v) != nil {
			return nil, bad
		}
		if _, err := b64.DecodeString(v); err != nil || strings.ContainsAny(v, "\r\n") {
			return nil, bad
		}
	}
	algs := []jose.SignatureAlgorithm{jose.ES256, jose.ES384, jose.ES512, jose.RS256, jose.RS384, jose.RS512}
	if mac {
		algs = []jose.SignatureAlgorithm{jose.HS256}
	}
	msg, err := jose.ParseSignedJSON(string(raw), algs)
	if err != nil || len(msg.Signatures) != 1 {
		return nil, bad
	}
	h := msg.Signatures[0].Protected
	if (h.KeyID == "") == (h.JSONWebKey == nil) || len(h.ExtraHeaders) != 1 || h.ExtraHeaders["url"] == nil {
		return nil, bad
	}
	return msg, nil
}

func (a *acmeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/acme/")
	if r.URL.RawQuery != "" || r.URL.EscapedPath() != r.URL.Path {
		malformed(w)
		return
	}
	var raw []byte
	if r.Method == http.MethodPost {
		media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if media != "application/jose+json" {
			fail(w, 415, "malformed", "Нужен application/jose+json")
			return
		}
		var err error
		raw, err = io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<10))
		if err != nil {
			malformed(w)
			return
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if path == "directory" && r.Method == http.MethodGet {
		respond(w, 200, object{"newNonce": a.prefix + "new-nonce", "newAccount": a.prefix + "new-account", "newOrder": a.prefix + "new-order", "revokeCert": a.prefix + "revoke-cert", "meta": object{"externalAccountRequired": true}})
		return
	}
	w.Header().Add("Link", "<"+a.prefix+"directory>; rel=\"index\"")
	a.nonce(w)
	if path == "new-nonce" && (r.Method == http.MethodHead || r.Method == http.MethodGet) {
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusNoContent)
		} else {
			w.WriteHeader(http.StatusOK)
		}
		return
	}
	if r.Method != http.MethodPost {
		fail(w, 405, "malformed", "Нужен POST с JWS")
		return
	}
	msg, err := parseJWS(raw, false)
	if err != nil {
		malformed(w)
		return
	}
	h := msg.Signatures[0].Protected
	if h.ExtraHeaders["url"] != a.prefix+path {
		malformed(w)
		return
	}
	if !a.nonces[h.Nonce].After(time.Now()) {
		fail(w, 400, "badNonce", "Запросите новый nonce")
		return
	}
	delete(a.nonces, h.Nonce)
	if h.JSONWebKey != nil {
		if !allowedKey(*h.JSONWebKey) {
			fail(w, 400, "badPublicKey", "Требуется открытый RSA или EC ключ")
			return
		}
		body, e := msg.Verify(h.JSONWebKey.Key)
		if e != nil {
			denied(w)
			return
		}
		switch path {
		case "new-account":
			a.register(w, *h.JSONWebKey, body)
		case "revoke-cert":
			a.revoke(w, "", h.JSONWebKey, body)
		default:
			denied(w)
		}
		return
	}
	id, ok := strings.CutPrefix(h.KeyID, a.prefix+"account/")
	acc, found := a.accounts[id]
	if !ok || !found || acc.Disabled {
		denied(w)
		return
	}
	body, e := msg.Verify(acc.Key.Key)
	if e != nil {
		denied(w)
		return
	}
	switch path {
	case "account/" + id:
		a.updateAccount(w, id, acc, body)
	case "new-order":
		a.newOrder(w, id, body)
	case "revoke-cert":
		a.revoke(w, id, nil, body)
	default:
		a.orderResource(w, r, id, path, body)
	}
}

func (a *acmeServer) register(w http.ResponseWriter, key jose.JSONWebKey, body []byte) {
	var req struct {
		OnlyReturnExisting     bool
		Contact                []string
		ExternalAccountBinding json.RawMessage
	}
	if json.Unmarshal(body, &req) != nil {
		malformed(w)
		return
	}
	for id, acc := range a.accounts {
		if thumb(acc.Key) == thumb(key) {
			if acc.Disabled {
				denied(w)
				return
			}
			w.Header().Set("Location", a.prefix+"account/"+id)
			respond(w, 200, object{"status": "valid", "contact": acc.Contact})
			return
		}
	}
	if req.OnlyReturnExisting {
		fail(w, 400, "accountDoesNotExist", "Учётная запись не зарегистрирована")
		return
	}
	binding, e := parseJWS(req.ExternalAccountBinding, true)
	if e != nil {
		fail(w, 400, "externalAccountRequired", "Для регистрации требуется EAB")
		return
	}
	h := binding.Signatures[0].Protected
	client, ok := a.clients[h.KeyID]
	if !ok || h.Nonce != "" || h.ExtraHeaders["url"] != a.prefix+"new-account" {
		denied(w)
		return
	}
	if _, used := a.accounts[client.ID]; used {
		denied(w)
		return
	}
	secret, e := readEAB(client.EABFile)
	if e != nil {
		denied(w)
		return
	}
	defer clear(secret)
	payload, e := binding.Verify(secret)
	var bound jose.JSONWebKey
	if e != nil || json.Unmarshal(payload, &bound) != nil || !allowedKey(bound) || thumb(bound) != thumb(key) {
		denied(w)
		return
	}
	if e = a.saveAccount(client.ID, account{Key: jose.JSONWebKey{Key: key.Key}, Contact: req.Contact}); e != nil {
		unavailable(w)
		return
	}
	a.parent.logger.Info("ACME registered", "client", client.ID)
	w.Header().Set("Location", a.prefix+"account/"+client.ID)
	respond(w, 201, object{"status": "valid", "contact": req.Contact, "externalAccountBinding": req.ExternalAccountBinding})
}

func (a *acmeServer) updateAccount(w http.ResponseWriter, id string, acc account, body []byte) {
	status := "valid"
	if len(body) > 0 {
		var req struct {
			Contact []string
			Status  string
		}
		if json.Unmarshal(body, &req) != nil || req.Status != "" && req.Status != "deactivated" {
			malformed(w)
			return
		}
		if req.Status == "deactivated" {
			acc.Disabled = true
			status = req.Status
		}
		if req.Contact != nil {
			acc.Contact = req.Contact
		}
		if a.saveAccount(id, acc) != nil {
			unavailable(w)
			return
		}
	}
	respond(w, 200, object{"status": status, "contact": acc.Contact})
}
