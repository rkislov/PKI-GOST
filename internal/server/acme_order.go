package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"github.com/rkislov/PKI-GOST/internal/acmeproof"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/rkislov/PKI-GOST/internal/deployment"
	"github.com/rkislov/PKI-GOST/internal/pki"
)

type authorization struct {
	Name, Token, Method string
	Validated           time.Time
	Failed              bool
}

type order struct {
	ID, Account, Thumb, Serial string
	Expires                    time.Time
	Auth                       []authorization
}

func (o order) names() []string {
	var names []string
	for _, auth := range o.Auth {
		names = append(names, auth.Name)
	}
	return names
}

func (o order) status() string {
	if o.Serial != "" {
		return "valid"
	}
	if time.Now().After(o.Expires) {
		return "invalid"
	}
	status := "ready"
	for _, v := range o.Auth {
		if v.Failed {
			return "invalid"
		}
		if v.Method == "" {
			status = "pending"
		}
	}
	return status
}

func (a *acmeServer) orderFile(id string) string { return filepath.Join(a.dir, "order-"+id+".json") }

func (a *acmeServer) saveOrder(o order) error {
	data, e := json.Marshal(o)
	if e != nil {
		return e
	}
	return pki.Save(a.orderFile(o.ID), data)
}

func (a *acmeServer) loadOrder(id, owner string) (order, bool) {
	var o order
	token, err := b64.DecodeString(id)
	if err != nil || len(token) != 32 || b64.EncodeToString(token) != id {
		return o, false
	}
	if deployment.ReadPrivateJSON(a.orderFile(id), &o) != nil || o.ID != id || o.Account != owner || a.accounts[owner].Disabled || o.Thumb != thumb(a.accounts[owner].Key) {
		return order{}, false
	}
	for _, auth := range o.Auth {
		if len(a.clients[owner].methods(auth.Name)) == 0 || auth.Method != "" && !slices.Contains(a.clients[owner].methods(auth.Name), auth.Method) {
			return order{}, false
		}
	}
	return o, true
}

func (a *acmeServer) orderJSON(o order) object {
	var names []object
	var authz []string
	for i, v := range o.Auth {
		names = append(names, object{"type": pki.ACMEIdentifierType(v.Name), "value": v.Name})
		authz = append(authz, a.prefix+"authz/"+o.ID+"/"+strconv.Itoa(i))
	}
	res := object{"status": o.status(), "identifiers": names, "authorizations": authz, "finalize": a.prefix + "finalize/" + o.ID}
	if o.Serial != "" {
		res["certificate"] = a.prefix + "cert/" + o.ID
	} else {
		res["expires"] = o.Expires
	}
	return res
}

func (a *acmeServer) newOrder(w http.ResponseWriter, id string, body []byte) {
	var req struct {
		Identifiers                  []struct{ Type, Value string }
		NotBefore, NotAfter, Profile string
	}
	if json.Unmarshal(body, &req) != nil || len(req.Identifiers) < 1 || len(req.Identifiers) > 32 || req.NotBefore != "" || req.NotAfter != "" || req.Profile != "" {
		malformed(w)
		return
	}
	o := order{ID: acmeToken(), Account: id, Thumb: thumb(a.accounts[id].Key), Expires: time.Now().UTC().Truncate(time.Second).Add(time.Hour)}
	for _, item := range req.Identifiers {
		name := strings.ToLower(item.Value)
		if item.Type != pki.ACMEIdentifierType(name) || len(a.clients[id].methods(name)) == 0 || slices.Contains(o.names(), name) {
			fail(w, 400, "rejectedIdentifier", "Запрошено недопустимое или повторяющееся имя или IP")
			return
		}
		o.Auth = append(o.Auth, authorization{Name: name, Token: acmeToken()})
	}
	if err := a.saveOrder(o); err != nil {
		unavailable(w)
		return
	}
	w.Header().Set("Location", a.prefix+"order/"+o.ID)
	respond(w, 201, a.orderJSON(o))
}

func (c ACMEClient) methods(name string) []string {
	var methods []string
	ip, e := netip.ParseAddr(name)
	if e == nil {
		if !slices.Contains(c.IPAddresses, ip) {
			return nil
		}
	} else {
		if !slices.Contains(c.DNSNames, name) {
			return nil
		}
		if c.DNS01 {
			methods = append(methods, "dns-01")
		}
		if c.DNSAccount {
			methods = append(methods, "dns-account-01")
		}
		if strings.HasPrefix(name, "*.") {
			return methods
		}
	}
	if len(c.HTTPIPs) > 0 && (e != nil || slices.Contains(c.HTTPIPs, ip)) {
		methods = append(methods, "http-01")
	}
	if len(c.TLSIPs) > 0 && (e != nil || slices.Contains(c.TLSIPs, ip)) {
		methods = append(methods, "tls-alpn-01")
	}
	return methods
}

// Separate each method's proof even when the authorization offers several.
func (v authorization) token(method string) string {
	digest := sha256.Sum256([]byte(method + "." + v.Token))
	return b64.EncodeToString(digest[:])
}

func (a *acmeServer) challenge(o order, i int, method string) object {
	v := o.Auth[i]
	res := object{"type": method, "url": fmt.Sprintf("%schallenge/%s/%d/%s", a.prefix, o.ID, i, method), "status": "pending", "token": v.token(method)}
	if v.Method == method {
		if v.Failed {
			res["status"] = "invalid"
			res["error"] = problem("unauthorized", "Подтверждение владения именем или адресом не прошло", 403)
		} else {
			res["status"] = "valid"
			res["validated"] = v.Validated
		}
	}
	return res
}

func (a *acmeServer) authorization(o order, i int) object {
	v := o.Auth[i]
	status := "pending"
	if v.Failed {
		status = "invalid"
	} else if v.Method != "" {
		status = "valid"
	}
	if time.Now().After(o.Expires) {
		status = "expired"
	}
	var challenges []object
	for _, method := range a.clients[o.Account].methods(v.Name) {
		if v.Method == "" || v.Method == method {
			challenges = append(challenges, a.challenge(o, i, method))
		}
	}
	name, wild := strings.CutPrefix(v.Name, "*.")
	res := object{"identifier": object{"type": pki.ACMEIdentifierType(v.Name), "value": name}, "status": status, "expires": o.Expires, "challenges": challenges}
	if wild {
		res["wildcard"] = true
	}
	return res
}

func (a *acmeServer) orderResource(w http.ResponseWriter, r *http.Request, id, path string, body []byte) {
	parts := strings.Split(path, "/")
	if len(parts) < 2 {
		malformed(w)
		return
	}
	o, ok := a.loadOrder(parts[1], id)
	if !ok {
		denied(w)
		return
	}
	switch {
	case parts[0] == "order" && len(parts) == 2 && len(body) == 0:
		respond(w, 200, a.orderJSON(o))
	case parts[0] == "cert" && len(parts) == 2 && len(body) == 0 && o.Serial != "":
		a.parent.mu.Lock()
		defer a.parent.mu.Unlock()
		for _, c := range a.parent.store.Certificates() {
			if !c.External && c.Serial == o.Serial && c.RequestID == pki.ACMERequestID(o.ID) {
				w.Header().Set("Content-Type", "application/pem-certificate-chain")
				w.Write(pki.CertificatePEM(c.DER))
				w.Write(pki.CertificatePEM(a.parent.issuer.Raw))
				return
			}
		}
		unavailable(w)
	case parts[0] == "finalize" && len(parts) == 2:
		a.finalize(w, o, body)
	case len(parts) == 3 && parts[0] == "authz" || len(parts) == 4 && parts[0] == "challenge":
		i, err := strconv.Atoi(parts[2])
		if err != nil || i < 0 || i >= len(o.Auth) {
			malformed(w)
			return
		}
		if parts[0] == "authz" && len(body) == 0 {
			respond(w, 200, a.authorization(o, i))
			return
		}
		if parts[0] != "challenge" || !slices.Contains(a.clients[id].methods(o.Auth[i].Name), parts[3]) {
			malformed(w)
			return
		}
		a.validate(w, r, o, i, parts[3], body)
	default:
		malformed(w)
	}
}

func (a *acmeServer) validate(w http.ResponseWriter, r *http.Request, o order, i int, method string, body []byte) {
	w.Header().Add("Link", fmt.Sprintf("<%sauthz/%s/%d>; rel=\"up\"", a.prefix, o.ID, i))
	if len(body) == 0 || o.Auth[i].Method != "" {
		respond(w, 200, a.challenge(o, i, method))
		return
	}
	var input map[string]any
	if json.Unmarshal(body, &input) != nil || input == nil || o.status() != "pending" {
		malformed(w)
		return
	}
	select {
	case a.validation <- struct{}{}:
		defer func() { <-a.validation }()
	default:
		fail(w, 429, "rateLimited", "Повторите проверку позже")
		return
	}
	v := o.Auth[i]
	cfg := a.clients[o.Account]
	// A slow DNS or web server must not hold either the CA or ACME lock.
	a.mu.Unlock()
	valid := a.verifyDomain(r.Context(), cfg, v.Name, method, v.token(method), o.Thumb)
	a.mu.Lock()
	current, ok := a.loadOrder(o.ID, o.Account)
	if !ok || current.status() == "invalid" {
		denied(w)
		return
	}
	if current.Auth[i].Method == "" {
		current.Auth[i].Method = method
		current.Auth[i].Failed = !valid
		if valid {
			current.Auth[i].Validated = time.Now().UTC().Truncate(time.Second)
		}
		if a.saveOrder(current) != nil {
			unavailable(w)
			return
		}
		a.parent.logger.Info("ACME validation", "account", o.Account, "name", v.Name, "method", method, "ok", valid)
	}
	respond(w, 200, a.challenge(current, i, method))
}

func (a *acmeServer) verifyDomain(ctx context.Context, c ACMEClient, name, method, token, key string) bool {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	expected := token + "." + key
	if method == "dns-01" || method == "dns-account-01" {
		hash := sha256.Sum256([]byte(expected))
		records, err := a.lookupTXT(ctx, acmeproof.TXT(method, a.prefix+"account/"+c.ID, name))
		return err == nil && slices.Contains(records, b64.EncodeToString(hash[:]))
	}
	literal, err := netip.ParseAddr(name)
	ips := []netip.Addr{literal}
	host := name
	if err != nil {
		ips, err = net.DefaultResolver.LookupNetIP(ctx, "ip", name+".")
	} else if literal.Is6() {
		host = "[" + name + "]"
	}
	if err != nil {
		return false
	}
	for _, ip := range ips {
		// Resolve once, allow only explicitly approved destinations, dial the
		// literal IP, preserve Host, ignore proxy variables and never redirect.
		addr := ip.Unmap()
		if method == "tls-alpn-01" {
			if slices.Contains(c.TLSIPs, addr) && verifyALPN(ctx, addr, name, expected) {
				return true
			}
			continue
		}
		if method != "http-01" || !slices.Contains(c.HTTPIPs, addr) {
			continue
		}
		tr := &http.Transport{DisableCompression: true, DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(addr.String(), "80"))
		}}
		req, err := http.NewRequestWithContext(ctx, "GET", "http://"+host+"/.well-known/acme-challenge/"+token, nil)
		if err != nil {
			return false
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 1025))
		resp.Body.Close()
		if err == nil && resp.StatusCode == 200 && len(b) <= 1024 && strings.TrimRight(string(b), " \r\n\t") == expected {
			return true
		}
	}
	return false
}

func (a *acmeServer) finalize(w http.ResponseWriter, o order, body []byte) {
	if o.status() != "ready" && o.status() != "valid" {
		fail(w, 403, "orderNotReady", "Подтвердите каждое имя заказа")
		return
	}
	var in struct{ CSR string }
	if json.Unmarshal(body, &in) != nil {
		malformed(w)
		return
	}
	der, e := b64.DecodeString(in.CSR)
	req, err := pki.ReadACMERequest(der, o.names())
	rule, ok := a.rules[req.Algorithm]
	if e != nil || err != nil || !ok {
		fail(w, 400, "badCSR", "Проверьте подпись, алгоритм, CN и точное совпадение SAN")
		return
	}
	csr, _ := x509.ParseCertificateRequest(der)
	accountKey, _ := x509.MarshalPKIXPublicKey(a.accounts[o.Account].Key.Key)
	if bytes.Equal(accountKey, csr.RawSubjectPublicKeyInfo) {
		fail(w, 400, "badCSR", "Для сертификата нужен отдельный ключ")
		return
	}
	s := a.parent
	s.mu.Lock()
	defer s.mu.Unlock()
	req.Owner = "acme:" + o.Account
	req.PresetName = rule.ID
	if old, found := s.request(pki.ACMERequestID(o.ID)); found {
		if old.Owner != req.Owner || !bytes.Equal(old.DER, der) || old.IssuedSerial == "" {
			denied(w)
			return
		}
		o.Serial = old.IssuedSerial
	} else {
		if o.Serial != "" || s.verifyRoot() != nil || !s.store.Authority().CRLNext.After(time.Now()) {
			unavailable(w)
			return
		}
		cert, err := s.store.IssueACME(req, o.ID, rule.Days)
		if err != nil {
			s.logger.Error("ACME issuance", "error", err)
			unavailable(w)
			return
		}
		o.Serial = cert.Serial
		s.logger.Info("ACME issued", "account", o.Account, "serial", cert.Serial, "profile", rule.ID)
	}
	if a.saveOrder(o) != nil {
		unavailable(w)
		return
	}
	w.Header().Set("Location", a.prefix+"order/"+o.ID)
	respond(w, 200, a.orderJSON(o))
}

func (a *acmeServer) revoke(w http.ResponseWriter, id string, key *jose.JSONWebKey, body []byte) {
	var req struct {
		Certificate string
		Reason      int
	}
	if json.Unmarshal(body, &req) != nil {
		malformed(w)
		return
	}
	if req.Reason < 0 || req.Reason == 2 || req.Reason > 5 {
		fail(w, 400, "badRevocationReason", "Поддерживаются причины 0, 1, 3, 4, 5")
		return
	}
	der, err := b64.DecodeString(req.Certificate)
	if err != nil {
		malformed(w)
		return
	}
	s := a.parent
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.store.Certificates() {
		if c.External || !bytes.Equal(c.DER, der) {
			continue
		}
		owner, found := s.request(c.RequestID)
		if key != nil {
			cert, e := x509.ParseCertificate(der)
			pub, _ := x509.MarshalPKIXPublicKey(key.Key)
			if e != nil || !bytes.Equal(pub, cert.RawSubjectPublicKeyInfo) {
				denied(w)
				return
			}
		} else if !found || owner.Owner != "acme:"+id {
			denied(w)
			return
		}
		if !c.RevokedAt.IsZero() {
			fail(w, 400, "alreadyRevoked", "Сертификат отозван")
			return
		}
		if err = s.store.Revoke(c.Serial, pki.Reason(req.Reason)); err != nil {
			unavailable(w)
			return
		}
		s.queuePublication()
		s.logger.Info("ACME revoked", "account", id, "serial", c.Serial)
		w.WriteHeader(200)
		return
	}
	denied(w)
}
