package server

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/rkislov/PKI-GOST/internal/pki"
)

// Read-only operator view. Never render bind secrets or enrollment files.
func (s *Server) protocols(w http.ResponseWriter, r *http.Request, p principal) {
	type enrollment struct{ ID, Names, Methods, State string }
	type issued struct{ Account, Name, Serial, Profile, Expires, State string }
	v := struct {
		ClientPage, RulePage, OrderPage      pagination
		User, Name, OCSP, Directory, Warning string
		Clients                              []enrollment
		Profiles                             []Profile
		Recent                               []issued
	}{User: p.login, Name: s.issuer.Subject.CommonName, OCSP: s.settings.OCSPURL}
	if a := s.acme; a != nil {
		a.mu.Lock()
		v.Directory = a.prefix + "directory"
		for _, id := range s.settings.ACME.Profiles {
			v.Profiles = append(v.Profiles, s.profiles[id])
		}
		for _, c := range s.settings.ACME.Clients {
			state := "Ожидает EAB"
			if acc, ok := a.accounts[c.ID]; ok {
				state = "Привязан"
				if acc.Disabled {
					state = "Отключён"
				}
			}
			names := slices.Clone(c.DNSNames)
			for _, ip := range c.IPAddresses {
				names = append(names, ip.String())
			}
			var methods []string
			for _, name := range names {
				for _, m := range c.methods(name) {
					if !slices.Contains(methods, m) {
						methods = append(methods, m)
					}
				}
			}
			v.Clients = append(v.Clients, enrollment{c.ID, strings.Join(names, ", "), strings.Join(methods, ", "), state})
		}
		a.mu.Unlock()
	}
	s.mu.Lock()
	if err := s.verifyRoot(); err != nil {
		v.Warning = err.Error()
	} else if !s.store.Authority().CRLNext.After(time.Now()) {
		v.Warning = "Срок CRL выпускающего УЦ истёк"
	}
	if s.acme != nil {
		reqs := map[string]pki.Request{}
		for _, req := range s.store.Requests() {
			if strings.HasPrefix(req.Owner, "acme:") {
				reqs[req.ID] = req
			}
		}
		certs := s.store.Certificates()
		for i := len(certs) - 1; i >= 0; i-- {
			c := certs[i]
			req, ok := reqs[c.RequestID]
			if !ok || c.External {
				continue
			}
			state := "Действует"
			if !c.RevokedAt.IsZero() {
				state = "Отозван"
			} else if !c.NotAfter.After(time.Now()) {
				state = "Истёк"
			}
			v.Recent = append(v.Recent, issued{strings.TrimPrefix(req.Owner, "acme:"), c.CN, c.Serial, req.PresetName, c.NotAfter.UTC().Format("02.01.2006"), state})
		}
	}
	s.mu.Unlock()
	v.Clients, v.ClientPage = paginate(r, "clients", v.Clients)
	v.Profiles, v.RulePage = paginate(r, "rules", v.Profiles)
	v.Recent, v.OrderPage = paginate(r, "orders", v.Recent)
	s.render(w, "protocols", v)
}
