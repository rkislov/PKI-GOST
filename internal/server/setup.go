package server

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/rkislov/PKI-GOST/internal/deployment"
	"github.com/rkislov/PKI-GOST/internal/directory"
	"github.com/rkislov/PKI-GOST/internal/pki"
)

// Endpoint is pinned by the host administrator. No browser field can redirect
// a service password, choose another trust anchor or open a local file.
type Endpoint struct {
	URL      string `json:"url"`
	CAFile   string `json:"ca_file"`
	BindFile string `json:"bind_file"`
}
type binding struct {
	Provider    string `json:"provider"`
	Base        string `json:"base_dn"`
	Applicants  string `json:"applicant_group"`
	Operators   string `json:"operator_group"`
	Publication string `json:"publication_id"`
	Target      string `json:"target"`
}

func digest(v any) string {
	data, _ := json.Marshal(v)
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func (s *Server) setupFile() string { return filepath.Join(s.store.DataDir(), "directory-state.json") }

func (s *Server) currentBinding() binding {
	b := binding{Target: digest(s.endpoint)}
	if d := s.settings.Directory; d != nil {
		b.Provider, b.Base, b.Publication = d.Provider, d.BaseDN, d.PublicationID
		b.Applicants, b.Operators = s.settings.ApplicantGroup, s.settings.OperatorGroup
	}
	return b
}

func (s *Server) configure(b binding) {
	e := s.endpoint
	s.settings.Directory = &directory.Config{Provider: b.Provider, URL: e.URL, BaseDN: b.Base, CAFile: e.CAFile, BindFile: e.BindFile, PublicationID: b.Publication}
	s.settings.ApplicantGroup, s.settings.OperatorGroup = b.Applicants, b.Operators
	s.revision = digest(b)
}

func (s *Server) loadSetup() error {
	s.endpoint = s.settings.Setup
	if d := s.settings.Directory; d != nil {
		if s.endpoint != nil {
			return errors.New("задайте либо directory, либо directory_setup")
		}
		s.endpoint = &Endpoint{d.URL, d.CAFile, d.BindFile}
	}
	s.revision = digest(s.currentBinding())
	var saved binding
	if err := deployment.ReadPrivateJSON(s.setupFile(), &saved); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if s.endpoint == nil || saved.Target != digest(s.endpoint) {
		return errors.New("контроллер изменился, проверьте directory-state.json")
	}
	s.configure(saved)
	return nil
}

type setupView struct {
	NodePage pagination
	binding
	User, URL, Revision, Applicant, Error string
	Ready, Admin, Reviewed                bool
	Nodes                                 []directory.Node
}

func (s *Server) render(w http.ResponseWriter, name string, view any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := page.ExecuteTemplate(w, name, view); err != nil {
		s.logger.Error("render", "template", name, "error", err)
	}
}

func (s *Server) setup(w http.ResponseWriter, r *http.Request, p principal) {
	v := setupView{binding: s.currentBinding(), User: p.login, Admin: slices.Contains(s.settings.CAAdmins, p.login), Revision: s.revision}
	if s.endpoint != nil {
		v.URL = s.endpoint.URL
		v.Ready = true
	}
	if r.Method == http.MethodGet {
		s.render(w, "setup", v)
		return
	}
	if !v.Admin || !v.Ready {
		http.Error(w, "мастер не разрешён", 403)
		return
	}
	if err := r.ParseForm(); err != nil || r.PostFormValue("revision") != v.Revision {
		http.Error(w, "обновите страницу мастера", 409)
		return
	}
	field := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	v.Provider, v.Base, v.Applicant = field("provider"), field("base"), field("applicant")
	v.Applicants, v.Operators, v.Publication = field("applicants"), field("operators"), field("publication")
	if s.settings.SetupOnly && v.Publication != "" {
		http.Error(w, "публикация доступна после установки УЦ", 400)
		return
	}
	apply := r.Pattern == "POST /directory/setup/apply"
	if apply && (field("confirm") != "yes" || v.Publication != "" && field("write") != "yes") {
		http.Error(w, "подтвердите изменение доступа и публикацию", 400)
		return
	}
	client, err := s.probe(&v)
	if err != nil {
		v.Error = err.Error()
		s.logger.Warn("directory check failed", "actor", p.name, "reason", v.Error)
	} else if apply {
		data, _ := json.MarshalIndent(v.binding, "", "  ")
		if err := pki.Save(s.setupFile(), data); err != nil {
			http.Error(w, "не удалось сохранить параметры каталога", 500)
			return
		}
		s.mu.Lock()
		s.configure(v.binding)
		s.directory = client
		s.publication = publicationStatus{}
		s.queuePublication()
		s.mu.Unlock()
		s.logger.Info("directory applied", "actor", p.name, "provider", v.Provider, "publication", v.Publication, "revision", s.revision)
		http.Redirect(w, r, "/directory", http.StatusSeeOther)
		return
	} else {
		v.Reviewed = true
		v.Nodes, v.NodePage = paginate(r, "nodes", v.Nodes)
	}
	s.render(w, "setup", v)
}

// Re-run every check on confirmation. The directory is never written by a probe.
func (s *Server) probe(v *setupView) (*directory.Client, error) {
	if v.Applicant == "" || len(v.Applicant) > 256 || len(v.Base) > 1024 || len(v.Applicants) > 2048 || len(v.Operators) > 2048 {
		return nil, errors.New("укажите полные DN и контрольный логин заявителя")
	}
	e := s.endpoint
	client, err := directory.New(directory.Config{Provider: v.Provider, URL: e.URL, BaseDN: v.Base, CAFile: e.CAFile, BindFile: e.BindFile, PublicationID: v.Publication})
	if err != nil {
		return nil, errors.New("проверьте тип каталога, Base DN, имя публикации и параметры доверия LDAPS")
	}
	inv, err := client.Inspect()
	if err != nil {
		return nil, errors.New("не удалось прочитать RootDSE и структуру. Проверьте Base DN, DNS, TLS и служебную учётную запись")
	}
	v.Nodes = inv.Nodes
	if err = client.CheckGroups(v.Applicants, v.Operators); err != nil {
		return nil, err
	}
	actor, err := client.Resolve(v.User, v.Applicants, v.Operators)
	if err != nil || !actor.Operator {
		return nil, errors.New("текущий логин не подтверждён как оператор. Проверьте memberOf и блокировку")
	}
	applicant, err := client.Resolve(v.Applicant, v.Applicants, v.Operators)
	if err != nil || applicant.ID == "" || applicant.Operator {
		return nil, errors.New("нужен действующий заявитель без роли оператора. Проверьте логин и группы")
	}
	return client, nil
}
