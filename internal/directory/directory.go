// Package directory implements LDAPS access to Samba AD and FreeIPA.
package directory

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/rkislov/PKI-GOST/internal/deployment"
)

type Config struct {
	Provider      string `json:"provider"`
	URL           string `json:"url"`
	BaseDN        string `json:"base_dn"`
	CAFile        string `json:"ca_file"`
	BindFile      string `json:"bind_file"`
	PublicationID string `json:"publication_id,omitempty"`
}

type Client struct {
	config Config
	tls    *tls.Config
}

type credentials struct {
	User     string `json:"user"`
	Password string `json:"password"`
}

func New(cfg Config) (*Client, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Scheme != "ldaps" || u.Hostname() == "" || u.Path != "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("укажите LDAPS URL контроллера без пути и пароля")
	}
	if cfg.Provider != "samba" && cfg.Provider != "freeipa" {
		return nil, errors.New("provider должен быть samba или freeipa")
	}
	if !filepath.IsAbs(cfg.BindFile) || !filepath.IsAbs(cfg.CAFile) {
		return nil, errors.New("укажите абсолютные пути bind_file и ca_file")
	}
	if base, e := ldap.ParseDN(cfg.BaseDN); e != nil || len(base.RDNs) == 0 {
		return nil, errors.New("некорректный base_dn")
	}
	if id := cfg.PublicationID; id != "" && (len(id) > 50 || strings.Trim(id, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") != "") {
		return nil, errors.New("некорректный publication_id")
	}
	pem, err := os.ReadFile(cfg.CAFile)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("некорректный корень TLS для LDAP")
	}
	return &Client{cfg, &tls.Config{RootCAs: roots, ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}}, nil
}

func (d *Client) connect() (*ldap.Conn, error) {
	var bind credentials
	if err := deployment.ReadPrivateJSON(d.config.BindFile, &bind); err != nil {
		return nil, err
	}
	if bind.User == "" || bind.Password == "" {
		return nil, errors.New("отсутствуют данные служебной учётной записи LDAP")
	}
	conn, err := ldap.DialURL(d.config.URL, ldap.DialWithTLSDialer(d.tls, &net.Dialer{Timeout: 5 * time.Second}))
	if err != nil {
		return nil, err
	}
	conn.SetTimeout(5 * time.Second)
	if err = conn.Bind(bind.User, bind.Password); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func search(c *ldap.Conn, base string, scope int, filter string, attrs ...string) ([]*ldap.Entry, error) {
	r, err := c.Search(ldap.NewSearchRequest(base, scope, ldap.NeverDerefAliases, 2, 4, false, filter, attrs, nil))
	if err != nil {
		return nil, err
	}
	return r.Entries, nil
}

var errInvisible = errors.New("объект LDAP недоступен")

func read(c *ldap.Conn, dn string, attrs ...string) (*ldap.Entry, error) {
	entries, err := search(c, dn, ldap.ScopeBaseObject, "(objectClass=*)", attrs...)
	if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("%w: %s", errInvisible, dn)
	}
	if len(entries) != 1 {
		return nil, fmt.Errorf("неоднозначный ответ LDAP: %s", dn)
	}
	return entries[0], nil
}

func equalDN(a, b string) bool {
	x, err := ldap.ParseDN(a)
	if err != nil || len(x.RDNs) == 0 {
		return false
	}
	y, err := ldap.ParseDN(b)
	return err == nil && x.EqualFold(y)
}

func (d *Client) ValidateRoles(applicant, operator string) error {
	if !equalDN(applicant, applicant) || !equalDN(operator, operator) || equalDN(applicant, operator) {
		return errors.New("нужны разные DN групп заявителей и операторов")
	}
	return nil
}

type Identity struct {
	ID       string
	Operator bool
}

// Resolve uses the login asserted by the trusted OIDC proxy. Ownership is
// tied to the immutable directory ID, including across account renames.
func (d *Client) Resolve(name, applicant, operator string) (Identity, error) {
	c, err := d.connect()
	if err != nil {
		return Identity{}, err
	}
	defer c.Close()
	base := d.config.BaseDN
	key := "objectGUID"
	filter := "(&(objectCategory=person)(objectClass=user)(sAMAccountName=" + ldap.EscapeFilter(name) + "))"
	if d.config.Provider == "freeipa" {
		base = "cn=users,cn=accounts," + base
		key = "ipaUniqueID"
		filter = "(&(objectClass=posixAccount)(uid=" + ldap.EscapeFilter(name) + "))"
	}
	entries, err := search(c, base, ldap.ScopeWholeSubtree, filter, key, "memberOf", "userAccountControl", "nsAccountLock")
	if err != nil || len(entries) != 1 {
		return Identity{}, err
	}
	entry := entries[0]
	if d.config.Provider == "samba" {
		flags, err := strconv.ParseUint(entry.GetEqualFoldAttributeValue("userAccountControl"), 10, 32)
		if err != nil || flags&2 != 0 {
			return Identity{}, nil
		}
	} else if strings.EqualFold(entry.GetEqualFoldAttributeValue("nsAccountLock"), "TRUE") {
		return Identity{}, nil
	}
	id := entry.GetEqualFoldRawAttributeValue(key)
	if len(id) == 0 {
		return Identity{}, nil
	}
	var allowed, admin bool
	for _, dn := range entry.GetEqualFoldAttributeValues("memberOf") {
		allowed = allowed || equalDN(dn, applicant)
		admin = admin || equalDN(dn, operator)
	}
	if !allowed && !admin {
		return Identity{}, nil
	}
	return Identity{d.config.Provider + ":" + hex.EncodeToString(id), admin}, nil
}

type Node struct {
	DN      string
	Classes []string
	Exists  bool
}

type Inventory struct {
	Provider string
	BaseDN   string
	Nodes    []Node
}

func (d *Client) parent(c *ldap.Conn) (string, error) {
	root, err := read(c, "", "defaultNamingContext", "configurationNamingContext", "namingContexts")
	if err != nil {
		return "", err
	}
	if root == nil {
		return "", errors.New("нет RootDSE")
	}
	base := d.config.BaseDN
	if d.config.Provider == "samba" {
		config := root.GetEqualFoldAttributeValue("configurationNamingContext")
		if config == "" || !equalDN(root.GetEqualFoldAttributeValue("defaultNamingContext"), base) {
			return "", errors.New("домен не соответствует RootDSE")
		}
		return "CN=Public Key Services,CN=Services," + config, nil
	}
	if !slices.ContainsFunc(root.GetEqualFoldAttributeValues("namingContexts"), func(dn string) bool { return equalDN(dn, base) }) {
		return "", errors.New("суффикс FreeIPA не найден в RootDSE")
	}
	return "cn=etc," + base, nil
}

func (d *Client) Inspect() (Inventory, error) {
	c, err := d.connect()
	if err != nil {
		return Inventory{}, err
	}
	defer c.Close()
	parent, err := d.parent(c)
	if err != nil {
		return Inventory{}, err
	}
	dns := []string{parent}
	if d.config.Provider == "samba" {
		for _, name := range []string{"AIA", "CDP", "Certification Authorities", "Certificate Templates", "Enrollment Services", "KRA", "OID", "NTAuthCertificates"} {
			dns = append(dns, "CN="+name+","+parent)
		}
	} else {
		dns = append(dns, "cn=certificates,cn=ipa,"+parent, "cn=ca_renewal,cn=ipa,"+parent, "cn=ca,"+parent)
		for _, name := range []string{"users", "groups", "computers", "services"} {
			dns = append(dns, "cn="+name+",cn=accounts,"+d.config.BaseDN)
		}
	}
	if d.Enabled() {
		for _, item := range d.targets(parent) {
			dns = append(dns, item.dn)
		}
	}
	inv := Inventory{Provider: d.config.Provider, BaseDN: d.config.BaseDN}
	for _, dn := range dns {
		entry, err := read(c, dn, "objectClass")
		// A restricted 389 DS bind may get an empty search result for
		// individual branches. Only inventory may tolerate hidden entries.
		if err != nil && !errors.Is(err, errInvisible) && !ldap.IsErrorWithCode(err, ldap.LDAPResultInsufficientAccessRights) {
			return Inventory{}, err
		}
		n := Node{DN: dn, Exists: entry != nil}
		if entry != nil {
			n.Classes = entry.GetEqualFoldAttributeValues("objectClass")
		}
		inv.Nodes = append(inv.Nodes, n)
	}
	return inv, nil
}

func (d *Client) Enabled() bool { return d != nil && d.config.PublicationID != "" }

// CheckGroups verifies both role objects with base searches and no writes.
func (d *Client) CheckGroups(applicant, operator string) error {
	if err := d.ValidateRoles(applicant, operator); err != nil {
		return err
	}
	c, err := d.connect()
	if err != nil {
		return errors.New("проверьте LDAPS, цепочку доверия и служебную учётную запись")
	}
	defer c.Close()
	base, _ := ldap.ParseDN(d.config.BaseDN)
	class := "group"
	if d.config.Provider == "freeipa" {
		class = "groupOfNames"
	}
	for i, dn := range []string{applicant, operator} {
		parsed, _ := ldap.ParseDN(dn)
		entry, err := read(c, dn, "objectClass")
		if !base.AncestorOfFold(parsed) || err != nil || entry == nil || !slices.ContainsFunc(entry.GetEqualFoldAttributeValues("objectClass"), func(v string) bool { return strings.EqualFold(v, class) }) {
			return fmt.Errorf("проверьте DN и доступ к группе %s", []string{"заявителей", "операторов"}[i])
		}
	}
	return nil
}
