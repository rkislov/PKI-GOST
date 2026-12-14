package directory

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/go-ldap/ldap/v3"
	"github.com/rkislov/PKI-GOST/internal/pki"
)

type target struct {
	dn, cn  string
	classes []string
	cert    string
	crls    []string
}

func (d *Client) targets(parent string) []target {
	id := d.config.PublicationID
	if d.config.Provider == "freeipa" {
		cn := "cus-gost-" + id
		return []target{{"cn=" + cn + "," + parent, cn, []string{"nsContainer", "pkiCA"}, "cACertificate;binary", []string{"certificateRevocationList;binary"}}}
	}
	cdp := "CN=" + id + ",CN=CDP," + parent
	return []target{
		{"CN=" + id + ",CN=AIA," + parent, id, []string{"certificationAuthority"}, "cACertificate", []string{"certificateRevocationList", "authorityRevocationList"}},
		{cdp, id, []string{"container"}, "", nil},
		{"CN=" + id + "," + cdp, id, []string{"cRLDistributionPoint"}, "", []string{"certificateRevocationList"}},
	}
}

// Publish only touches the configured issuer's entries. Each update is verified
// by rereading the raw attributes. A failed partial publication is retryable.
func (d *Client) Publish(issuer *x509.Certificate, data []byte) error {
	if !d.Enabled() || issuer == nil || !issuer.IsCA {
		return errors.New("публикация УЦ отключена или нет сертификата УЦ")
	}
	list, err := pki.ValidatePublishedCRL(data, issuer)
	if err != nil {
		return err
	}
	c, err := d.connect()
	if err != nil {
		return err
	}
	defer c.Close()
	parent, err := d.parent(c)
	if err != nil {
		return err
	}
	if d.config.Provider == "samba" {
		for _, name := range []string{"AIA", "CDP"} {
			t := target{dn: "CN=" + name + "," + parent, cn: name, classes: []string{"container"}}
			if err = t.sync(c, issuer, list); err != nil {
				return err
			}
		}
	}
	for _, t := range d.targets(parent) {
		if err = t.sync(c, issuer, list); err != nil {
			return fmt.Errorf("%s: %w", t.dn, err)
		}
	}
	return nil
}

func (t target) sync(c *ldap.Conn, issuer *x509.Certificate, list *x509.RevocationList) error {
	attrs := []string{"objectClass"}
	if t.cert != "" {
		attrs = append(attrs, t.cert)
	}
	attrs = append(attrs, t.crls...)
	entry, err := read(c, t.dn, attrs...)
	if err != nil {
		return err
	}
	if entry == nil {
		add := ldap.NewAddRequest(t.dn, nil)
		add.Attribute("objectClass", t.classes)
		add.Attribute("cn", []string{t.cn})
		if t.cert != "" {
			add.Attribute(t.cert, []string{string(issuer.Raw)})
		}
		for _, attr := range t.crls {
			add.Attribute(attr, []string{string(list.Raw)})
		}
		if err = c.Add(add); err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultEntryAlreadyExists) {
			return err
		}
		entry, err = read(c, t.dn, attrs...)
		if err != nil {
			return err
		}
	}
	if entry == nil {
		return errors.New("не удалось прочитать запись после создания")
	}
	for _, class := range t.classes {
		if !slices.ContainsFunc(entry.GetEqualFoldAttributeValues("objectClass"), func(v string) bool { return strings.EqualFold(class, v) }) {
			return errors.New("другой класс записи LDAP")
		}
	}
	if t.cert != "" && !single(entry, t.cert, issuer.Raw) {
		return errors.New("запись занята другим УЦ или сертификат недоступен")
	}
	// Samba requires both list attributes on certificationAuthority. Only
	// full, unpartitioned lists (covering every certificate type) reach here.
	change := ldap.NewModifyRequest(t.dn, nil)
	for _, attr := range t.crls {
		if single(entry, attr, list.Raw) {
			continue
		}
		old := entry.GetEqualFoldRawAttributeValues(attr)
		if len(old) != 1 || !pki.CanReplacePublishedCRL(old[0], issuer, list) {
			return errors.New("в LDAP отсутствует CRL, найдена неоднозначная запись, неверная подпись или конфликт номеров")
		}
		// Compare and swap within a single atomic modify per entry.
		change.Delete(attr, []string{string(old[0])})
		change.Add(attr, []string{string(list.Raw)})
	}
	if len(change.Changes) == 0 {
		return nil
	}
	if err = c.Modify(change); err != nil {
		return err
	}
	entry, err = read(c, t.dn, attrs...)
	if err != nil {
		return err
	}
	if entry == nil || slices.ContainsFunc(t.crls, func(a string) bool { return !single(entry, a, list.Raw) }) || (t.cert != "" && !single(entry, t.cert, issuer.Raw)) {
		return errors.New("контрольное чтение LDAP не совпало")
	}
	return nil
}

func single(e *ldap.Entry, attr string, der []byte) bool {
	values := e.GetEqualFoldRawAttributeValues(attr)
	return len(values) == 1 && bytes.Equal(values[0], der)
}
