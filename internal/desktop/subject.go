package desktop

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/rkislov/PKI-GOST/internal/pki"
)

type subjectField struct {
	label, value, oid string
}

// Order is for display only. Keep repeated RDN values in certificate order.
// Russian registration identifiers follow RFC 9215 section 5.1.
var subjectLabels = []struct{ oid, label string }{
	{"2.5.4.3", "Общее имя (CN)"},
	{"2.5.4.4", "Фамилия"},
	{"2.5.4.42", "Имя и отчество"},
	{"2.5.4.10", "Организация"},
	{"2.5.4.11", "Подразделение"},
	{"2.5.4.12", "Должность"},
	{"1.2.840.113549.1.9.1", "Электронная почта"},
	{"2.5.4.20", "Телефон"},
	{"1.2.643.3.131.1.1", "ИНН"},
	{"1.2.643.100.4", "ИНН организации"},
	{"1.2.643.100.1", "ОГРН"},
	{"1.2.643.100.5", "ОГРНИП"},
	{"1.2.643.100.3", "СНИЛС"},
	{"2.5.4.5", "Номер субъекта"},
	{"2.5.4.6", "Страна"},
	{"2.5.4.8", "Регион"},
	{"2.5.4.7", "Город"},
	{"2.5.4.17", "Индекс"},
	{"2.5.4.9", "Улица и дом"},
	{"0.9.2342.19200300.100.1.1", "Логин (UID)"},
	{"0.9.2342.19200300.100.1.25", "Компонент домена"},
}

// Read decoded ASN.1 attributes, never split a DN at commas or plus signs.
func subjectFields(name pkix.Name) []subjectField {
	attrs := name.Names
	if len(attrs) == 0 {
		for _, rdn := range name.ToRDNSequence() {
			attrs = append(attrs, rdn...)
		}
	}
	rank := make(map[string]int, len(subjectLabels))
	for i, known := range subjectLabels {
		rank[known.oid] = i
	}
	var result []subjectField
	for _, attr := range attrs {
		oid := attr.Type.String()
		value := fmt.Sprint(attr.Value)
		if b, ok := attr.Value.([]byte); ok {
			value = fmt.Sprintf("#%X", b)
		}
		value = strings.TrimSpace(strings.ReplaceAll(value, "\x00", "\\00"))
		if value == "" {
			continue
		}
		label := "OID " + oid
		if n, ok := rank[oid]; ok && n < len(subjectLabels) {
			label = subjectLabels[n].label
		} else {
			rank[oid] = len(subjectLabels)
		}
		result = append(result, subjectField{label, value, oid})
	}
	slices.SortStableFunc(result, func(a, b subjectField) int { return rank[a.oid] - rank[b.oid] })
	return result
}

func readableName(name pkix.Name) string {
	if cn := strings.TrimSpace(name.CommonName); cn != "" {
		return cn
	}
	var surname, given, email string
	for _, attr := range name.Names {
		value, _ := attr.Value.(string)
		switch attr.Type.String() {
		case "2.5.4.4":
			surname = value
		case "2.5.4.42":
			given = value
		case "1.2.840.113549.1.9.1":
			email = value
		}
	}
	if full := strings.TrimSpace(surname + " " + given); full != "" {
		return full
	}
	for _, org := range name.Organization {
		if strings.TrimSpace(org) != "" {
			return org
		}
	}
	return email
}

func certificateDisplayName(cert *x509.Certificate) string {
	if name := readableName(cert.Subject); name != "" {
		return name
	}
	if len(cert.DNSNames) > 0 {
		return cert.DNSNames[0]
	}
	if len(cert.EmailAddresses) > 0 {
		return cert.EmailAddresses[0]
	}
	if len(cert.IPAddresses) > 0 {
		return cert.IPAddresses[0].String()
	}
	if len(cert.URIs) > 0 {
		return cert.URIs[0].String()
	}
	if cert.SerialNumber != nil {
		return "Сертификат № " + cert.SerialNumber.Text(16)
	}
	return "Без имени"
}

func journalName(cert pki.Certificate) string {
	if name := strings.TrimSpace(cert.CN); name != "" {
		return name
	}
	if parsed, err := x509.ParseCertificate(cert.DER); err == nil {
		return certificateDisplayName(parsed)
	}
	return cert.Subject
}

func distinguishedName(raw []byte, name pkix.Name) string {
	// Respect RDN grouping and duplicates, including multiple common names.
	var rdns pkix.RDNSequence
	if rest, err := asn1.Unmarshal(raw, &rdns); err == nil && len(rest) == 0 {
		return rdns.String()
	}
	return name.String()
}

func initials(name string) string {
	var letters []rune
	for _, word := range strings.Fields(name) {
		for _, r := range word {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				letters = append(letters, unicode.ToUpper(r))
				break
			}
		}
		if len(letters) == 2 {
			break
		}
	}
	if len(letters) == 0 {
		return "—"
	}
	return string(letters)
}

func (w *window) subjectCard(parent widget, cert *x509.Certificate) {
	card := w.card(parent, "", "subject-card", false)
	header := w.box(0, 12)
	w.pack(card, header, 0, 0, 0)
	name := certificateDisplayName(cert)
	icon := w.label(initials(name))
	w.styleClass(icon, "subject-initials")
	w.valign(icon, 3)
	w.pack(header, icon, 0, 0, 0)
	titles := w.box(1, 3)
	w.pack(header, titles, 1, 1, 0)
	caption := "Субъект сертификата"
	if len(cert.Subject.Names) == 0 && cert.Subject.String() == "" {
		caption = "Субъект не указан"
	}
	w.styleClass(w.note(titles, caption), "subject-caption")
	title := w.note(titles, name)
	w.styleClass(title, "value-title")
	w.selectable(title, 1)
	w.maxLabelWidth(title, 44)

	var row widget
	for _, field := range subjectFields(cert.Subject) {
		// The primary CN already appears in the header.
		if field.oid == "2.5.4.3" && field.value == name {
			continue
		}
		wide := utf8.RuneCountInString(field.value) > 38
		second := row != 0 && !wide
		if !second {
			row = w.box(0, 18)
			w.homogeneous(row, 1)
			w.pack(card, row, 0, 0, 0)
		}
		col := w.box(1, 2)
		w.pack(row, col, 1, 1, 0)
		key := w.note(col, field.label)
		w.styleClass(key, "field-label")
		w.tooltip(key, field.oid)
		v := w.note(col, field.value)
		w.maxLabelWidth(v, 38)
		w.selectable(v, 1)
		if wide || second {
			row = 0
		}
	}
	dn := distinguishedName(cert.RawSubject, cert.Subject)
	issuer := distinguishedName(cert.RawIssuer, cert.Issuer)
	if dn == "" && issuer == "" {
		return
	}
	expand := w.expander("Полные имена (DN)")
	w.styleClass(expand, "name-details")
	w.pack(card, expand, 0, 0, 0)
	body := w.box(1, 8)
	w.add(expand, body)
	if dn != "" {
		w.styleClass(w.note(body, "Субъект"), "field-label")
		value := w.note(body, dn)
		w.maxLabelWidth(value, 60)
		w.selectable(value, 1)
		copyButton := w.button("Копировать DN")
		w.styleClass(copyButton, "copy-dn")
		w.valign(copyButton, 3)
		w.pack(header, copyButton, 0, 0, 0)
		w.signal(copyButton, "clicked", w.copyDNCallback, uintptr(value), 0, 0)
	}
	w.detail(body, "Издатель", issuer)
}
