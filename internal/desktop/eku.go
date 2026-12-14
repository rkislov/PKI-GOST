package desktop

import (
	"slices"
	"strings"
	"unicode"

	"github.com/rkislov/PKI-GOST/internal/pki"
)

type ekuOption struct{ oid, label, name string }

var commonEKU = []ekuOption{
	{pki.ServerAuthOID, "TLS-сервер · serverAuth", "serverAuth"},
	{pki.ClientAuthOID, "TLS-клиент · clientAuth", "clientAuth"},
	{pki.CodeSigningOID, "Подпись кода · codeSigning", "codeSigning"},
	{pki.EmailProtectionOID, "Почта · emailProtection", "emailProtection"},
}

type ekuFields struct {
	window      *window
	checks      []widget
	custom, san widget
}

func (w *window) ekuForm(box widget, defaults []string, names string) (*ekuFields, func()) {
	fields := &ekuFields{window: w}
	card := w.card(box, "Extended Key Usage", "eku-editor", false)
	for i := 0; i < len(commonEKU); i += 2 {
		row := w.box(0, 9)
		w.homogeneous(row, 1)
		w.pack(card, row, 0, 0, 0)
		for _, option := range commonEKU[i:min(i+2, len(commonEKU))] {
			check := w.checkButton(option.label)
			w.pack(row, check, 1, 1, 0)
			w.tooltip(check, option.oid)
			fields.checks = append(fields.checks, check)
		}
	}
	fields.custom = w.input(card, "Дополнительные OID через запятую", "")
	w.placeholder(fields.custom, "Например, 1.2.3.4.5.6")
	fields.san = w.input(box, "SAN · DNS-имена и IP через запятую", "")
	w.placeholder(fields.san, "DNS:edi.test, IP:192.0.2.10")
	fields.set(defaults, names)
	for _, check := range fields.checks {
		w.watchForm(check, "toggled", fields.updateSAN)
	}
	w.watchForm(fields.custom, "changed", fields.updateSAN)
	return fields, func() {
		for _, check := range fields.checks {
			delete(w.formChanges, check)
		}
		delete(w.formChanges, fields.custom)
	}
}

func (f *ekuFields) set(usages []string, names string) {
	var custom []string
	for i, option := range commonEKU {
		f.window.toggleSet(f.checks[i], bool32(slices.Contains(usages, option.oid)))
	}
	for _, oid := range usages {
		if !slices.ContainsFunc(commonEKU, func(option ekuOption) bool { return option.oid == oid }) {
			custom = append(custom, oid)
		}
	}
	f.window.entrySet(f.custom, strings.Join(custom, ", "))
	f.window.entrySet(f.san, names)
	f.updateSAN()
}

func (f *ekuFields) usages() []string {
	var values []string
	for i, option := range commonEKU {
		if f.window.toggleGet(f.checks[i]) != 0 {
			values = append(values, option.oid)
		}
	}
	extra := strings.FieldsFunc(f.window.entryText(f.custom), func(r rune) bool {
		return r == ',' || r == ';' || unicode.IsSpace(r)
	})
	return append(values, extra...)
}

func (f *ekuFields) names() string {
	if !pki.AllowsSAN(f.usages()) {
		return ""
	}
	return f.window.entryText(f.san)
}

func (f *ekuFields) updateSAN() {
	f.window.sensitive(f.san, bool32(pki.AllowsSAN(f.usages())))
}

func (w *window) watchForm(field widget, event string, apply func()) {
	w.formChanges[field] = apply
	w.signal(field, event, w.formCallback, 0, 0, 0)
}

func ekuSummary(usages []string) string {
	names := make([]string, 0, len(usages))
	for _, oid := range usages {
		name := oid
		for _, option := range commonEKU {
			if oid == option.oid {
				name = option.name
				break
			}
		}
		names = append(names, name)
	}
	return strings.Join(names, ", ")
}
