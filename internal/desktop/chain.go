package desktop

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"time"

	"github.com/rkislov/PKI-GOST/internal/pki"
)

func (w *window) journalChain() {
	if item, ok := w.certificate(); ok {
		w.showDERChain(item.DER)
	}
}

func (w *window) showDERChain(der []byte) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		w.showError(err)
		return
	}
	w.showChain(w.win, cert, nil, nil)
}

func (w *window) showChain(parent widget, cert *x509.Certificate, bundle []*x509.Certificate, source *pki.PFX) {
	checked := w.checks[sha256.Sum256(cert.Raw)]
	path, err := w.space.CertificatePath(cert, bundle, checked.result.IssuerDER)
	if err != nil {
		w.showError(err)
		return
	}
	d, box := w.details("Цепочка сертификатов")
	defer w.destroy(d)
	w.transient(d, parent)
	cleanup := w.chainContent(d, box, path, source)
	defer cleanup()
	if path.Complete {
		w.dialogButton(d, "Сохранить цепочку PEM…", 1)
	}
	w.show(d)
	for w.dialogRun(d) == 1 && path.Complete {
		name := w.chooseFile(d, true, "Цепочка от выбранного сертификата до корня", "chain.pem")
		if name == "" {
			continue
		}
		if source != nil && source.IsSource(name) {
			w.showError(fmt.Errorf("выберите другое имя, чтобы сохранить исходный PFX"))
			continue
		}
		if err := pki.Save(name, path.PEM()); err != nil {
			w.showError(err)
			continue
		}
		w.setStatus("Цепочка сохранена в PEM, от выбранного сертификата до корня.")
	}
}

// chainContent draws the issuer above its children. Each button opens the
// exact certificate in that path, even if several CAs share the same name.
func (w *window) chainContent(d, box widget, path pki.CertificatePath, source *pki.PFX) func() {
	content := w.certificateScroll(d, box)
	count := len(path.Entries)
	top := path.Entries[count-1].Certificate
	title := "Цепочка до корня · подписи проверены"
	tone := "chain-summary"
	if !path.Complete {
		title = "Цепочка неполная"
		tone = "check-alert"
	} else if count == 1 {
		title = "Самоподписанный корневой УЦ"
	}
	summary := w.card(content, title, tone, false)
	if !path.Complete {
		w.note(summary, path.Problem+".")
		issuer := readableName(top.Issuer)
		if issuer == "" {
			issuer = top.Issuer.String()
		}
		w.detail(summary, "Ожидаемый издатель", issuer)
		w.meta("Добавьте сертификат издателя через «Управление УЦ → Импорт УЦ из PEM / DER» без закрытого ключа. Затем снова откройте цепочку.", summary)
	} else if count == 1 {
		w.note(summary, "Подпись проверена. Этот УЦ сам выпустил свой сертификат, поэтому в цепочке одно звено.")
	} else {
		w.meta("Сверху показан корневой УЦ, внизу — выбранный сертификат. Откройте звено, чтобы сверить реквизиты и отпечаток.", summary)
	}
	var buttons []widget
	now := time.Now()
	for i := count - 1; i >= 0; i-- {
		entry := path.Entries[i]
		c := entry.Certificate
		root := i == count-1 && path.Complete
		role := "Промежуточный УЦ"
		switch {
		case root:
			role = "Корневой УЦ"
		case !c.IsCA:
			role = "Выбранный сертификат"
		case i == 0 && !path.Complete:
			role = "Выбранный УЦ"
		case i == count-1:
			role = "УЦ без подтверждённого издателя"
		}
		row := w.box(0, 12)
		w.pack(content, row, 0, 0, 0)
		marker := w.label(fmt.Sprintf("%02d", count-i))
		w.styleClass(marker, "chain-index")
		w.valign(marker, 1)
		w.pack(row, marker, 0, 0, 0)
		tile := w.card(row, "", "chain-node", true)
		if i == 0 {
			w.styleClass(tile, "chain-selected")
		}
		head := w.box(0, 8)
		w.pack(tile, head, 0, 0, 0)
		info := w.box(1, 4)
		w.pack(head, info, 1, 1, 0)
		caption := role
		if entry.Source != "" {
			caption += "   ·   " + entry.Source
		}
		w.styleClass(w.note(info, caption), "subject-caption")
		name := w.note(info, certificateDisplayName(c))
		w.maxLabelWidth(name, 48)
		w.selectable(name, 1)
		w.styleClass(name, "section-title")
		open := w.button("Сведения…")
		w.valign(open, 3)
		w.pack(head, open, 0, 0, 0)
		buttons = append(buttons, open)
		w.watchForm(open, "clicked", func() { w.chainCertificate(d, c, source) })
		desc := pki.DescribeCertificate(c)
		label := certificateKeyDescription(c, desc.Algorithm)
		w.meta(fmt.Sprintf("%s   ·   № %s", label, desc.Serial), tile)
		text := "Срок до " + formatDate(c.NotAfter)
		alert := false
		if now.Before(c.NotBefore) {
			text = "Ещё не действует · с " + formatDate(c.NotBefore)
			alert = true
		} else if now.After(c.NotAfter) {
			text = "Срок истёк " + formatDate(c.NotAfter)
			alert = true
		}
		if result, ok := w.checks[sha256.Sum256(c.Raw)]; ok {
			text += "   ·   CRL — " + result.summary()
			alert = alert || result.err != nil || !result.result.RevokedAt.IsZero() || !result.result.NextUpdate.After(now)
		} else if !root {
			text += "   ·   Отзыв не проверен"
		}
		for _, item := range w.store.Certificates() {
			if !item.RevokedAt.IsZero() && bytes.Equal(c.Raw, item.DER) {
				text = "Отозван " + formatDate(item.RevokedAt) + " · журнал УЦ"
				alert = true
				break
			}
		}
		status := w.note(tile, text)
		if alert {
			w.styleClass(status, "error-text")
		}
	}
	if path.Complete {
		w.detail(box, "SHA-256 корневого сертификата", fmt.Sprintf("%x", sha256.Sum256(top.Raw)))
		w.meta("Сверьте отпечаток с официальным источником. Доверие к корню не проверялось.", box)
	} else {
		w.meta("Проверены только связи между показанными сертификатами. Доверие к корню не установлено.", box)
	}
	return func() {
		for _, b := range buttons {
			delete(w.formChanges, b)
		}
	}
}

func (w *window) chainCertificate(parent widget, c *x509.Certificate, source *pki.PFX) {
	d, box := w.details("Сведения о звене цепочки")
	defer w.destroy(d)
	w.transient(d, parent)
	w.certificateMetadata(w.certificateScroll(d, box), c)
	w.dialogButton(d, "Экспорт…", 1)
	w.show(d)
	for w.dialogRun(d) == 1 {
		w.exportPublic(d, c, "certificate", source, false)
	}
}
