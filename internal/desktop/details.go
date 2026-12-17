package desktop

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"path/filepath"
	"time"

	"github.com/rkislov/PKI-GOST/internal/pki"
)

func (w *window) rejectRequest() {
	req, ok := w.request()
	if !ok {
		return
	}
	d, box := w.form("Отклонить заявку", "Отклонить")
	w.note(box, req.Subject)
	reason := w.input(box, "Причина отклонения", "")
	w.runForm(d, box, func() error {
		if err := w.store.RejectRequest(req.ID, w.entryText(reason)); err != nil {
			return err
		}
		w.setStatus("Заявка отклонена.")
		return nil
	})
}

func (w *window) details(title string) (widget, widget) {
	d := w.dialog()
	w.styleClass(d, "console-dialog")
	w.windowHeading(d, title)
	w.transient(d, w.win)
	w.modal(d, 1)
	w.size(d, 600, -1)
	w.dialogButton(d, "Закрыть", accept)
	box := w.box(1, 10)
	w.border(box, 20)
	w.pack(w.dialogArea(d), box, 1, 1, 0)
	return d, box
}

func (w *window) certificateScroll(dialog, parent widget) widget {
	w.size(dialog, 760, 670)
	scroller := w.scroll(0, 0)
	w.scrollPolicy(scroller, 2, 1)
	w.pack(parent, scroller, 1, 1, 0)
	content := w.box(1, 12)
	w.add(scroller, content)
	return content
}

func (w *window) detail(box widget, label, value string) {
	if value == "" {
		return
	}
	field := w.box(1, 3)
	w.pack(box, field, 0, 0, 0)
	head := w.note(field, label)
	w.styleClass(head, "field-label")
	text := w.note(field, value)
	w.maxLabelWidth(text, 64)
	w.selectable(text, 1)
}

func (w *window) requestDetails() {
	req, ok := w.request()
	if !ok {
		return
	}
	d, box := w.details("Заявка PKCS#10")
	defer w.destroy(d)
	w.detail(box, "Субъект", req.Subject)
	w.detail(box, "Отпечаток SHA-256", req.ID)
	w.detail(box, "Запрошенный Extended Key Usage", ekuSummary(pki.DefaultEKU(req.Profile, req.ExtendedKeyUsages)))
	w.detail(box, "Запрошенный SAN", req.SAN.String())
	w.detail(box, "Добавлена", formatDate(req.CreatedAt))
	if !req.RejectedAt.IsZero() {
		w.detail(box, "Отклонена "+formatDate(req.RejectedAt), req.Rejection)
	} else if req.IssuedSerial != "" {
		w.detail(box, "Одобрена · серийный номер сертификата", req.IssuedSerial)
	} else {
		w.note(box, "На рассмотрении")
	}
	w.show(d)
	w.dialogRun(d)
}

func (w *window) certificateDetails() {
	cert, ok := w.certificate()
	if !ok {
		return
	}
	parsed, err := x509.ParseCertificate(cert.DER)
	if err != nil {
		w.showError(err)
		return
	}
	d, box := w.details("Сведения о сертификате")
	defer w.destroy(d)
	box = w.certificateScroll(d, box)
	w.certificateMetadata(box, parsed)
	w.dialogButton(d, "Цепочка…", 2)
	w.detail(box, "Серийный номер предыдущего выпуска", cert.Previous)
	var savedCRL []byte
	if checked, ok := w.checks[sha256.Sum256(cert.DER)]; ok {
		tone := "check-good"
		if checked.err != nil || !checked.result.RevokedAt.IsZero() || !checked.result.NextUpdate.After(time.Now()) {
			tone = "check-alert"
		}
		card := w.card(box, "Последняя проверка CRL", tone, false)
		w.note(card, checked.description())
		if checked.err == nil {
			savedCRL = checked.result.DER
			w.styleClass(w.dialogButton(d, "Экспорт проверенного CRL…", 1), "suggested-action")
		}
	} else if cert.External {
		w.meta("Статус отзыва ещё не проверен.", box)
	}
	w.show(d)
	result := w.dialogRun(d)
	for result == 2 {
		w.showChain(d, parsed, nil, nil)
		result = w.dialogRun(d)
	}
	if result == 1 && len(savedCRL) != 0 {
		path := w.chooseFile(d, true, "Экспорт проверенного CRL", "issuer.crl")
		if path != "" {
			if err := pki.Save(path, savedCRL); err != nil {
				w.showError(err)
			}
		}
	}
}

func (w *window) showImportedCertificate(cert pki.Certificate) {
	w.comboSet(w.certFilter, 0)
	w.entrySet(w.certSearch, "")
	w.refresh()
	w.selectCertificate(cert)
	w.setStatus("Сертификат добавлен в журнал.")
	if cert.External && w.crlPending == nil {
		if q, err := w.space.CRLQuery(cert); err == nil && q.HasOnlineSources() {
			w.startOnline(cert, q)
		}
	}
}

func (w *window) selectCertificate(cert pki.Certificate) {
	for i, item := range w.certificates {
		if bytes.Equal(item.DER, cert.DER) {
			w.selectEntry(w.certList, i)
			return
		}
	}
}

type checkedCRL struct {
	workspace string
	cert      pki.Certificate
	result    pki.CRLResult
	err       error
}

func (c checkedCRL) summary() string {
	if c.err != nil {
		return "статус отзыва неизвестен"
	}
	if !c.result.RevokedAt.IsZero() {
		return "отозван " + formatDate(c.result.RevokedAt)
	}
	if c.result.NextUpdate.Before(time.Now()) {
		return "срок проверенного CRL истёк"
	}
	return "серийный номер отсутствует в CRL"
}

func (c checkedCRL) description() string {
	if c.err != nil {
		return "Статус отзыва неизвестен. " + c.err.Error()
	}
	return fmt.Sprintf("%s\nCRL действует до %s\nИсточник: %s", c.summary(), formatDate(c.result.NextUpdate), c.result.Source)
}

func (w *window) checkOnline() {
	cert, ok := w.certificate()
	if !ok || w.crlPending != nil {
		return
	}
	query, err := w.space.CRLQuery(cert)
	if err != nil {
		w.showError(err)
		return
	}
	w.startOnline(cert, query)
}

func (w *window) startOnline(cert pki.Certificate, query pki.CRLQuery) {
	done := make(chan checkedCRL, 1)
	w.crlPending = done
	w.setStatus("Поиск и проверка CRL издателя…")
	w.updateButtons()
	workspace := w.space.ActiveID()
	go func() {
		result, err := query.CheckOnline(context.Background())
		if err != nil {
			if cached, e := w.space.CheckCachedList(query); e == nil {
				cached.Source = "сохранённый CRL государственного УЦ"
				result, err = cached, nil
			}
		}
		done <- checkedCRL{workspace: workspace, cert: cert, result: result, err: err}
	}()
	w.timeout(130, w.crlCallback, 0)
}

func (w *window) pollCRL() int32 {
	select {
	case checked := <-w.crlPending:
		w.crlPending = nil
		if checked.workspace == w.space.ActiveID() {
			w.displayCRL(checked)
		} else {
			w.updateButtons()
		}
		return 0
	default:
		return 1
	}
}

func (w *window) checkManual() {
	cert, ok := w.certificate()
	if !ok {
		return
	}
	path := w.chooseFile(w.win, false, "Загрузить CRL в PEM или DER", "")
	if path == "" {
		return
	}
	query, err := w.space.CRLQuery(cert)
	var result pki.CRLResult
	if err == nil {
		result, err = query.CheckFile(path)
		result.Source = filepath.Base(path)
	}
	w.displayCRL(checkedCRL{cert: cert, result: result, err: err})
	if err != nil {
		w.showError(err)
	}
}

func (w *window) displayCRL(checked checkedCRL) {
	w.checks[sha256.Sum256(checked.cert.DER)] = checked
	w.refresh()
	w.setStatus(journalName(checked.cert) + " · " + checked.summary())
	w.tooltip(w.status, checked.description())
}
