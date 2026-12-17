package desktop

import (
	"fmt"
	"time"

	"github.com/rkislov/PKI-GOST/internal/pki"
)

type importedPage struct {
	list, count, details, chain, export widget
	items                               []pki.PublicAuthority
}

func (w *window) addImportedPage() {
	p := &w.imported
	page, header := w.page(pageImported, importedTitle)
	p.count = w.meta("", header)
	bar := w.box(0, 8)
	w.pack(page, bar, 0, 0, 0)
	w.styleClass(w.action(bar, "Импортировать из файла…", w.importPublicFile), "suggested-action")
	p.details = w.action(bar, "Сведения…", w.importedDetails)
	p.chain = w.action(bar, "Цепочка…", func() {
		if a, ok := w.selectedImported(); ok && a.Certificate != nil {
			w.showChain(w.win, a.Certificate, nil, nil)
		}
	})
	p.export = w.action(bar, "Экспорт…", func() {
		if a, ok := w.selectedImported(); ok {
			w.exportImported(w.win, a)
		}
	})
	w.action(bar, "Обновить", func() { w.refreshImported("") })
	p.list = w.makeList(page)
	w.onRow(p.list, w.updateImportedButtons)
	w.onActivateRow(p.list, w.importedDetails)
	w.meta("Сертификаты УЦ используются для проверки цепочек и CRL. Отдельные ключи можно сверить по отпечатку.", page)
}

func (w *window) importPublicFile() {
	file := w.chooseFile(w.win, false, "Сертификат УЦ в PEM / DER или открытый ключ PEM", "")
	if file == "" {
		return
	}
	a, err := w.space.ImportPublicAuthority(file, "")
	if err != nil {
		w.showError(err)
		return
	}
	w.showImported(a.Fingerprint())
}

func (w *window) showImported(id string) {
	w.showPage(pageImported)
	w.refreshImported(id)
	if a, ok := w.selectedImported(); ok && a.Fingerprint() == id {
		w.setStatus("Запись сохранена и выделена в списке. Активный УЦ не изменился.")
	}
}

func (w *window) selectedImported() (pki.PublicAuthority, bool) {
	i := w.selection(w.imported.list)
	if i < 0 || i >= len(w.imported.items) {
		return pki.PublicAuthority{}, false
	}
	return w.imported.items[i], true
}

func (w *window) updateImportedButtons() {
	a, ok := w.selectedImported()
	w.sensitive(w.imported.details, bool32(ok))
	w.sensitive(w.imported.chain, bool32(ok && a.Certificate != nil))
	w.sensitive(w.imported.export, bool32(ok))
}

func (w *window) refreshImported(selected string) {
	p := &w.imported
	if a, ok := w.selectedImported(); ok && selected == "" {
		selected = a.Fingerprint()
	}
	items, err := w.space.PublicAuthorities()
	w.clearList(p.list)
	p.items = items
	w.updateCatalogActions()
	j := w.journals[p.list]
	j.empty = "Нажмите «Импортировать из файла…» и выберите сертификат УЦ или открытый ключ."
	if err != nil {
		w.labelText(p.count, "Не удалось прочитать импортированные записи")
		j.empty = err.Error()
		w.drawPage(p.list)
		return
	}
	index, certs := -1, 0
	now := time.Now()
	for i, a := range items {
		id := a.Fingerprint()
		if id == selected {
			index = i
		}
		name, badge, tone := "Открытый ключ без сертификата", "Ключ", "neutral"
		info := "SHA-256 ключа · " + id[:16] + "…"
		if c := a.Certificate; c != nil {
			certs++
			name = certificateDisplayName(c)
			badge = "Сертификат УЦ"
			info = "до " + formatDate(c.NotAfter) + "   ·   " + info
			if now.After(c.NotAfter) {
				badge, tone = "Срок истёк", "alert"
			} else if now.Before(c.NotBefore) {
				badge, tone = "Ещё не действует", "pending"
			}
		}
		w.listItem(p.list, name, info, name+"\nSHA-256 открытого ключа (SPKI)\n"+id, badge, tone)
	}
	w.labelText(p.count, fmt.Sprintf("Сертификатов УЦ: %d   ·   Отдельных открытых ключей: %d", certs, len(items)-certs))
	if index >= 0 {
		j.start = index
	}
	w.drawPage(p.list)
	if index >= 0 {
		w.selectEntry(p.list, index)
	}
}

func (w *window) importedDetails() {
	a, ok := w.selectedImported()
	if !ok {
		return
	}
	d, box := w.details("Сведения об импортированной записи")
	defer w.destroy(d)
	content := w.certificateScroll(d, box)
	w.detail(content, "SHA-256 открытого ключа (SPKI)", a.Fingerprint())
	if a.Certificate != nil {
		w.certificateMetadata(content, a.Certificate)
		w.meta("Сертификат используется для проверки подписей сертификатов и CRL. Системное доверие не меняется.", box)
		w.dialogButton(d, "Цепочка…", 2)
	} else {
		w.note(content, "Для построения цепочки импортируйте сертификат УЦ с этим открытым ключом.")
		w.detail(content, "Открытый ключ PEM", string(a.KeyPEM()))
	}
	w.dialogButton(d, "Экспорт…", 1)
	w.show(d)
	for {
		switch w.dialogRun(d) {
		case 1:
			w.exportImported(d, a)
		case 2:
			if a.Certificate != nil {
				w.showChain(d, a.Certificate, nil, nil)
			}
		default:
			return
		}
	}
}

func (w *window) exportImported(parent widget, a pki.PublicAuthority) {
	if a.Certificate != nil {
		w.exportPublic(parent, a.Certificate, "ca", nil, true)
		return
	}
	if path := w.chooseFile(parent, true, "Экспорт открытого ключа УЦ", "ca.pub.pem"); path != "" {
		if err := pki.Save(path, a.KeyPEM()); err != nil {
			w.showError(err)
		} else {
			w.setStatus("Открытый ключ УЦ сохранён.")
		}
	}
}
