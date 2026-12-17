package desktop

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/ebitengine/purego"
	"github.com/rkislov/PKI-GOST/internal/pki"
)

func (w *window) addAuthorityPage() {
	page, header := w.page(pageAuthority, "Управление УЦ")
	w.caCount = w.meta("", header)
	bar := w.box(0, 8)
	w.pack(page, bar, 0, 0, 0)
	w.styleClass(w.action(bar, "Создать сертификат УЦ…", w.createCA), "suggested-action")
	w.action(bar, "Автономный корень…", w.rootMenu)
	w.action(bar, "Публичные УЦ и ключи…", func() { w.publicAuthorityList("") })

	imports := w.box(0, 8)
	w.pack(page, imports, 0, 0, 0)
	w.action(imports, "Импорт УЦ из PEM / DER…", w.importAuthority)
	w.action(imports, "Импорт УЦ из PFX…", w.importPFXAuthority)

	scroll := w.scroll(0, 0)
	w.scrollPolicy(scroll, 2, 1)
	w.pack(page, scroll, 1, 1, 0)
	cards := w.box(1, 12)
	w.add(scroll, cards)
	current := w.card(cards, "Корневой или подписывающий сертификат", "", false)
	w.caName = w.note(current, "")
	w.styleClass(w.caName, "value-title")
	w.caDetails = w.meta("", current)
	w.caFingerprint = w.meta("", current)
	w.styleClass(w.caFingerprint, "fingerprint")
	w.selectable(w.caFingerprint, 1)
	actions := w.box(0, 8)
	w.pack(current, actions, 0, 0, 0)
	w.actions.caPath = w.action(actions, "Цепочка…", func() { w.showDERChain(w.store.Authority().CertificateDER) })
	w.actions.chain = w.action(actions, "Экспорт цепочки…", w.exportCA)
	w.actions.public = w.action(actions, "Сертификат и открытый ключ…", func() {
		cert, err := x509.ParseCertificate(w.store.Authority().CertificateDER)
		if err != nil {
			w.showError(err)
			return
		}
		w.exportPublic(w.win, cert, "ca", nil, true)
	})
	w.actions.private = w.action(actions, "Закрытый ключ…", w.exportAuthorityKey)

	crl := w.card(cards, "Список отзыва", "", false)
	w.caCRL = w.note(crl, "")
	w.styleClass(w.caCRL, "value-title")
	w.caCRLDate = w.meta("", crl)
	w.caURL = w.meta("", crl)
	tools := w.box(0, 8)
	w.pack(crl, tools, 0, 0, 0)
	w.actions.refresh = w.action(tools, "Выпустить новый CRL", w.refreshCRL)
	w.actions.crl = w.action(tools, "Экспорт CRL…", w.exportCRL)
	w.actions.baseline = w.action(tools, "Импорт исходного CRL…", w.importBaseline)
	w.actions.crlURL = w.action(tools, "Адрес публикации…", w.editCRLURL)

	publication := w.card(cards, "Автоматическая публикация", "", false)
	w.publicationStatus = w.note(publication, "")
	w.publicationPath = w.meta("", publication)
	w.selectable(w.publicationPath, 1)
	publicationActions := w.box(0, 8)
	w.pack(publication, publicationActions, 0, 0, 0)
	w.actions.publicationSetup = w.action(publicationActions, "Настроить каталог…", w.setupPublication)
	w.actions.publicationRetry = w.action(publicationActions, "Опубликовать сейчас", w.publishNow)
}

func (w *window) refreshAuthority() {
	a := w.store.Authority()
	count := len(w.space.Authorities())
	if count == 1 && !w.store.Initialized() {
		count = 0
	}
	w.labelText(w.caCount, fmt.Sprintf("Подписывающих УЦ в рабочей области: %d", count))
	hint, name, details, fingerprint := "", "УЦ не выбран", "Создайте УЦ или импортируйте сертификат и ключ.", ""
	list, crlDate, location := "CRL отсутствует", "", ""
	if w.store.Initialized() {
		hint, name = a.Algorithm.String(), a.CN
		details = a.Algorithm.String() + " · действует до " + formatDate(a.NotAfter)
		if a.Imported {
			details = "Импортированный УЦ · " + details
		} else {
			details = "Самоподписанный корень · " + details
		}
		if !a.NotAfter.After(time.Now()) {
			hint += " · срок истёк"
		}
		fingerprint = fmt.Sprintf("SHA-256  %x", sha256.Sum256(a.CertificateDER))
		if a.CRLNumber > 0 {
			list = fmt.Sprintf("CRL № %d", a.CRLNumber)
			crlDate = "Следующий выпуск до " + formatDate(a.CRLNext)
			if !a.CRLNext.After(time.Now()) {
				crlDate += " · срок истёк"
			}
		} else {
			crlDate = "Для обслуживания отзыва загрузите исходный CRL издателя."
		}
		if a.CRLURL != "" {
			location = "Публикация: " + a.CRLURL
		}
	}
	w.labelText(w.authorityHint, hint)
	w.labelText(w.caName, name)
	w.labelText(w.caDetails, details)
	w.labelText(w.caFingerprint, fingerprint)
	w.labelText(w.caCRL, list)
	w.labelText(w.caCRLDate, crlDate)
	w.labelText(w.caURL, location)
	path, err := w.store.PublicationStatus()
	status := "Каталог публикации не настроен."
	if path != "" {
		status = "Открытые ключи, цепочка и доступный CRL опубликованы."
	}
	if err != nil {
		status = "Ошибка публикации. " + err.Error()
	}
	w.labelText(w.publicationPath, path)
	w.labelText(w.publicationStatus, status)
}

func (w *window) setupPublication() {
	d, box := w.form("Автоматическая публикация", "Сохранить")
	path := w.input(box, "Каталог для публичных файлов", w.store.PublicationDir())
	w.action(box, "Выбрать каталог…", func() {
		if selected := w.choosePath(d, 2, "Каталог публикации", "Выбрать", ""); selected != "" {
			w.entrySet(path, selected)
		}
	})
	w.note(box, "В этот каталог попадут CRL, цепочка и открытые ключи данного УЦ. Очистите поле, чтобы отключить публикацию.")
	w.runForm(d, box, func() error {
		if err := w.store.SetPublicationDir(w.entryText(path)); err != nil {
			return err
		}
		w.setStatus("Настройки публикации сохранены.")
		return nil
	})
}

func (w *window) publishNow() {
	err := w.store.Publish()
	w.refresh()
	if err != nil {
		w.showError(err)
		return
	}
	w.setStatus("Публичные файлы УЦ обновлены.")
}

func (w *window) importAuthority() {
	d, box := w.form("Импорт УЦ из PEM / DER", "Импортировать")
	w.note(box, "Для проверки цепочки и CRL укажите сертификат УЦ. Отдельный открытый ключ подходит для сверки. Для выпуска нужен также закрытый ключ этого УЦ.")
	cert := w.fileField(d, box, "Сертификат УЦ, цепочка или открытый ключ PEM")
	public := w.fileField(d, box, "Открытый ключ для сверки с сертификатом (необязательно)")
	key := w.fileField(d, box, "Закрытый ключ PEM / DER для выпуска")
	crl := w.fileField(d, box, "Исходный полный CRL для выпуска (при наличии)")
	defer w.releaseFileFields(cert, public, key, crl)
	var imported string
	w.runForm(d, box, func() error {
		primary, check := cert.path, public.path
		if primary == "" && key.path == "" {
			primary, check = check, ""
		}
		if primary == "" {
			return errors.New("выберите сертификат УЦ или открытый ключ PUBLIC KEY в первом поле")
		}
		if key.path == "" {
			if crl.path != "" {
				return errors.New("исходный CRL можно добавить при импорте подписывающего УЦ с закрытым ключом")
			}
			a, err := w.space.ImportPublicAuthority(primary, check)
			if err != nil {
				return err
			}
			imported = a.Fingerprint()
			w.setStatus("Публичная запись сохранена. Выбор подписывающего УЦ не изменился.")
			return nil
		}
		if err := w.space.ImportSigningAuthority(primary, key.path, check, crl.path); err != nil {
			return err
		}
		w.syncAuthorityChoice()
		w.activateAuthority()
		w.setStatus("Подписывающий УЦ импортирован.")
		return nil
	})
	if imported != "" {
		w.publicAuthorityList(imported)
	}
}

func (w *window) publicAuthorityList(selected string) {
	items, err := w.space.PublicAuthorities()
	if err != nil {
		w.showError(err)
		return
	}
	d, box := w.details("Публичные УЦ и ключи")
	defer w.destroy(d)
	if len(items) == 0 {
		w.note(box, "Пока нет записей. В «Импорт УЦ из PEM / DER» выберите сертификат УЦ или открытый ключ и оставьте поле закрытого ключа пустым.")
		w.show(d)
		w.dialogRun(d)
		return
	}
	labels := make([]string, len(items))
	var initial int32
	for i, a := range items {
		name := "Открытый ключ без сертификата"
		if a.Certificate != nil {
			name = certificateDisplayName(a.Certificate)
		}
		labels[i] = name + " · " + a.Fingerprint()[:12]
		if a.Fingerprint() == selected {
			initial = int32(i)
		}
	}
	choice, position, release := w.pagedChoice(box, labels, initial)
	defer release()
	w.field(box, "Сохранённые сертификаты УЦ и открытые ключи", choice)
	content := w.certificateScroll(d, box)
	explanation := w.meta("", box)
	chain := w.dialogButton(d, "Цепочка…", 2)
	export := w.dialogButton(d, "Экспорт…", 1)
	var card widget
	update := func() {
		i := position()
		if i < 0 {
			return
		}
		a := items[i]
		if card != 0 {
			w.destroy(card)
		}
		card = w.box(1, 12)
		w.pack(content, card, 0, 0, 0)
		w.detail(card, "SHA-256 открытого ключа (SPKI)", a.Fingerprint())
		if a.Certificate != nil {
			w.sensitive(chain, 1)
			w.labelText(explanation, "Сертификат помогает найти издателя и проверить подписи сертификатов и CRL. Закрытого ключа здесь нет. Выпуск недоступен. Системное доверие не меняется.")
			w.buttonSet(export, "Экспорт УЦ…")
			w.certificateMetadata(card, a.Certificate)
		} else {
			w.sensitive(chain, 0)
			w.labelText(explanation, "Сохранён только открытый ключ для сравнения отпечатков. Для построения цепочки нужен сертификат УЦ.")
			w.buttonSet(export, "Открытый ключ PEM…")
			w.note(card, "В PUBLIC KEY нет имени владельца, срока действия и полномочий УЦ. Импортируйте соответствующий сертификат для дополнения записи.")
			w.detail(card, "Открытый ключ PEM", string(a.KeyPEM()))
		}
		w.show(card)
	}
	w.watchForm(choice, "changed", update)
	defer delete(w.formChanges, choice)
	update()
	w.show(d)
	for {
		response := w.dialogRun(d)
		if response != 1 && response != 2 {
			break
		}
		i := position()
		if i < 0 {
			continue
		}
		a := items[i]
		if response == 2 {
			if a.Certificate != nil {
				w.showChain(d, a.Certificate, nil, nil)
			}
			continue
		}
		if a.Certificate != nil {
			w.exportPublic(d, a.Certificate, "ca", nil, true)
			continue
		}
		if path := w.chooseFile(d, true, "Экспорт открытого ключа УЦ", "ca.pub.pem"); path != "" {
			if err := pki.Save(path, a.KeyPEM()); err != nil {
				w.showError(err)
			} else {
				w.setStatus("Открытый ключ УЦ сохранён.")
			}
		}
	}
}

type fileInput struct {
	path          string
	choose, reset widget
}

func (w *window) releaseFileFields(fields ...*fileInput) {
	for _, f := range fields {
		delete(w.formChanges, f.choose)
		delete(w.formChanges, f.reset)
	}
}

func (w *window) fileField(dialog, parent widget, prompt string) *fileInput {
	input := &fileInput{choose: w.button("Выбрать файл…"), reset: w.button("×")}
	row := w.box(0, 8)
	description := w.text("Файл не выбран")
	w.ellipsize(description, 3)
	w.pack(row, description, 1, 1, 0)
	w.pack(row, input.choose, 0, 0, 0)
	w.pack(row, input.reset, 0, 0, 0)
	w.tooltip(input.reset, "Убрать выбранный файл")
	w.sensitive(input.reset, 0)
	w.watchForm(input.choose, "clicked", func() {
		if value := w.chooseFile(dialog, false, prompt, ""); value != "" {
			input.path = value
			w.labelText(description, filepath.Base(value))
			w.tooltip(description, value)
			w.sensitive(input.reset, 1)
		}
	})
	w.watchForm(input.reset, "clicked", func() {
		input.path = ""
		w.labelText(description, "Файл не выбран")
		w.tooltip(description, "")
		w.sensitive(input.reset, 0)
	})
	w.field(parent, prompt, row)
	return input
}

func (w *window) importBaseline() {
	path := w.chooseFile(w.win, false, "Импорт исходного CRL", "")
	if path == "" {
		return
	}
	if err := w.store.ImportBaseline(path); err != nil {
		w.showError(err)
		return
	}
	w.refresh()
	w.setStatus("Исходный CRL импортирован. Записи об отзыве сохранены.")
}

func (w *window) editCRLURL() {
	d, box := w.form("Адрес публикации CRL", "Сохранить")
	url := w.input(box, "URL для новых сертификатов", w.store.Authority().CRLURL)
	w.meta("Укажите HTTPS-адрес файла issuer.crl в каталоге публикации или адрес вашего сервиса выдачи CRL.", box)
	w.runForm(d, box, func() error {
		if err := w.store.SetCRLURL(w.entryText(url)); err != nil {
			return err
		}
		w.setStatus("Адрес публикации сохранён.")
		return nil
	})
}

func (w *window) exportAuthorityKey() {
	d, box := w.form("Экспорт закрытого ключа УЦ", "Выбрать файл…")
	w.note(box, w.store.Authority().CN)
	w.note(box, "Ключ будет записан в незашифрованный файл PKCS#8 PEM. Сохраните его в защищённом месте.")
	w.runForm(d, box, func() error {
		path := w.chooseFile(d, true, "Экспорт ключа УЦ", "ca.private.pem")
		if path == "" {
			return nil
		}
		key, err := w.store.PrivateKeyPEM()
		if err != nil {
			return err
		}
		defer clear(key)
		if err := pki.Save(path, key); err != nil {
			return err
		}
		w.setStatus("Ключ экспортирован в " + filepath.Base(path) + ".")
		return nil
	})
}

func (w *window) addCatalogPage() {
	page, header := w.page(pageCatalog, "Государственные УЦ")
	w.meta("Сертификаты PEM и DER входят в пакет. Ссылки для ручной загрузки CRL доступны в сведениях.", header)
	w.publicLabels = make(map[string]widget)
	w.publicButtons = append(w.publicButtons, w.action(page, "Обновить списки отзыва", func() { w.syncPublic(true) }))
	w.publicCallback = purego.NewCallback(func(uintptr) uintptr {
		select {
		case results := <-w.publicPending:
			w.publicCancel()
			w.publicPending = nil
			for addr, label := range w.publicLabels {
				message := results[addr]
				if message == "" {
					message = "Время запроса истекло · загрузите CRL из файла"
				}
				w.labelText(label, message)
			}
			for _, b := range w.publicButtons {
				w.sensitive(b, 1)
			}
			return 0
		default:
			return 1
		}
	})
	scroll := w.scroll(0, 0)
	w.scrollPolicy(scroll, 2, 1)
	w.pack(page, scroll, 1, 1, 0)
	var rows []widget
	contents := w.box(1, 8)
	w.add(scroll, contents)
	for _, ca := range pki.OfficialCatalog() {
		parsed, err := x509.ParseCertificate(ca.DER)
		if err != nil {
			continue
		}
		row := w.box(0, 12)
		w.styleClass(row, "catalog-row")
		w.pack(contents, row, 0, 0, 0)
		rows = append(rows, row)
		stack := w.box(1, 3)
		w.pack(row, stack, 1, 1, 0)
		label := w.note(stack, ca.Name)
		w.styleClass(label, "entry-title")
		w.meta(ca.Edition+" · до "+formatDate(parsed.NotAfter), stack)
		labelCRL := w.meta("Список отзыва ещё не загружен", stack)
		w.publicLabels[ca.CRLURL] = labelCRL
		w.action(row, "Сведения…", func() { w.officialDetails(ca, parsed) })
		button := w.action(row, "Загрузить CRL…", func() {
			path := w.chooseFile(w.win, false, "Список отзыва в PEM или DER", "")
			if path == "" {
				return
			}
			list, err := w.space.ImportList(ca, path)
			if err != nil {
				w.showError(err)
				return
			}
			w.labelText(labelCRL, "CRL проверен · до "+list.NextUpdate.Local().Format("02.01.2006 15:04"))
		})
		w.publicButtons = append(w.publicButtons, button)
	}
	nav := w.navigation(page)
	for _, row := range rows {
		w.show(row)
		w.noShowAll(row, 1)
	}
	nav.redraw = func() {
		start, end := w.bounds(nav, len(rows))
		for i, row := range rows {
			w.visible(row, bool32(i >= start && i < end))
		}
		w.adjustmentSet(w.scrollAdjustment(scroll), 0)
	}
	nav.redraw()
}

func (w *window) officialDetails(ca pki.OfficialCA, cert *x509.Certificate) {
	d, box := w.details(ca.Name)
	defer w.destroy(d)
	box = w.certificateScroll(d, box)
	w.subjectCard(box, cert)
	box = w.card(box, ca.Edition, "", false)
	w.detail(box, "Адрес для скачивания CRL", ca.CRLURL)
	w.pack(box, w.linkButton(ca.CRLURL, "Скачать список отзыва"), 0, 0, 0)
	w.detail(box, "Издатель", readableName(cert.Issuer))
	w.detail(box, "Серийный номер", cert.SerialNumber.Text(16))
	w.detail(box, "Отпечаток SHA-256", ca.Fingerprint())
	w.detail(box, "Срок действия", formatDate(cert.NotBefore)+" — "+formatDate(cert.NotAfter))
	w.pack(box, w.linkButton(ca.Source, "Официальный источник"), 0, 0, 0)
	w.dialogButton(d, "Цепочка…", 2)
	w.styleClass(w.dialogButton(d, "Экспорт…", 1), "suggested-action")
	w.show(d)
	response := w.dialogRun(d)
	for response == 2 {
		w.showChain(d, cert, nil, nil)
		response = w.dialogRun(d)
	}
	if response == 1 {
		w.exportPublic(d, cert, "public-ca", nil, false)
	}
}

func (w *window) syncPublic(force bool) {
	if w.publicPending != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	done := make(chan map[string]string, 1)
	w.publicPending, w.publicCancel = done, cancel
	for _, b := range w.publicButtons {
		w.sensitive(b, 0)
	}
	for _, label := range w.publicLabels {
		w.labelText(label, "Проверяем CRL…")
	}
	go func() { done <- w.space.SyncOfficialLists(ctx, force) }()
	w.timeout(180, w.publicCallback, 0)
}
