package desktop

// Код логики интерфейса — Кислов Ефим Романович.

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/ebitengine/purego"
	"github.com/rkislov/PKI-GOST/internal/pki"
)

//go:embed style.css
var stylesheet string

const (
	accept = -5
	cancel = -6
)

const (
	pageAuthority    = "authority"
	pageImported     = "imported"
	importedTitle    = "Импортированные УЦ и ключи"
	pageRequests     = "requests"
	pageCertificates = "certificates"
	pageProfiles     = "profiles"
	pageCatalog      = "catalog"
)

type window struct {
	version       string
	imported      importedPage
	journals      map[widget]*journal
	authorityPage widget
	*gtk
	space                                                     *pki.Workspace
	store                                                     *pki.Store
	win, pages                                                widget
	authorityChoice, authorityHint, caCount                   widget
	caName, caDetails, caFingerprint, caCRL, caCRLDate, caURL widget
	publicationPath, publicationStatus                        widget
	requestCount, certCount                                   widget
	reqList, certList, presetList                             widget
	status                                                    widget
	actions                                                   struct {
		baseline, chain, caPath, crl, refresh, public, private, crlURL         widget
		publicationSetup, publicationRetry                                     widget
		sign, reject, requestDetails, requestExport                            widget
		certDetails, certPath, certExport, reissue, revoke, crlOnline, crlFile widget
		presetEdit, presetRequest, presetDelete                                widget
	}
	reqFilter, certFilter, certSearch, presetFilter widget
	checks                                          map[[32]byte]checkedCRL
	crlPending                                      chan checkedCRL
	publicLabels                                    map[string]widget
	catalogActions                                  map[string]widget
	addAllAuthorities                               widget
	publicButtons                                   []widget
	publicPending                                   chan map[string]string
	publicCancel                                    context.CancelFunc
	publicCallback                                  uintptr
	crlCallback, formCallback, copyDNCallback       uintptr
	formChanges                                     map[widget]func()
	requests                                        []pki.Request
	certificates                                    []pki.Certificate
	authorityRefs                                   []pki.AuthorityRef
	presetEntries                                   []presetEntry
	syncingAuthority                                bool
}

func Run(space *pki.Workspace, version string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	g, err := loadGTK()
	if err != nil {
		return err
	}
	if g.init(0, 0) == 0 {
		return errors.New("GTK не смог открыть графический сеанс")
	}
	w := newWindow(g, space, version)
	w.on(w.win, "destroy", g.quit)
	w.show(w.win)
	w.syncPublic(false)
	g.main()
	if w.publicPending != nil {
		w.publicCancel()
		<-w.publicPending
	}
	return nil
}

func newWindow(g *gtk, space *pki.Workspace, version string) *window {
	style := g.style()
	g.loadStyle(style, stylesheet, -1, 0)
	g.applyStyle(g.screen(), style, 600)
	g.unref(style)
	w := &window{
		version:  version,
		journals: make(map[widget]*journal),
		gtk:      g, space: space, store: space.Active(), win: g.window(0),
		checks: make(map[[32]byte]checkedCRL), formChanges: make(map[widget]func()),
	}
	w.crlCallback = purego.NewCallback(func(uintptr) uintptr { return uintptr(w.pollCRL()) })
	w.formCallback = purego.NewCallback(func(combo widget, _ uintptr) uintptr {
		if apply := w.formChanges[combo]; apply != nil {
			apply()
		}
		return 0
	})
	w.copyDNCallback = purego.NewCallback(func(button, value widget) uintptr {
		clipboard := w.clipboard(button, w.atom("CLIPBOARD", 0))
		if clipboard != 0 {
			w.clipboardSet(clipboard, w.labelGet(value), -1)
			w.buttonSet(button, "DN скопирован")
		}
		return 0
	})
	w.size(w.win, 1180, 760)
	w.styleClass(w.win, "console")
	w.windowHeading(w.win, "Центр Управления Сертификатами ГОСТ")

	root := w.box(0, 0)
	w.add(w.win, root)

	rail := w.box(1, 12)
	w.width(rail, 240, -1)
	w.styleClass(rail, "rail")
	w.pack(root, rail, 0, 0, 0)
	brand := w.box(0, 9)
	w.styleClass(brand, "rail-brand")
	w.pack(rail, brand, 0, 0, 0)
	w.addBrandIcon(brand)
	brandText := w.box(1, 3)
	w.pack(brand, brandText, 1, 1, 0)
	w.styleClass(w.note(brandText, "ЦУС-ГОСТ"), "wordmark")
	w.styleClass(w.note(brandText, "Локальная PKI"), "rail-label")
	context := w.box(1, 7)
	w.styleClass(context, "context")
	w.pack(rail, context, 0, 0, 0)
	label := w.text("Активный УЦ")
	w.styleClass(label, "rail-label")
	w.pack(context, label, 0, 0, 0)
	w.authorityPage = w.choice(nil, -1)
	w.noShowAll(w.authorityPage, 1)
	w.pack(context, w.authorityPage, 0, 1, 0)
	w.on(w.authorityPage, "changed", func() {
		if !w.syncingAuthority {
			w.authorityRange()
		}
	})
	w.authorityChoice = w.choice(nil, -1)
	w.styleClass(w.authorityChoice, "authority-choice")
	w.pack(context, w.authorityChoice, 0, 1, 0)
	w.authorityHint = w.text("")
	w.styleClass(w.authorityHint, "rail-label")
	w.pack(context, w.authorityHint, 0, 0, 0)

	main := w.box(1, 0)
	w.pack(root, main, 1, 1, 0)
	w.pages = w.stack()
	w.pack(main, w.pages, 1, 1, 0)
	w.addAuthorityPage()
	w.addImportedPage()
	w.addRequestPage()
	w.addCertificatePage()
	w.addProfilesPage()
	w.addCatalogPage()
	nav := w.sidebar()
	w.styleClass(nav, "workspace-nav")
	w.sidebarStack(nav, w.pages)
	w.pack(rail, nav, 1, 1, 0)
	footer := w.box(1, 0)
	w.styleClass(footer, "rail-footer")
	w.styleClass(w.action(footer, "О программе", w.showAbout), "about-button")
	w.pack(rail, footer, 0, 0, 0)

	w.status = w.text(" ")
	w.styleClass(w.status, "statusbar")
	w.ellipsize(w.status, 3)
	w.pack(main, w.status, 0, 0, 0)
	w.on(w.reqFilter, "changed", func() { w.resetJournal(w.reqList) })
	w.on(w.certFilter, "changed", func() { w.resetJournal(w.certList) })
	w.on(w.certSearch, "changed", func() { w.resetJournal(w.certList) })
	w.onRow(w.reqList, w.updateButtons)
	w.onRow(w.certList, w.updateButtons)
	w.on(w.authorityChoice, "changed", w.switchAuthority)
	w.syncAuthorityChoice()
	w.refreshPresets()
	w.refresh()
	w.refreshImported("")
	w.show(w.pages)
	if w.store.Initialized() {
		w.showPage(pageRequests)
	}
	return w
}

func (w *window) addRequestPage() {
	page, header := w.page(pageRequests, "Очередь заявок")
	w.requestCount = w.meta("", header)
	bar := w.box(0, 8)
	w.pack(page, bar, 0, 0, 0)
	w.styleClass(w.action(bar, "Новый запрос…", func() { w.newRequest(w.defaultPreset(pki.Client)) }), "suggested-action")
	w.action(bar, "Импорт CSR…", w.importRequest)
	w.reqFilter = w.choice([]string{"Все заявки", "На рассмотрении", "Одобренные", "Отклонённые"}, 0)
	w.pack(bar, w.reqFilter, 0, 0, 0)
	actions := w.box(0, 6)
	w.pack(page, actions, 0, 0, 0)
	w.actions.sign = w.action(actions, "Одобрить и выпустить…", w.signRequest)
	w.styleClass(w.actions.sign, "secondary-accent")
	w.actions.reject = w.action(actions, "Отклонить…", w.rejectRequest)
	w.actions.requestDetails = w.action(actions, "Сведения…", w.requestDetails)
	w.actions.requestExport = w.action(actions, "Экспорт CSR…", w.exportRequest)
	w.reqList = w.makeList(page)
}

func (w *window) addCertificatePage() {
	page, header := w.page(pageCertificates, "Сертификаты")
	w.certCount = w.meta("", header)
	bar := w.box(0, 8)
	w.pack(page, bar, 0, 0, 0)
	w.styleClass(w.action(bar, "Открыть сертификат или PFX…", w.openCertificateFile), "suggested-action")
	w.certSearch = w.entry()
	w.placeholder(w.certSearch, "Поиск по имени, SAN или серийному номеру")
	w.pack(bar, w.certSearch, 1, 1, 0)
	w.certFilter = w.choice([]string{"Все сертификаты", "Действующие нашего УЦ", "Истёкшие нашего УЦ", "Отозванные нашим УЦ", "Импортированные внешние"}, 0)
	w.pack(bar, w.certFilter, 0, 0, 0)
	actions := w.box(0, 6)
	w.pack(page, actions, 0, 0, 0)
	w.actions.certDetails = w.action(actions, "Сведения…", w.certificateDetails)
	w.actions.certPath = w.action(actions, "Цепочка…", w.journalChain)
	w.actions.certExport = w.action(actions, "Экспорт…", w.exportCertificate)
	w.actions.reissue = w.action(actions, "Перевыпустить…", w.reissue)
	w.actions.revoke = w.action(actions, "Отозвать…", w.revoke)
	w.styleClass(w.actions.revoke, "destructive-action")
	crlActions := w.box(0, 6)
	w.pack(page, crlActions, 0, 0, 0)
	w.actions.crlOnline = w.action(crlActions, "Найти CRL в интернете", w.checkOnline)
	w.actions.crlFile = w.action(crlActions, "Загрузить CRL из файла…", w.checkManual)
	w.certList = w.makeList(page)
	w.onActivateRow(w.certList, w.certificateDetails)
}

func (w *window) onActivateRow(list widget, open func()) {
	w.activateOnSingleClick(list, 0)
	activate := purego.NewCallback(func(list, row widget, _ uintptr) uintptr {
		if row != 0 && w.isSensitive(row) != 0 && w.rowIndex(row) >= 0 {
			w.selectRow(list, row)
			open()
		}
		return 0
	})
	w.signal(list, "row-activated", activate, 0, 0, 0)
}

func (w *window) showPage(name string) { w.stackSet(w.pages, name) }

func (w *window) syncAuthorityChoice() {
	refs := w.space.Authorities()
	w.syncingAuthority = true
	w.comboClear(w.authorityPage)
	for _, label := range pageLabels(len(refs)) {
		w.comboAppend(w.authorityPage, label)
	}
	active := 0
	for i, ref := range refs {
		if ref.ID == w.space.ActiveID() {
			active = i
		}
	}
	w.comboSet(w.authorityPage, int32(active/10))
	w.visible(w.authorityPage, bool32(len(refs) > 10))
	w.authorityRange()
}

func (w *window) switchAuthority() {
	if w.syncingAuthority {
		return
	}
	i := int(w.comboGet(w.authorityChoice))
	if i < 0 || i >= len(w.authorityRefs) {
		return
	}
	if err := w.space.Switch(w.authorityRefs[i].ID); err != nil {
		w.showError(err)
		w.syncAuthorityChoice()
		return
	}
	w.activateAuthority()
}

func (w *window) activateAuthority() {
	w.store = w.space.Active()
	w.journals[w.reqList].start = 0
	w.journals[w.certList].start = 0
	w.checks = make(map[[32]byte]checkedCRL)
	w.clearList(w.reqList)
	w.clearList(w.certList)
	w.comboSet(w.reqFilter, 0)
	w.comboSet(w.certFilter, 0)
	w.entrySet(w.certSearch, "")
	w.refresh()
	w.setStatus("Активный УЦ: " + w.store.Authority().CN)
}

func (w *window) on(wgt widget, signal string, fn func()) {
	callback := purego.NewCallback(func(widget, uintptr) uintptr { fn(); return 0 })
	w.signal(wgt, signal, callback, 0, 0, 0)
}

func (w *window) onRow(wgt widget, fn func()) {
	callback := purego.NewCallback(func(widget, widget, uintptr) uintptr { fn(); return 0 })
	w.signal(wgt, "row-selected", callback, 0, 0, 0)
}

func (w *window) action(box widget, title string, fn func()) widget {
	b := w.button(title)
	w.pack(box, b, 0, 0, 0)
	w.on(b, "clicked", fn)
	return b
}

func (w *window) page(id, name string) (widget, widget) {
	page := w.box(1, 12)
	w.border(page, 24)
	w.stackAdd(w.pages, page, id, name)
	header := w.box(1, 4)
	w.styleClass(header, "page-header")
	w.pack(page, header, 0, 0, 0)
	title := w.text(name)
	w.styleClass(title, "page-title")
	w.pack(header, title, 0, 0, 0)
	return page, header
}

func (w *window) meta(message string, parent widget) widget {
	label := w.note(parent, message)
	w.styleClass(label, "muted")
	return label
}

func (w *window) card(parent widget, title, class string, expand bool) widget {
	card := w.box(1, 10)
	w.styleClass(card, "card")
	if class != "" {
		w.styleClass(card, class)
	}
	w.pack(parent, card, bool32(expand), bool32(expand), 0)
	if title != "" {
		text := w.note(card, title)
		w.styleClass(text, "section-title")
	}
	return card
}

func (w *window) makeList(parent widget) widget {
	list := w.list()
	scroll := w.scroll(0, 0)
	w.styleClass(scroll, "journal")
	w.styleClass(list, "journal-list")
	w.scrollPolicy(scroll, 2, 1)
	w.add(scroll, list)
	w.pack(parent, scroll, 1, 1, 0)
	j := &journal{pager: w.navigation(parent), scroll: scroll}
	j.redraw = func() { w.drawPage(list) }
	w.journals[list] = j
	return list
}

func formatDate(t time.Time) string { return t.Local().Format("02.01.2006 15:04 MST") }

func bool32(v bool) int32 {
	if v {
		return 1
	}
	return 0
}

func (w *window) selection(list widget) int {
	if row := w.selected(list); row != 0 {
		return w.journals[list].start + int(w.rowIndex(row))
	}
	return -1
}

func (w *window) request() (pki.Request, bool) {
	index := w.selection(w.reqList)
	if index < 0 || index >= len(w.requests) {
		return pki.Request{}, false
	}
	return w.requests[index], true
}

func (w *window) certificate() (pki.Certificate, bool) {
	index := w.selection(w.certList)
	if index < 0 || index >= len(w.certificates) {
		return pki.Certificate{}, false
	}
	return w.certificates[index], true
}

func (w *window) updateButtons() {
	hasCA := w.store.Initialized()
	active := hasCA && w.store.Authority().NotAfter.After(time.Now())
	req, hasRequest := w.request()
	cert, hasCert := w.certificate()
	pending := hasRequest && req.IssuedSerial == "" && req.RejectedAt.IsZero()
	canRevoke := active && w.store.CanRevoke()
	hasSources := false
	if hasCert {
		if parsed, err := x509.ParseCertificate(cert.DER); err == nil {
			hasSources = len(parsed.CRLDistributionPoints) != 0
		}
	}
	for _, action := range []struct {
		button  widget
		allowed bool
	}{
		{w.actions.baseline, active && w.store.Authority().Imported && !canRevoke},
		{w.actions.chain, hasCA}, {w.actions.caPath, hasCA}, {w.actions.public, hasCA}, {w.actions.crl, w.store.CanRevoke()}, {w.actions.refresh, canRevoke}, {w.actions.private, hasCA}, {w.actions.crlURL, hasCA},
		{w.actions.publicationSetup, hasCA}, {w.actions.publicationRetry, hasCA && w.store.PublicationDir() != ""},
		{w.actions.sign, active && pending && w.store.Accepts(req.Algorithm)}, {w.actions.reject, pending},
		{w.actions.requestDetails, hasRequest}, {w.actions.requestExport, hasRequest},
		{w.actions.certDetails, hasCert}, {w.actions.certPath, hasCert}, {w.actions.certExport, hasCert},
		{w.actions.reissue, active && hasCert && !cert.External && (cert.Profile != "" || len(cert.ExtendedKeyUsages) > 0)},
		{w.actions.revoke, canRevoke && hasCert && !cert.External && cert.RevokedAt.IsZero()},
		{w.actions.crlOnline, hasCert && hasSources && w.crlPending == nil}, {w.actions.crlFile, hasCert},
	} {
		w.sensitive(action.button, bool32(action.allowed))
	}
}

func (w *window) renderItem(list widget, summary, details, hint, status, tone string) {
	item := w.box(0, 12)
	w.styleClass(item, "entry-row")
	text := w.box(1, 3)
	w.pack(item, text, 1, 1, 0)
	head := w.text(summary)
	w.styleClass(head, "entry-title")
	sub := w.text(details)
	w.styleClass(sub, "muted")
	for _, label := range []widget{head, sub} {
		w.ellipsize(label, 3)
		w.pack(text, label, 0, 0, 0)
	}
	badge := w.label(status)
	w.styleClass(badge, "badge")
	w.styleClass(badge, tone)
	w.pack(item, badge, 0, 0, 0)
	w.tooltip(item, hint)
	w.listInsert(list, item, -1)
}

func (w *window) clearList(list widget) {
	w.removeRows(list)
	w.journals[list].rows = nil
}

func (w *window) removeRows(list widget) {
	for row := w.listRow(list, 0); row != 0; row = w.listRow(list, 0) {
		w.destroy(row)
	}
}

func (w *window) refresh() {
	selectedRequest, hasRequest := w.request()
	selectedCert, hasCert := w.certificate()
	w.refreshAuthority()

	w.clearList(w.reqList)
	w.clearList(w.certList)
	requests, certificates := w.store.Requests(), w.store.Certificates()
	w.requests = make([]pki.Request, 0, len(requests))
	w.certificates = make([]pki.Certificate, 0, len(certificates))
	for i := len(requests) - 1; i >= 0; i-- {
		item := requests[i]
		status, index, tone := "На рассмотрении", int32(1), "pending"
		if !item.RejectedAt.IsZero() {
			status, index, tone = "Отклонена", 3, "alert"
		} else if item.IssuedSerial != "" {
			status, index, tone = "Одобрена", 2, "positive"
		}
		if filter := w.comboGet(w.reqFilter); filter != 0 && filter != index {
			continue
		}
		w.requests = append(w.requests, item)
		profile := ekuSummary(pki.DefaultEKU(item.Profile, item.ExtendedKeyUsages))
		if profile == "" {
			profile = "выберите профиль при выпуске"
		}
		details := profile + " · " + item.Algorithm.String() + " · " + formatDate(item.CreatedAt)
		if san := item.SAN.String(); san != "" {
			details += " · " + san
		}
		w.listItem(w.reqList, item.Subject, details, item.Subject+"\n"+status+"\n"+details, status, tone)
	}
	if len(w.requests) == 0 {
		w.journals[w.reqList].empty = "В этой очереди нет заявок."
	}
	search := strings.ToLower(strings.TrimSpace(w.entryText(w.certSearch)))
	for i := len(certificates) - 1; i >= 0; i-- {
		item := certificates[i]
		if search != "" && !strings.Contains(strings.ToLower(item.Subject+" "+item.SAN.String()+" "+item.Serial), search) {
			continue
		}
		status, index, tone := "Действует", int32(1), "positive"
		if item.External {
			status, index, tone = "Внешний · статус отзыва неизвестен", 4, "neutral"
			if check, ok := w.checks[sha256.Sum256(item.DER)]; ok {
				status = "Внешний · " + check.summary()
			}
		} else if !item.RevokedAt.IsZero() {
			status, index, tone = "Отозван "+formatDate(item.RevokedAt), 3, "alert"
		} else if !item.NotAfter.After(time.Now()) {
			status, index, tone = "Истёк", 2, "pending"
		}
		if filter := w.comboGet(w.certFilter); filter != 0 && filter != index {
			continue
		}
		w.certificates = append(w.certificates, item)
		details := fmt.Sprintf("%s · до %s · № %s", ekuSummary(pki.DefaultEKU(item.Profile, item.ExtendedKeyUsages)), formatDate(item.NotAfter), item.Serial)
		badge := status
		if index == 3 {
			badge = "Отозван"
		} else if index == 4 {
			badge = "Внешний"
		}
		hint := item.Subject + "\n" + status + "\n" + details
		if san := item.SAN.String(); san != "" {
			hint += "\nSAN: " + san
		}
		if item.Previous != "" {
			hint += "\nПредыдущий сертификат: " + item.Previous
		}
		w.listItem(w.certList, journalName(item), details, hint, badge, tone)
	}
	if len(w.certificates) == 0 {
		w.journals[w.certList].empty = "В этой группе нет сертификатов."
	}
	pendingCount := 0
	for _, req := range requests {
		if req.IssuedSerial == "" && req.RejectedAt.IsZero() {
			pendingCount++
		}
	}
	w.labelText(w.requestCount, fmt.Sprintf("На рассмотрении: %d   ·   Всего: %d", pendingCount, len(requests)))
	w.labelText(w.certCount, fmt.Sprintf("В журнале: %d", len(certificates)))
	w.drawPage(w.reqList)
	w.drawPage(w.certList)
	if hasRequest {
		w.selectRequest(selectedRequest)
	}
	if hasCert {
		w.selectCertificate(selectedCert)
	}
	w.updateButtons()
}

func (w *window) renderEmpty(list widget, message string) {
	item := w.text(message)
	w.styleClass(item, "empty-row")
	w.listInsert(list, item, -1)
	w.sensitive(w.listRow(list, 0), 0)
}

func (w *window) windowHeading(window widget, title string) {
	w.title(window, title)
	// Quartz supplies the native title bar and window controls.
	if runtime.GOOS == "darwin" {
		return
	}
	bar := w.headerBar()
	w.headerTitle(bar, title)
	w.headerClose(bar, 1)
	w.styleClass(bar, "console-header")
	w.titlebar(window, bar)
}

func (w *window) form(title, action string) (widget, widget) {
	d := w.dialog()
	w.styleClass(d, "console-dialog")
	w.windowHeading(d, title)
	w.transient(d, w.win)
	w.modal(d, 1)
	w.size(d, 520, -1)
	w.dialogButton(d, "Отмена", cancel)
	w.dialogDefault(d, cancel)
	w.styleClass(w.dialogButton(d, action, accept), "suggested-action")
	box := w.box(1, 11)
	w.border(box, 16)
	w.pack(w.dialogArea(d), box, 1, 1, 0)
	return d, box
}

func (w *window) field(box widget, name string, input widget) {
	stack := w.box(1, 4)
	w.pack(stack, w.text(name), 0, 0, 0)
	w.pack(stack, input, 0, 0, 0)
	w.pack(box, stack, 0, 0, 0)
}

func (w *window) input(box widget, name, value string) widget {
	entry := w.entry()
	w.entrySet(entry, value)
	w.field(box, name, entry)
	return entry
}

func (w *window) note(box widget, message string) widget {
	label := w.text(message)
	w.wrap(label, 1)
	w.wrapMode(label, 2)
	w.pack(box, label, 0, 0, 0)
	return label
}

func (w *window) runForm(d, box widget, action func() error) {
	defer w.destroy(d)
	message := w.note(box, "")
	w.styleClass(message, "error-text")
	w.show(d)
	for w.dialogRun(d) == accept {
		if err := action(); err != nil {
			w.labelText(message, err.Error())
			continue
		}
		break
	}
	w.refresh()
}

func (w *window) showError(err error) {
	d := w.dialog()
	w.styleClass(d, "console-dialog")
	w.windowHeading(d, "Операция не выполнена")
	w.transient(d, w.win)
	w.modal(d, 1)
	w.size(d, 490, -1)
	w.dialogButton(d, "Закрыть", accept)
	box := w.dialogArea(d)
	w.border(box, 14)
	label := w.note(box, err.Error())
	w.selectable(label, 1)
	w.show(d)
	w.dialogRun(d)
	w.destroy(d)
}

func (w *window) setStatus(message string) {
	if _, err := w.store.PublicationStatus(); err != nil {
		message += " · Ошибка публикации, см. «Управление УЦ»."
		w.tooltip(w.status, err.Error())
	} else {
		w.tooltip(w.status, "")
	}
	w.labelText(w.status, message)
}

func (w *window) showAbout() {
	d := w.dialog()
	defer w.destroy(d)
	w.styleClass(d, "console-dialog")
	w.windowHeading(d, "О программе")
	w.transient(d, w.win)
	w.modal(d, 1)
	w.size(d, 550, 318)
	w.styleClass(w.dialogButton(d, "Закрыть", accept), "suggested-action")
	box := w.dialogArea(d)
	w.border(box, 24)
	card := w.card(box, "Центр Управления Сертификатами ГОСТ (ЦУС-ГОСТ)", "", false)
	w.width(card, 500, -1)
	w.styleClass(w.note(card, "Версия "+w.version), "section-title")
	w.note(card, "Автор — Кислов Роман Сергеевич")
	w.note(card, "Дизайн и иконка — Кислова Алиса Романовна")
	w.note(card, "Вдохновение — Кислова Алиса Романовна")
	w.note(card, "Код логики интерфейса — Кислов Ефим Романович")
	w.meta("Лицензия Apache 2.0", card)
	w.show(d)
	w.dialogRun(d)
}

func (w *window) createCA() {
	d, box := w.form("Создать сертификат УЦ", "Создать")
	w.note(box, "Для прямого выпуска конечных сертификатов. Для схемы ROOT → ISSUE выберите «Автономный корень…».")
	name := w.input(box, "Общее имя УЦ (CN)", "")
	algorithm := w.algorithm(box, pki.ECDSA)
	days := w.input(box, "Срок действия, дней", "90")
	crlURL := w.input(box, "Адрес публикации CRL (необязательно)", "")
	w.placeholder(crlURL, "https://pki.example.test/edi.crl")
	w.note(box, "Адрес войдёт в новые сертификаты. Каталог автопубликации можно настроить после создания УЦ.")
	w.runForm(d, box, func() error {
		n, err := daysValue(w.entryText(days))
		if err != nil {
			return err
		}
		if err := w.space.Create(w.entryText(name), n, w.entryText(crlURL), w.selectedAlgorithm(algorithm)); err != nil {
			return err
		}
		w.syncAuthorityChoice()
		w.activateAuthority()
		w.setStatus("УЦ и начальный CRL созданы.")
		return nil
	})
}

func (w *window) newRequest(preset pki.Preset) {
	d, box := w.form("Новый запрос PKCS#10", "Создать и сохранить ZIP…")
	if preset.Name != "" {
		w.field(box, "Пресет", w.text(preset.Name))
	}
	name := w.input(box, "Общее имя (CN)", "")
	algorithm := w.algorithm(box, preset.Algorithm)
	eku, cleanup := w.ekuForm(box, pki.DefaultEKU(preset.Profile, preset.ExtendedKeyUsages), preset.SAN)
	defer cleanup()
	w.note(box, "ZIP содержит закрытый ключ PKCS#8 и запрос в PEM и DER. Сохраните ZIP в защищённом месте. Приложение хранит только запрос.")
	created := false
	w.runForm(d, box, func() error {
		req, key, err := pki.GenerateRequestWithEKU(w.entryText(name), eku.names(), w.selectedAlgorithm(algorithm), eku.usages())
		if err != nil {
			return err
		}
		req.PresetName, req.ValidityDays = preset.Name, preset.Days
		bundle, err := pki.RequestBundle(req, key)
		if err != nil {
			return err
		}
		file := w.chooseFile(d, true, "Сохранить ключ и запрос", "pkcs10.zip")
		if file == "" {
			return errors.New("выберите файл для сохранения комплекта")
		}
		if err := pki.Save(file, bundle); err != nil {
			return err
		}
		if err := w.store.AddRequest(req); err != nil {
			return fmt.Errorf("ZIP сохранён, но журнал не обновлён. Импортируйте CSR из ZIP: %w", err)
		}
		created = true
		w.setStatus("Ключ и PKCS#10 сохранены в " + filepath.Base(file) + ".")
		return nil
	})
	if !created {
		return
	}
	w.comboSet(w.reqFilter, 0)
	w.showPage(pageRequests)
	w.selectEntry(w.reqList, 0)
}

func (w *window) importRequest() {
	path := w.chooseFile(w.win, false, "Импортировать запрос PKCS#10", "")
	if path == "" {
		return
	}
	req, err := pki.RequestFile(path)
	if err == nil {
		err = w.store.AddRequest(req)
	}
	if err != nil {
		w.showError(err)
		return
	}
	w.comboSet(w.reqFilter, 0)
	w.refresh()
	w.selectRequest(req)
	w.setStatus("Подпись PKCS#10 проверена. Запрос добавлен в журнал.")
}

func (w *window) selectRequest(req pki.Request) {
	for i, item := range w.requests {
		if item.ID == req.ID {
			w.selectEntry(w.reqList, i)
			return
		}
	}
}

func (w *window) signRequest() {
	if req, ok := w.request(); ok {
		profile := req.Profile
		if profile == "" {
			profile = pki.Client
			if req.SAN.String() != "" {
				profile = pki.Server
			}
		}
		var localUsages []string
		if req.LocallyGenerated {
			localUsages = req.ExtendedKeyUsages
		}
		w.issue(req, "", req.SAN.String(), pki.DefaultEKU(profile, localUsages))
	}
}

func (w *window) reissue() {
	cert, ok := w.certificate()
	if !ok {
		return
	}
	if req, found := w.store.RequestFor(cert); found {
		w.issue(req, cert.Serial, cert.SAN.String(), pki.DefaultEKU(cert.Profile, cert.ExtendedKeyUsages))
		return
	}
	w.showError(errors.New("импортируйте соответствующий CSR перед перевыпуском"))
}

func daysValue(value string) (int, error) {
	days, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return 0, errors.New("укажите срок целым числом дней")
	}
	return days, nil
}

func (w *window) issue(req pki.Request, previous, names string, defaultUsages []string) {
	title := "Подписать запрос"
	action := "Выпустить"
	if previous != "" {
		title, action = "Перевыпустить сертификат", "Перевыпустить"
	}
	d, box := w.form(title, action)
	w.note(box, req.Subject)
	if previous != "" {
		w.note(box, "Будет использован тот же открытый ключ. Для смены ключа создайте новый CSR. Предыдущий сертификат можно отозвать отдельно.")
	}
	eku, cleanup := w.ekuForm(box, defaultUsages, names)
	defer cleanup()
	cap := int(time.Until(w.store.Authority().NotAfter).Hours() / 24)
	initial := req.ValidityDays
	if initial == 0 {
		initial = 30
	}
	days := w.input(box, "Срок действия, дней", strconv.Itoa(max(1, min(initial, cap))))
	defer w.issuePresets(box, eku, days, req)()
	var issued bool
	w.runForm(d, box, func() error {
		n, err := daysValue(w.entryText(days))
		if err != nil {
			return err
		}
		cert, err := w.store.IssueWithEKU(req, eku.names(), n, previous, eku.usages())
		if err != nil {
			return err
		}
		w.setStatus("Выпущен сертификат № " + cert.Serial + ".")
		issued = true
		return nil
	})
	if issued {
		w.entrySet(w.certSearch, "")
		w.comboSet(w.certFilter, 0)
		w.showPage(pageCertificates)
		w.selectEntry(w.certList, 0)
	}
}

func (w *window) revoke() {
	cert, ok := w.certificate()
	if !ok {
		return
	}
	d, box := w.form("Отозвать сертификат", "Отозвать")
	w.note(box, journalName(cert)+"\nСерийный номер: "+cert.Serial)
	w.note(box, "Отзыв необратим. Запись об отзыве войдёт в подписанный CRL.")
	reason := w.choice([]string{"Не указана", "Компрометация ключа", "Смена принадлежности", "Заменён", "Прекращение использования"}, 0)
	w.field(box, "Причина отзыва", reason)
	w.runForm(d, box, func() error {
		reasons := []pki.Reason{pki.Unspecified, pki.KeyCompromise, pki.AffiliationChanged, pki.Superseded, pki.CessationOfOperation}
		if err := w.store.Revoke(cert.Serial, reasons[w.comboGet(reason)]); err != nil {
			return err
		}
		w.setStatus("Сертификат отозван, выпущен новый CRL.")
		return nil
	})
}

func (w *window) refreshCRL() {
	if err := w.store.RefreshCRL(); err != nil {
		w.showError(err)
		return
	}
	w.refresh()
	w.setStatus("Выпущен новый CRL.")
}

type exportFormat struct {
	file string
	data []byte
}

func (w *window) export(title string, pem, der exportFormat) {
	d, box := w.form(title, "Сохранить…")
	format := w.choice([]string{"PEM · " + pem.file, "DER · " + der.file}, 0)
	w.field(box, "Формат", format)
	w.runForm(d, box, func() error {
		item := pem
		if w.comboGet(format) == 1 {
			item = der
		}
		file := w.chooseFile(d, true, title, item.file)
		if file == "" {
			return nil
		}
		if err := pki.Save(file, item.data); err != nil {
			return err
		}
		w.setStatus("Сохранён файл " + filepath.Base(file) + ".")
		return nil
	})
}

func (w *window) exportRequest() {
	if req, ok := w.request(); ok {
		w.export("Экспорт PKCS#10", exportFormat{"tls.csr.pem", pki.RequestPEM(req)}, exportFormat{"tls.csr.der", req.DER})
	}
}

func (w *window) exportCertificate() {
	if cert, ok := w.certificate(); ok {
		parsed, err := x509.ParseCertificate(cert.DER)
		if err != nil {
			w.showError(err)
			return
		}
		w.exportPublic(w.win, parsed, "tls", nil, false)
	}
}

func (w *window) exportCA() {
	der := w.store.Authority().CertificateDER
	w.export("Экспорт цепочки УЦ", exportFormat{"ca-chain.pem", w.store.ChainPEM()}, exportFormat{"ca-root.cer", der})
}

func (w *window) exportCRL() {
	der := w.store.Authority().CRL
	w.export("Экспорт CRL", exportFormat{"ca.crl.pem", pki.CRLPEM(der)}, exportFormat{"ca.crl", der})
}
