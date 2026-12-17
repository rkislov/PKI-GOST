package desktop

import (
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/rkislov/PKI-GOST/internal/pki"
)

func (w *window) openCertificateFile() {
	path := w.chooseFile(w.win, false, "Открыть сертификат или контейнер PKCS#12", "")
	if path == "" {
		return
	}
	certs, err := pki.ReadCertificateFile(path)
	isPFX := errors.Is(err, pki.ErrPKCS12File)
	if err != nil && !isPFX {
		w.showError(err)
		return
	}

	dialog, box := w.details("Просмотр файла сертификатов")
	defer w.destroy(dialog)
	w.size(dialog, 760, 670)
	add := w.dialogButton(dialog, "Добавить в журнал", 1)
	w.styleClass(add, "suggested-action")
	w.sensitive(add, 0)

	var bundle *pki.PFX
	defer func() {
		if bundle != nil {
			bundle.Close()
		}
	}()
	showPreview := func(certs []*x509.Certificate) {
		preview := w.addCertificateFilePreview(dialog, box, certs, bundle, filepath.Base(path))
		defer preview.cleanup()
		w.sensitive(add, 1)
		w.dialogDefault(dialog, accept)
		w.show(box)
		for w.dialogRun(dialog) == 1 {
			imported, err := w.store.ImportCertificateBundle(preview.selected().Raw, certs)
			if err != nil {
				w.labelText(preview.feedback, err.Error())
				continue
			}
			w.showImportedCertificate(imported)
			break
		}
	}

	if !isPFX {
		w.show(dialog)
		showPreview(certs)
		return
	}

	unlockCard := w.card(box, "Контейнер PKCS#12", "", false)
	w.detail(unlockCard, "Файл", filepath.Base(path))
	password := w.pfxPassword(unlockCard, "Пароль контейнера")
	message := w.note(unlockCard, "")
	w.styleClass(message, "error-text")
	unlock := w.dialogButton(dialog, "Открыть контейнер", 2)
	w.styleClass(unlock, "suggested-action")
	w.dialogDefault(dialog, 2)
	w.entryActivatesDefault(password, 1)
	w.show(dialog)
	for w.dialogRun(dialog) == 2 {
		bundle, err = w.readPFX(path, password)
		if err != nil {
			w.labelText(message, err.Error())
			continue
		}
		parsed, parseErr := bundle.ParseCertificates()
		if parseErr != nil {
			w.labelText(message, parseErr.Error())
			bundle.Close()
			bundle = nil
			continue
		}
		w.destroy(unlock)
		w.destroy(unlockCard)
		showPreview(parsed)
		return
	}
}

type certificateFilePreview struct {
	chain, feedback widget
	key             widget
	selected        func() *x509.Certificate
	cleanup         func()
}

func (w *window) addCertificateFilePreview(dialog, box widget, certs []*x509.Certificate, bundle *pki.PFX, filename string) certificateFilePreview {
	var view certificateFilePreview
	index := 0
	view.selected = func() *x509.Certificate { return certs[index] }
	header := w.box(0, 12)
	w.pack(box, header, 0, 0, 0)
	file := w.text(filename)
	w.ellipsize(file, 2)
	w.tooltip(file, filename)
	w.styleClass(file, "section-title")
	w.pack(header, file, 1, 1, 0)
	pathButton := w.button("Цепочка…")
	w.pack(header, pathButton, 0, 0, 0)
	w.watchForm(pathButton, "clicked", func() { w.showChain(dialog, view.selected(), certs, bundle) })
	caExport := w.button("Экспорт УЦ…")
	if bundle != nil {
		w.buttonSet(caExport, "Извлечь УЦ из PFX…")
	}
	w.pack(header, caExport, 0, 0, 0)
	var buttons []widget
	var position func() int
	release := func() {}
	view.cleanup = func() {
		release()
		delete(w.formChanges, pathButton)
		delete(w.formChanges, caExport)
		delete(w.formChanges, view.chain)
		for _, b := range buttons {
			delete(w.formChanges, b)
		}
	}
	w.watchForm(caExport, "clicked", func() {
		ca := view.selected()
		if !ca.IsCA {
			var err error
			ca, err = pki.ExportCA(append([]*x509.Certificate{ca}, certs...))
			if err != nil {
				w.labelText(view.feedback, err.Error())
				return
			}
		}
		w.exportPublic(dialog, ca, "ca", bundle, true)
	})

	if len(certs) > 1 {
		items := make([]string, len(certs))
		for i, cert := range certs {
			role := "Сертификат"
			if cert.IsCA {
				role = "УЦ"
			}
			items[i] = fmt.Sprintf("%d. %s · %s", i+1, role, certificateDisplayName(cert))
		}
		if bundle != nil && bundle.HasKey() {
			items[0] = "С закрытым ключом · " + certificateDisplayName(certs[0])
		}
		view.chain, position, release = w.pagedChoice(box, items, 0)
		w.field(box, fmt.Sprintf("Сертификаты в файле · %d", len(certs)), view.chain)
	}

	content := w.certificateScroll(dialog, box)
	feedback := w.meta("", box)
	view.feedback = feedback
	w.selectable(feedback, 1)
	actions := w.box(0, 8)
	w.pack(box, actions, 0, 0, 0)
	stem := strings.TrimSuffix(filename, filepath.Ext(filename))
	filenameFor := func(ext string) string {
		if index > 0 {
			return fmt.Sprintf("%s-%d%s", stem, index+1, ext)
		}
		return stem + ext
	}
	exportCert := func(format pki.CertificateFormat, ext string) {
		cert := view.selected()
		title := "Сохранить сертификат X.509 · " + string(format)
		if format == pki.PublicKeyPEMFormat {
			title = "Сохранить открытый ключ · PEM"
		}
		path := w.chooseFile(dialog, true, title, filenameFor(ext))
		if path == "" {
			return
		}
		if bundle != nil && bundle.IsSource(path) {
			w.showError(errors.New("выберите другое имя, чтобы сохранить исходный PFX"))
			return
		}
		if err := pki.ExportCertificatePart(path, cert, format, true); err != nil {
			w.showError(err)
			return
		}
		w.labelText(feedback, fmt.Sprintf("Сохранён и проверен · %s · %s", format, filepath.Base(path)))
		w.setStatus("Файл сохранён и проверен.")
	}
	action := func(label string, fn func()) widget {
		b := w.button(label)
		w.pack(actions, b, 0, 0, 0)
		w.watchForm(b, "clicked", fn)
		buttons = append(buttons, b)
		return b
	}
	action("PEM (.crt)…", func() { exportCert(pki.CertificatePEMFormat, ".crt") })
	action("DER (.cer)…", func() { exportCert(pki.CertificateDERFormat, ".cer") })
	pub := action("Открытый ключ…", func() { exportCert(pki.PublicKeyPEMFormat, ".pub.pem") })
	w.tooltip(pub, "Открытый ключ выбранного сертификата в формате PEM (SubjectPublicKeyInfo)")
	var transport widget
	if bundle != nil && bundle.HasKey() {
		view.key = action("Ключи PEM…", func() {
			w.exportPEMKeys(dialog, bundle, stem)
		})
		transport = action("PFX ТК-26…", func() {
			w.exportTK26(dialog, bundle, stem+"-tk26.pfx")
		})
	}
	var card widget
	update := func() {
		if view.chain != 0 {
			if position() < 0 {
				return
			}
			index = position()
		}
		if card != 0 {
			w.destroy(card)
		}
		cert := view.selected()
		card = w.box(1, 12)
		w.pack(content, card, 0, 0, 0)
		w.certificateMetadata(card, cert)
		if cert.IsCA {
			w.buttonSet(pub, "Открытый ключ УЦ…")
		} else {
			w.buttonSet(pub, "Открытый ключ…")
		}
		w.labelText(feedback, "Экспортируется только выбранный сертификат.")
		if len(certs) > 1 {
			w.labelText(feedback, "В журнал попадёт выбранный сертификат. Его издатели сохранятся для проверки цепочки.")
		}
		if view.key != 0 {
			if index == 0 {
				w.labelText(feedback, "Выбран сертификат, соответствующий закрытому ключу.")
			} else {
				w.labelText(feedback, "Выбран сертификат из цепочки. Закрытый ключ относится к первому сертификату.")
			}
			w.sensitive(view.key, bool32(index == 0))
			w.sensitive(transport, bool32(index == 0))
		}
		w.show(card)
	}
	if view.chain != 0 {
		w.watchForm(view.chain, "changed", update)
	}
	update()
	return view
}

func (w *window) certificateMetadata(parent widget, parsed *x509.Certificate) {
	w.subjectCard(parent, parsed)
	box := w.card(parent, "Параметры сертификата", "", false)
	cert := pki.DescribeCertificate(parsed)
	uses := cert.ExtendedKeyUsages
	purpose := ekuSummary(uses)
	if parsed.IsCA {
		purpose = "Удостоверяющий центр"
	} else if purpose == "" {
		purpose = "Назначение TLS не указано"
	}
	w.detail(box, "Назначение", purpose)
	grid := w.box(0, 14)
	w.homogeneous(grid, 1)
	w.pack(box, grid, 0, 0, 0)
	left, right := w.box(1, 8), w.box(1, 8)
	w.pack(grid, left, 1, 1, 0)
	w.pack(grid, right, 1, 1, 0)
	w.detail(left, "Издатель", readableName(parsed.Issuer))
	w.detail(left, "Серийный номер", cert.Serial)
	w.detail(right, "Действителен с", formatDate(cert.NotBefore))
	w.detail(right, "Действителен до", formatDate(cert.NotAfter))
	w.detail(left, "Алгоритм ключа", certificateKeyDescription(parsed, cert.Algorithm))
	if now := time.Now(); now.Before(cert.NotBefore) {
		w.detail(right, "Срок действия", "Ещё не начался")
	} else if !now.Before(cert.NotAfter) {
		w.detail(right, "Срок действия", "Истёк")
	}
	w.detail(box, "Extended Key Usage · OID", strings.Join(uses, ", "))
	var names []string
	if san := cert.SAN.String(); san != "" {
		names = append(names, san)
	}
	for _, email := range parsed.EmailAddresses {
		names = append(names, "email:"+email)
	}
	for _, uri := range parsed.URIs {
		names = append(names, "URI:"+uri.String())
	}
	w.detail(box, "SAN", strings.Join(names, ", "))
	w.detail(box, "Отпечаток SHA-256", fmt.Sprintf("%x", sha256.Sum256(cert.DER)))
}

func certificateKeyDescription(parsed *x509.Certificate, algorithm pki.Algorithm) string {
	if parsed.PublicKeyAlgorithm != x509.UnknownPublicKeyAlgorithm {
		return algorithm.String()
	}
	var info struct{ Algorithm pkix.AlgorithmIdentifier }
	if _, err := asn1.Unmarshal(parsed.RawSubjectPublicKeyInfo, &info); err != nil {
		return ""
	}
	switch oid := info.Algorithm.Algorithm.String(); oid {
	case "1.2.643.7.1.1.1.1":
		return "ГОСТ Р 34.10-2012 · 256 бит"
	case "1.2.643.7.1.1.1.2":
		return "ГОСТ Р 34.10-2012 · 512 бит"
	case "1.2.643.2.2.19":
		return "ГОСТ Р 34.10-2001"
	default:
		return oid
	}
}

// The public-key option contains only the certificate's SubjectPublicKeyInfo.
func (w *window) exportPublic(parent widget, cert *x509.Certificate, base string, source *pki.PFX, preferKey bool) {
	title := "Экспорт сертификата"
	if cert.IsCA {
		title = "Экспорт УЦ"
	}
	dialog, box := w.form(title, "Сохранить…")
	w.transient(dialog, parent)
	w.styleClass(w.note(box, certificateDisplayName(cert)), "section-title")
	w.detail(box, "Серийный номер", cert.SerialNumber.Text(16))
	options := []struct {
		label, suffix string
		format        pki.CertificateFormat
	}{
		{"Сертификат X.509 · PEM (.crt)", ".crt", pki.CertificatePEMFormat},
		{"Сертификат X.509 · DER (.cer)", ".cer", pki.CertificateDERFormat},
		{"Открытый ключ · PEM (.pub.pem)", ".pub.pem", pki.PublicKeyPEMFormat},
	}
	if preferKey {
		options[2].label = "Открытый ключ УЦ · PEM (.pub.pem)"
		options[0], options[1], options[2] = options[2], options[0], options[1]
	}
	var labels []string
	for _, o := range options {
		labels = append(labels, o.label)
	}
	choice := w.choice(labels, 0)
	w.field(box, "Что сохранить", choice)
	w.meta("Закрытый ключ в файл не записывается.", box)
	w.runForm(dialog, box, func() error {
		pos := int(w.comboGet(choice))
		if pos < 0 || pos >= len(options) {
			return errors.New("выберите формат")
		}
		selected := options[pos]
		path := w.chooseFile(dialog, true, title, base+selected.suffix)
		if path == "" {
			return nil
		}
		if source != nil && source.IsSource(path) {
			return errors.New("выберите другое имя, чтобы сохранить исходный PFX")
		}
		if err := pki.ExportCertificatePart(path, cert, selected.format, true); err != nil {
			return err
		}
		w.setStatus("Сохранён и проверен файл " + filepath.Base(path) + ".")
		return nil
	})
}
