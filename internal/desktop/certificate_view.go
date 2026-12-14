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
	w.size(dialog, 700, 560)
	w.detail(box, "Файл", filepath.Base(path))
	add := w.dialogButton(dialog, "Добавить в журнал", 1)
	w.styleClass(add, "suggested-action")
	w.sensitive(add, 0)
	message := w.note(box, "")
	w.styleClass(message, "error-text")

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
			imported, err := w.store.ImportCertificateDER(preview.selected().Raw)
			if err != nil {
				w.labelText(message, err.Error())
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
	password := w.pfxPassword(unlockCard, "Пароль контейнера")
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
		var parsed []*x509.Certificate
		entries := bundle.CertificatesDER()
		for i, der := range entries {
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				w.labelText(message, fmt.Sprintf("Не удалось прочитать сертификат № %d из PKCS#12: %v", i+1, err))
				break
			}
			parsed = append(parsed, cert)
		}
		if len(parsed) != len(entries) {
			bundle.Close()
			bundle = nil
			continue
		}
		w.destroy(unlock)
		w.destroy(unlockCard)
		w.labelText(message, "")
		showPreview(parsed)
		return
	}
}

type certificateFilePreview struct {
	chain    widget
	key      widget
	selected func() *x509.Certificate
	cleanup  func()
}

func (w *window) addCertificateFilePreview(dialog, box widget, certs []*x509.Certificate, bundle *pki.PFX, filename string) certificateFilePreview {
	var view certificateFilePreview
	index := 0
	view.selected = func() *x509.Certificate { return certs[index] }
	view.cleanup = func() {}

	if bundle != nil && bundle.HasKey() {
		w.meta("Закрытый ключ найден. В журнал добавляется открытый сертификат.", box)
	}
	if len(certs) > 1 {
		items := make([]string, len(certs))
		for i, cert := range certs {
			items[i] = fmt.Sprintf("%d. %s", i+1, certificateDisplayName(cert))
		}
		if bundle != nil {
			items[0] = "Основной · " + certificateDisplayName(certs[0])
		}
		view.chain = w.choice(items, 0)
		w.field(box, fmt.Sprintf("Сертификаты в файле · %d", len(certs)), view.chain)
	}

	scroller := w.scroll(0, 0)
	w.scrollPolicy(scroller, 2, 1)
	w.pack(box, scroller, 1, 1, 0)
	content := w.box(1, 10)
	w.add(scroller, content)

	actions := w.box(0, 8)
	w.pack(box, actions, 0, 0, 0)
	stem := strings.TrimSuffix(filename, filepath.Ext(filename))
	filenameFor := func(ext string) string {
		if index > 0 {
			return fmt.Sprintf("%s-%d%s", stem, index+1, ext)
		}
		return stem + ext
	}
	w.action(actions, "Сертификат PEM…", func() {
		w.saveCertificatePart(dialog, "Экспорт сертификата", filenameFor(".pem"), pki.CertificatePEM(view.selected().Raw))
	})
	w.action(actions, "Сертификат DER…", func() {
		w.saveCertificatePart(dialog, "Экспорт сертификата", filenameFor(".cer"), view.selected().Raw)
	})
	var transport widget
	if bundle != nil && bundle.HasKey() {
		view.key = w.action(actions, "Ключ PKCS#8…", func() {
			key := bundle.PrivateKeyPEM()
			defer clear(key)
			w.saveCertificatePart(dialog, "Экспорт незашифрованного ключа", stem+".key", key)
		})
		transport = w.action(actions, "PFX ТК-26…", func() {
			w.exportTK26(dialog, bundle, stem+"-tk26.pfx")
		})
	}
	var card widget
	update := func() {
		if view.chain != 0 {
			index = max(0, int(w.comboGet(view.chain)))
		}
		if card != 0 {
			w.destroy(card)
		}
		cert := view.selected()
		card = w.card(content, certificateDisplayName(cert), "", false)
		w.certificateMetadata(card, cert)
		if view.key != 0 {
			w.sensitive(view.key, bool32(index == 0))
			w.sensitive(transport, bool32(index == 0))
		}
		w.show(card)
	}
	if view.chain != 0 {
		w.watchForm(view.chain, "changed", update)
		view.cleanup = func() { delete(w.formChanges, view.chain) }
	}
	update()
	return view
}

func certificateDisplayName(cert *x509.Certificate) string {
	if name := cert.Subject.CommonName; name != "" {
		return name
	}
	return pki.DescribeCertificate(cert).Subject
}

func (w *window) certificateMetadata(box widget, parsed *x509.Certificate) {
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
	w.detail(left, "Издатель", parsed.Issuer.String())
	w.detail(left, "Серийный номер", cert.Serial)
	w.detail(right, "Действителен с", formatDate(cert.NotBefore))
	w.detail(right, "Действителен до", formatDate(cert.NotAfter))
	w.detail(left, "Алгоритм ключа", certificateKeyDescription(parsed, cert.Algorithm))
	if now := time.Now(); now.Before(cert.NotBefore) {
		w.detail(right, "Срок действия", "Ещё не начался")
	} else if !now.Before(cert.NotAfter) {
		w.detail(right, "Срок действия", "Истёк")
	}
	w.detail(box, "Субъект", cert.Subject)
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
