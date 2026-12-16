package desktop

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/rkislov/PKI-GOST/internal/pki"
)

func (w *window) rootMenu() {
	d, box := w.form("Автономный корень", "Продолжить…")
	w.note(box, "Операции с ROOT выполняйте на отключённой машине. Закрытое хранилище корня выбирается отдельно от рабочего УЦ.")
	choice := w.choice([]string{"Создать автономный корень", "Подписать CSR УЦ", "Экспортировать корень и CRL", "Выпустить новый CRL корня"}, 0)
	w.field(box, "Действие", choice)
	w.show(d)
	if w.dialogRun(d) != accept {
		w.destroy(d)
		return
	}
	op := w.comboGet(choice)
	w.destroy(d)
	if op == 0 {
		w.initRoot()
		return
	}
	dir := w.choosePath(w.win, 2, "Закрытое хранилище ROOT (содержит state.json)", "Открыть", "")
	if dir == "" {
		return
	}
	if _, err := os.Stat(filepath.Join(dir, "state.json")); err != nil {
		w.showError(errors.New("в каталоге нет state.json автономного корня"))
		return
	}
	s, err := pki.Open(dir)
	if err != nil {
		w.showError(err)
		return
	}
	defer s.Close()
	if err = s.RequireOfflineRoot(); err != nil {
		w.showError(err)
		return
	}
	switch op {
	case 1:
		path := w.chooseFile(w.win, false, "Запрос выпускающего УЦ", "")
		if path == "" {
			return
		}
		req, err := pki.RequestFile(path)
		if err != nil {
			w.showError(err)
			return
		}
		w.signIssuer(s, req)
	case 2:
		folder := w.choosePath(w.win, 2, "Отдельный каталог для открытых файлов", "Выбрать", "")
		if folder == "" {
			return
		}
		if err = s.SetPublicationDir(folder); err != nil {
			w.showError(err)
			return
		}
		path, err := s.PublicationStatus()
		if err != nil {
			w.showError(err)
			return
		}
		w.setStatus("Открытые файлы корня опубликованы в " + path)
	case 3:
		d, box := w.form("Обновить список отзыва", "Выпустить новый CRL")
		w.note(box, "Автономный корень · "+s.Authority().CN+"\nТекущий CRL № "+strconv.FormatInt(s.Authority().CRLNumber, 10))
		w.runForm(d, box, func() error {
			if err := s.RefreshCRL(); err != nil {
				return err
			}
			w.setStatus("CRL корня обновлён. Экспортируйте список и доставьте на оба сервера.")
			return nil
		})
	}
}

func (w *window) initRoot() {
	d, box := w.form("Автономный корень", "Выбрать место и создать…")
	w.note(box, "На отключённой машине выберите родительскую папку. Внутри будет создан новый закрытый каталог offline-root. Не копируйте его на выпускающие серверы.")
	cn := w.input(box, "Имя автономного корня (CN)", "")
	algorithm := w.algorithm(box, pki.RSA)
	days := w.input(box, "Срок корня, дней", "3650")
	crlDays := w.input(box, "Срок CRL, дней", "90")
	url := w.input(box, "Постоянный HTTPS-адрес CRL корня", "")
	w.placeholder(url, "https://dist.example.org/root.crl")
	w.runForm(d, box, func() error {
		lifetime, err := daysValue(w.entryText(days))
		if err != nil {
			return err
		}
		period, err := daysValue(w.entryText(crlDays))
		if err != nil {
			return err
		}
		folder := w.choosePath(d, 2, "Родительская папка для offline-root", "Создать", "")
		if folder == "" {
			return nil
		}
		dir := filepath.Join(folder, "offline-root")
		if err := os.Mkdir(dir, 0700); err != nil {
			return fmt.Errorf("нужен новый каталог offline-root: %w", err)
		}
		s, err := pki.Open(dir)
		if err != nil {
			return err
		}
		if err = s.InitOfflineRoot(w.entryText(cn), w.selectedAlgorithm(algorithm), lifetime, period, w.entryText(url)); err != nil {
			s.Close()
			// Only remove an empty directory we just created. Never remove state.
			if _, e := os.Stat(filepath.Join(dir, "state.json")); os.IsNotExist(e) {
				os.Remove(filepath.Join(dir, ".lock"))
				os.Remove(dir)
			}
			return err
		}
		s.Close()
		w.setStatus("Автономный корень создан в " + dir + ". Используйте «Автономный корень…» для подписи и экспорта.")
		return nil
	})
}

func (w *window) signIssuer(s *pki.Store, req pki.Request) {
	d, box := w.form("Подписать CSR УЦ", "Подписать и сохранить цепочку…")
	root := s.Authority()
	w.note(box, "Автономный корень · "+root.CN+"\nSHA-256 корня · "+fmt.Sprintf("%x", sha256.Sum256(root.CertificateDER)))
	w.note(box, "Запрос · "+req.Subject+" · "+string(req.Algorithm)+"\nSHA-256 запроса (DER) · "+fmt.Sprintf("%x", sha256.Sum256(req.DER)))
	w.note(box, "Сверьте отпечатки по независимому каналу. Сертификат получит право выпуска и отзыва конечных сертификатов (CA, pathLen=0).")
	days := w.input(box, "Срок промежуточного УЦ, дней", "730")
	ack := w.checkButton("Полномочия владельца и отпечатки проверены")
	w.pack(box, ack, 0, 0, 0)
	w.runForm(d, box, func() error {
		if w.toggleGet(ack) == 0 {
			return errors.New("подтвердите проверку запроса")
		}
		n, err := daysValue(w.entryText(days))
		if err != nil {
			return err
		}
		path := w.chooseFile(d, true, "Новый файл цепочки выпускающего УЦ", "issuer-chain.pem")
		if path == "" {
			return nil
		}
		if _, err = os.Lstat(path); !os.IsNotExist(err) {
			return errors.New("укажите новое имя файла цепочки")
		}
		cert, err := s.IssueIntermediate(req, n)
		if err != nil {
			return err
		}
		if err = pki.Save(path, append(pki.CertificatePEM(cert.DER), s.ChainPEM()...)); err != nil {
			return fmt.Errorf("повторите экспорт с тем же CSR: %w", err)
		}
		w.setStatus("Цепочка сохранена · " + cert.CN + " · № " + cert.Serial)
		return nil
	})
}
