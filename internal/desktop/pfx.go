package desktop

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"

	"github.com/rkislov/PKI-GOST/internal/pki"
)

func (w *window) pfxPassword(box widget, label string) widget {
	entry := w.input(box, label, "")
	w.entryVisible(entry, 0)
	return entry
}

func (w *window) readPFX(path string, entry widget) (*pki.PFX, error) {
	if path == "" {
		return nil, errors.New("выберите файл PFX или P12")
	}
	password := []byte(w.entryText(entry))
	w.entrySet(entry, "")
	defer clear(password)
	return pki.OpenPFX(path, password)
}

func (w *window) exportTK26(parent widget, bundle *pki.PFX, filename string) {
	d, box := w.form("Экспорт PFX ТК-26 для ViPNet", "Сохранить…")
	w.transient(d, parent)
	password := w.pfxPassword(box, "Пароль нового PFX")
	confirm := w.pfxPassword(box, "Повторите пароль")
	w.runForm(d, box, func() error {
		secret := []byte(w.entryText(password))
		repeated := []byte(w.entryText(confirm))
		defer clear(secret)
		defer clear(repeated)
		if len(secret) == 0 || !bytes.Equal(secret, repeated) {
			return errors.New("введите и повторите пароль нового контейнера")
		}
		path := w.chooseFile(d, true, "Сохранить транспортный PFX", filename)
		if path == "" {
			return nil
		}
		if err := bundle.SaveTK26(path, secret); err != nil {
			return err
		}
		w.setStatus("Транспортный PFX ТК-26 сохранён.")
		return nil
	})
}

func (w *window) exportPEMKeys(parent widget, source *pki.PFX, stem string) {
	d, box := w.form("Экспорт ключей PEM", "Выбрать файл…")
	w.transient(d, parent)
	choice := w.choice([]string{"Открытый и закрытый ключи · два файла", "Только закрытый ключ · PKCS#8"}, 0)
	w.field(box, "Что сохранить", choice)
	w.note(box, "Закрытый ключ PKCS#8 будет записан без пароля. Выберите защищённый каталог и новое имя файла.")
	w.meta("При экспорте пары рядом с файлом .private.pem появится .public.pem. Существующие файлы сохранятся без изменений.", box)
	w.runForm(d, box, func() error {
		path := w.chooseFile(d, true, "Закрытый ключ PKCS#8 без пароля", stem+".private.pem")
		if path == "" {
			return nil
		}
		public := ""
		message := "Закрытый ключ сохранён."
		if w.comboGet(choice) == 0 {
			public = strings.TrimSuffix(strings.TrimSuffix(path, ".pem"), ".private") + ".public.pem"
			message = "Сохранены " + filepath.Base(path) + " и " + filepath.Base(public) + "."
		}
		if err := source.SavePEMKeys(path, public); err != nil {
			return err
		}
		w.setStatus(message)
		return nil
	})
}

func (w *window) importPFXAuthority() {
	d, box := w.form("Импорт подписывающего УЦ из PKCS#12", "Импортировать")
	container := w.fileField(d, box, "Файл PFX / P12")
	password := w.pfxPassword(box, "Пароль контейнера")
	crl := w.fileField(d, box, "Исходный полный CRL (при наличии)")
	defer w.releaseFileFields(container, crl)
	w.runForm(d, box, func() error {
		bundle, err := w.readPFX(container.path, password)
		if err != nil {
			return err
		}
		defer bundle.Close()
		if err := w.space.ImportPFX(bundle, crl.path); err != nil {
			return err
		}
		w.syncAuthorityChoice()
		w.activateAuthority()
		w.setStatus("УЦ импортирован.")
		return nil
	})
}
