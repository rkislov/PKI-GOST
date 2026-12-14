package desktop

import (
	"fmt"
	"strconv"

	"github.com/rkislov/PKI-GOST/internal/pki"
)

var selectableAlgorithms = []pki.Algorithm{pki.GOST, pki.RSA, pki.ECDSA}

func (w *window) algorithm(box widget, selected pki.Algorithm) widget {
	index := int32(0)
	for i, value := range selectableAlgorithms {
		if value == selected {
			index = int32(i)
		}
	}
	choice := w.choice([]string{"ГОСТ Р 34.10-2012 · 256 бит", "RSA · 2048 бит", "ECDSA · P-256"}, index)
	w.field(box, "Алгоритм ключа", choice)
	return choice
}

func (w *window) selectedAlgorithm(choice widget) pki.Algorithm {
	i := int(w.comboGet(choice))
	if i < 0 || i >= len(selectableAlgorithms) {
		return ""
	}
	return selectableAlgorithms[i]
}

func (w *window) defaultPreset(profile pki.Profile) pki.Preset {
	a := w.store.Authority().Algorithm
	if !w.store.Initialized() || a == pki.Ed25519 {
		a = pki.ECDSA
	} else if a.IsGOST() {
		a = pki.GOST
	}
	return pki.Preset{Algorithm: a, Profile: profile, Days: 30}
}

func (w *window) addProfilesPage() {
	page, header := w.page(pageProfiles, "Пресеты выпуска")
	w.meta("Правила для новых запросов и выпуска сертификатов", header)
	templates := w.box(0, 12)
	w.homogeneous(templates, 1)
	w.pack(page, templates, 0, 0, 0)
	for _, item := range []struct {
		profile      pki.Profile
		title, usage string
	}{
		{pki.Client, "TLS-клиент", "Для клиента mTLS. Поле SAN отсутствует."},
		{pki.Server, "TLS-сервер", "Для сервера TLS. Требуется DNS-имя или IP в SAN."},
	} {
		card := w.card(templates, item.title, "profile-card", true)
		usage := w.note(card, string(item.profile))
		w.styleClass(usage, "profile-tag")
		w.meta(item.usage, card)
		w.action(card, "Новый запрос…", func() { w.newRequest(w.defaultPreset(item.profile)) })
	}
	services := pki.ServicePresets()
	names := make([]string, len(services))
	for i, preset := range services {
		names[i] = preset.Name
	}
	serviceRow := w.box(0, 8)
	w.pack(page, serviceRow, 0, 0, 0)
	w.pack(serviceRow, w.text("Готовые пресеты"), 0, 0, 0)
	serviceChoice := w.choice(names, 0)
	w.pack(serviceRow, serviceChoice, 1, 1, 0)
	w.action(serviceRow, "Новый запрос…", func() {
		if i := int(w.comboGet(serviceChoice)); i >= 0 && i < len(services) {
			w.newRequest(services[i])
		}
	})
	heading := w.text("Мои пресеты")
	w.styleClass(heading, "section-title")
	w.pack(page, heading, 0, 0, 0)
	bar := w.box(0, 8)
	w.pack(page, bar, 0, 0, 0)
	w.styleClass(w.action(bar, "Создать пресет…", func() { w.editPreset(w.defaultPreset(pki.Server), "") }), "suggested-action")
	w.actions.presetEdit = w.action(bar, "Изменить…", func() {
		if item, ok := w.selectedPreset(); ok {
			w.editPreset(item, item.Name)
		}
	})
	w.actions.presetRequest = w.action(bar, "Новый запрос…", func() {
		if item, ok := w.selectedPreset(); ok {
			w.newRequest(item)
		}
	})
	w.actions.presetDelete = w.action(bar, "Удалить…", w.deletePreset)
	w.presetList = w.makeList(page)
	w.onRow(w.presetList, w.updatePresetButtons)
}

func (w *window) editPreset(item pki.Preset, previous string) {
	d, box := w.form("Конструктор пресета", "Сохранить")
	name := w.input(box, "Название", item.Name)
	algorithm := w.algorithm(box, item.Algorithm)
	days := w.input(box, "Срок действия, дней", strconv.Itoa(item.Days))
	eku, cleanup := w.ekuForm(box, pki.DefaultEKU(item.Profile, item.ExtendedKeyUsages), item.SAN)
	defer cleanup()
	w.meta("SAN можно заполнить при создании запроса или выпуске.", box)
	w.runForm(d, box, func() error {
		n, err := daysValue(w.entryText(days))
		if err != nil {
			return err
		}
		if err := w.space.SavePreset(previous, pki.Preset{Name: w.entryText(name), Algorithm: w.selectedAlgorithm(algorithm),
			ExtendedKeyUsages: eku.usages(), Days: n, SAN: eku.names()}); err != nil {
			return err
		}
		w.refreshPresets()
		w.setStatus("Пресет сохранён.")
		return nil
	})
}

func (w *window) deletePreset() {
	item, ok := w.selectedPreset()
	if !ok {
		return
	}
	d, box := w.form("Удалить пресет?", "Удалить")
	w.note(box, item.Name)
	w.runForm(d, box, func() error {
		if err := w.space.DeletePreset(item.Name); err != nil {
			return err
		}
		w.refreshPresets()
		w.setStatus("Пресет удалён.")
		return nil
	})
}

func (w *window) selectedPreset() (pki.Preset, bool) {
	presets := w.space.Presets()
	if i := w.selection(w.presetList); i >= 0 && i < len(presets) {
		return presets[i], true
	}
	return pki.Preset{}, false
}

func (w *window) updatePresetButtons() {
	_, ok := w.selectedPreset()
	for _, button := range []widget{w.actions.presetEdit, w.actions.presetRequest, w.actions.presetDelete} {
		w.sensitive(button, bool32(ok))
	}
}

func (w *window) refreshPresets() {
	w.clearList(w.presetList)
	presets := w.space.Presets()
	for _, p := range presets {
		usages := pki.DefaultEKU(p.Profile, p.ExtendedKeyUsages)
		info := fmt.Sprintf("%s · %d дн. · %s", p.Algorithm, p.Days, ekuSummary(usages))
		if p.SAN != "" {
			info += " · " + p.SAN
		}
		w.listItem(w.presetList, p.Name, info, info, fmt.Sprintf("EKU · %d", len(usages)), "neutral")
	}
	if len(presets) == 0 {
		w.emptyRow(w.presetList, "Сохранённых пресетов пока нет.")
	}
	w.show(w.presetList)
	w.updatePresetButtons()
}

func (w *window) issuePresets(box widget, eku *ekuFields, days widget, request pki.Request) func() {
	var presets []pki.Preset
	titles := []string{"Настроить вручную"}
	for _, preset := range append(pki.ServicePresets(), w.space.Presets()...) {
		if preset.Algorithm == request.Algorithm ||
			(request.Algorithm.IsGOST() && preset.Algorithm.IsGOST()) {
			presets = append(presets, preset)
			titles = append(titles, preset.Name)
		}
	}
	if len(presets) == 0 {
		return func() {}
	}
	choice := w.choice(titles, 0)
	w.field(box, "Применить пресет", choice)
	w.watchForm(choice, "changed", func() {
		i := int(w.comboGet(choice)) - 1
		if i >= 0 && i < len(presets) {
			p := presets[i]
			names := p.SAN
			if names == "" && pki.AllowsSAN(pki.DefaultEKU(p.Profile, p.ExtendedKeyUsages)) {
				names = request.SAN.String()
			}
			eku.set(pki.DefaultEKU(p.Profile, p.ExtendedKeyUsages), names)
			w.entrySet(days, strconv.Itoa(p.Days))
		}
	})
	return func() { delete(w.formChanges, choice) }
}
