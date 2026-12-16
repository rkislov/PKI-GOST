package desktop

import (
	"fmt"
	"strconv"

	"github.com/rkislov/PKI-GOST/internal/pki"
)

var selectableAlgorithms = []pki.Algorithm{pki.GOST, pki.RSA, pki.ECDSA, pki.GOST512}

type presetEntry struct {
	pki.Preset
	custom bool
}

func (w *window) algorithm(box widget, selected pki.Algorithm) widget {
	index := int32(0)
	for i, value := range selectableAlgorithms {
		if value == selected {
			index = int32(i)
		}
	}
	choice := w.choice([]string{"ГОСТ Р 34.10-2012 · 256 бит", "RSA · 2048 бит", "ECDSA · P-256", "ГОСТ Р 34.10-2012 · 512 бит"}, index)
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
	} else if a == "" {
		a = pki.GOST
	}
	return pki.Preset{Algorithm: a, Profile: profile, Days: 30}
}

func (w *window) addProfilesPage() {
	page, _ := w.page(pageProfiles, "Пресеты выпуска")
	bar := w.box(0, 8)
	w.pack(page, bar, 0, 0, 0)
	w.presetFilter = w.choice([]string{"Все пресеты", "Готовые пресеты", "Мои пресеты"}, 0)
	w.pack(bar, w.presetFilter, 0, 0, 0)
	w.actions.presetRequest = w.action(bar, "Создать CSR…", func() {
		if item, ok := w.selectedPreset(); ok {
			w.newRequest(item.Preset)
		}
	})
	w.styleClass(w.actions.presetRequest, "suggested-action")
	w.action(bar, "Новый пресет…", func() { w.editPreset(w.defaultPreset(pki.Server), "") })
	w.actions.presetEdit = w.action(bar, "Изменить…", func() {
		if item, ok := w.selectedPreset(); ok && item.custom {
			w.editPreset(item.Preset, item.Name)
		}
	})
	w.actions.presetDelete = w.action(bar, "Удалить…", w.deletePreset)
	w.presetList = w.makeList(page)
	w.on(w.presetFilter, "changed", func() { w.resetJournal(w.presetList) })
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
	if !ok || !item.custom {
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

func (w *window) selectedPreset() (presetEntry, bool) {
	if i := w.selection(w.presetList); i >= 0 && i < len(w.presetEntries) {
		return w.presetEntries[i], true
	}
	return presetEntry{}, false
}

func (w *window) updatePresetButtons() {
	item, ok := w.selectedPreset()
	w.sensitive(w.actions.presetRequest, bool32(ok))
	w.sensitive(w.actions.presetEdit, bool32(ok && item.custom))
	w.sensitive(w.actions.presetDelete, bool32(ok && item.custom))
}

func (w *window) refreshPresets() {
	w.clearList(w.presetList)
	w.presetEntries = w.presetEntries[:0]
	filter := w.comboGet(w.presetFilter)
	if filter != 2 {
		for _, p := range pki.ServicePresets() {
			w.presetEntries = append(w.presetEntries, presetEntry{Preset: p})
		}
	}
	if filter != 1 {
		for _, p := range w.space.Presets() {
			w.presetEntries = append(w.presetEntries, presetEntry{Preset: p, custom: true})
		}
	}
	for _, p := range w.presetEntries {
		usages := pki.DefaultEKU(p.Profile, p.ExtendedKeyUsages)
		info := fmt.Sprintf("%s · %d дн. · %s", p.Algorithm, p.Days, ekuSummary(usages))
		if p.SAN != "" {
			info += " · " + p.SAN
		}
		source := "Готовый"
		if p.custom {
			source = "Мой пресет"
		}
		w.listItem(w.presetList, p.Name, info, info, source, "neutral")
	}
	if len(w.presetEntries) == 0 {
		w.journals[w.presetList].empty = "Сохранённых пресетов пока нет."
	}
	w.drawPage(w.presetList)
	w.updatePresetButtons()
}

func (w *window) issuePresets(box widget, eku *ekuFields, days widget, request pki.Request) func() {
	var presets []pki.Preset
	titles := []string{"Настроить вручную"}
	for _, preset := range append(pki.ServicePresets(), w.space.Presets()...) {
		if preset.Algorithm == request.Algorithm ||
			(request.Algorithm == "" && preset.Algorithm == pki.GOST) {
			presets = append(presets, preset)
			titles = append(titles, preset.Name)
		}
	}
	if len(presets) == 0 {
		return func() {}
	}
	choice, position, release := w.pagedChoice(box, titles, 0)
	w.field(box, "Применить пресет", choice)
	w.watchForm(choice, "changed", func() {
		i := position() - 1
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
	return func() { release(); delete(w.formChanges, choice) }
}
