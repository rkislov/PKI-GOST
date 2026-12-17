package desktop

import "fmt"

var perPage = []int{5, 10, 25, 50}

type pager struct {
	start, limit, total       int
	prev, next, caption, size widget
	redraw                    func()
}

func (w *window) navigation(parent widget) *pager {
	p := &pager{limit: 10}
	bar := w.box(0, 8)
	w.styleClass(bar, "pagination")
	w.pack(parent, bar, 0, 0, 0)
	move := func(step int) { p.start += step * p.limit; p.redraw() }
	p.prev = w.action(bar, "‹  Назад", func() { move(-1) })
	p.caption = w.label("")
	w.pack(bar, p.caption, 1, 1, 0)
	p.next = w.action(bar, "Вперёд  ›", func() { move(1) })
	p.size = w.choice([]string{"По 5", "По 10", "По 25", "По 50"}, 1)
	w.pack(bar, p.size, 0, 0, 0)
	w.on(p.size, "changed", func() {
		i := int(w.comboGet(p.size))
		if i >= 0 && i < len(perPage) {
			p.limit = perPage[i]
			p.redraw()
		}
	})
	return p
}

func (w *window) bounds(p *pager, total int) (int, int) {
	p.total = total
	p.start = max(0, min(p.start, total-1)) / p.limit * p.limit
	end := min(total, p.start+p.limit)
	label := "Нет записей"
	if total > 0 {
		label = fmt.Sprintf("%d–%d из %d    ·    Страница %d из %d", p.start+1, end, total, p.start/p.limit+1, (total+p.limit-1)/p.limit)
	}
	w.labelText(p.caption, label)
	w.sensitive(p.prev, bool32(p.start > 0))
	w.sensitive(p.next, bool32(end < total))
	return p.start, end
}

type listEntry struct{ summary, details, hint, status, tone string }
type journal struct {
	*pager
	rows   []listEntry
	empty  string
	scroll widget
}

func (w *window) listItem(list widget, summary, details, hint, status, tone string) {
	j := w.journals[list]
	j.rows = append(j.rows, listEntry{summary, details, hint, status, tone})
}

func (w *window) drawPage(list widget) {
	j := w.journals[list]
	w.removeRows(list)
	first, end := w.bounds(j.pager, len(j.rows))
	for _, r := range j.rows[first:end] {
		w.renderItem(list, r.summary, r.details, r.hint, r.status, r.tone)
	}
	if len(j.rows) == 0 {
		w.renderEmpty(list, j.empty)
	}
	w.show(list)
	w.adjustmentSet(w.scrollAdjustment(j.scroll), 0)
	if list == w.imported.list {
		w.updateImportedButtons()
	} else if list == w.presetList {
		w.updatePresetButtons()
	} else {
		w.updateButtons()
	}
}

func (w *window) selectEntry(list widget, i int) {
	j := w.journals[list]
	if i < 0 || i >= len(j.rows) {
		return
	}
	if i < j.start || i >= j.start+j.limit {
		j.start = i
		w.drawPage(list)
	}
	w.selectRow(list, w.listRow(list, int32(i-j.start)))
}

func (w *window) resetJournal(list widget) {
	w.journals[list].start = 0
	w.removeRows(list)
	if list == w.presetList {
		w.refreshPresets()
	} else {
		w.refresh()
	}
}

func pageLabels(total int) []string {
	var labels []string
	for i := 0; i < total; i += 10 {
		labels = append(labels, fmt.Sprintf("%d–%d из %d", i+1, min(i+10, total), total))
	}
	return labels
}

// Long dialog choices use a range selector. Convert the selected local
// position to an absolute index before exporting or applying a profile.
func (w *window) pagedChoice(box widget, labels []string, initial int32) (widget, func() int, func()) {
	start := int(initial) / 10 * 10
	choice := w.choice(labels[start:min(start+10, len(labels))], initial%10)
	index := func() int {
		i := int(w.comboGet(choice))
		if i < 0 {
			return -1
		}
		return start + i
	}
	if len(labels) <= 10 {
		return choice, index, func() {}
	}
	ranges := w.choice(pageLabels(len(labels)), initial/10)
	w.field(box, "Страница", ranges)
	w.watchForm(ranges, "changed", func() {
		i := int(w.comboGet(ranges))
		if i < 0 {
			return
		}
		start = i * 10
		w.comboClear(choice)
		for _, s := range labels[start:min(start+10, len(labels))] {
			w.comboAppend(choice, s)
		}
		w.comboSet(choice, 0)
	})
	return choice, index, func() { delete(w.formChanges, ranges) }
}

// Always keep the active CA visible while browsing another range. Browsing
// a range alone must never change which CA will sign a request.
func (w *window) authorityRange() {
	refs := w.space.Authorities()
	first := max(0, int(w.comboGet(w.authorityPage))) * 10
	first = min(first, len(refs))
	end := min(first+10, len(refs))
	w.authorityRefs = append(w.authorityRefs[:0], refs[first:end]...)
	names := map[string]int{}
	for i, ref := range refs {
		names[ref.CN]++
		if (i < first || i >= end) && ref.ID == w.space.ActiveID() {
			w.authorityRefs = append(w.authorityRefs, ref)
		}
	}
	w.syncingAuthority = true
	defer func() { w.syncingAuthority = false }()
	w.comboClear(w.authorityChoice)
	for i, ref := range w.authorityRefs {
		title := []rune(ref.CN)
		if len(title) > 22 {
			title = append(title[:21], '…')
		}
		label := string(title)
		if names[ref.CN] > 1 {
			label += " · " + ref.ID[max(0, len(ref.ID)-4):]
		}
		if i >= end-first {
			label = "✓ " + label
		}
		w.comboAppend(w.authorityChoice, label)
		if ref.ID == w.space.ActiveID() {
			w.comboSet(w.authorityChoice, int32(i))
			w.tooltip(w.authorityChoice, ref.CN)
		}
	}
}
