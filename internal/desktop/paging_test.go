package desktop

import (
	"fmt"
	"github.com/ebitengine/purego"
	"github.com/rkislov/PKI-GOST/internal/pki"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestGTKPagination(t *testing.T) {
	if os.Getenv("EDI_CA_TEST_GTK") == "" {
		t.Skip("requires a GTK session")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	space, err := pki.OpenWorkspace(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer space.Close()
	store := space.Active()
	if err = store.InitializeWithAlgorithm("Office Issuer A", 90, "", pki.ECDSA); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 23; i++ {
		name := fmt.Sprintf("web-%02d.example.org", i)
		req, _, e := pki.GenerateRequestWithAlgorithm(name, pki.Server, name, pki.ECDSA)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = store.Issue(req, pki.Server, name, 30, ""); e != nil {
			t.Fatal(e)
		}
	}
	g, err := loadGTK()
	if err != nil {
		t.Fatal(err)
	}
	if g.init(0, 0) == 0 {
		t.Fatal("no display")
	}
	w := newWindow(g, space)
	defer w.destroy(w.win)
	w.show(w.win)
	lookup, err := gtkLookup()
	if err != nil {
		t.Fatal(err)
	}
	sym, err := lookup("gtk_button_clicked")
	if err != nil {
		t.Fatal(err)
	}
	var click func(widget)
	purego.RegisterFunc(&click, sym)
	j := w.journals[w.certList]
	w.showPage(pageCertificates)
	click(j.next)
	w.selectRow(w.certList, w.listRow(w.certList, 1))
	c, ok := w.certificate()
	if !ok || c.CN != "web-12.example.org" || j.start != 10 {
		t.Fatal("wrong selection on page two")
	}
	w.refresh()
	if got, ok := w.certificate(); !ok || got.Serial != c.Serial {
		t.Fatal("lost selection after refresh")
	}
	click(j.next)
	if _, ok = w.certificate(); ok || w.isSensitive(j.next) != 0 || w.listRow(w.certList, 3) != 0 {
		t.Fatal("stale selection on last page")
	}
	w.comboSet(j.size, 0)
	w.selectCertificate(c)
	if j.start != 10 || j.limit != 5 || w.listRow(w.certList, 5) != 0 {
		t.Fatal("wrong limit")
	}
	w.entrySet(w.certSearch, "web-03")
	if j.start != 0 || j.total != 1 || w.certificates[0].CN != "web-03.example.org" {
		t.Fatal("filter must precede pagination")
	}
	w.showPage(pageRequests)
	click(w.journals[w.reqList].next)
	w.selectRow(w.reqList, w.listRow(w.reqList, 1))
	if got, ok := w.request(); !ok || got.IssuedSerial != c.Serial {
		t.Fatal("wrong request")
	}
	w.showPage(pageProfiles)
	presets := w.journals[w.presetList]
	w.comboSet(presets.size, 0)
	click(presets.next)
	w.selectRow(w.presetList, w.listRow(w.presetList, 0))
	if p, ok := w.selectedPreset(); !ok || p.Name != w.presetEntries[5].Name {
		t.Fatal("wrong preset")
	}
}
