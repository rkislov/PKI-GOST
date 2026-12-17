package desktop

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/ebitengine/purego"
	"github.com/rkislov/PKI-GOST/internal/pki"
)

func TestGTKWindow(t *testing.T) {
	if os.Getenv("EDI_CA_TEST_GTK") == "" {
		t.Skip("set EDI_CA_TEST_GTK=1 in a graphical session")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	space, err := pki.OpenWorkspace(filepath.Join(t.TempDir(), "authority"))
	if err != nil {
		t.Fatal(err)
	}
	defer space.Close()
	store := space.Active()
	if err := store.Initialize("EDI Test CA", 90, ""); err != nil {
		t.Fatal(err)
	}
	req, _, err := pki.GenerateRequest("nginx.lab.test", pki.Client, "")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := store.Issue(req, pki.Client, "", 30, "")
	if err != nil {
		t.Fatal(err)
	}
	first := space.ActiveID()
	if err := space.Create("TLS Test CA", 90, "", pki.ECDSA); err != nil {
		t.Fatal(err)
	}
	if err := space.Switch(first); err != nil {
		t.Fatal(err)
	}
	if err := space.SavePreset("", pki.Preset{Name: "Custom TLS", Algorithm: pki.ECDSA,
		Profile: pki.Server, Days: 30, SAN: "DNS:api.example.test"}); err != nil {
		t.Fatal(err)
	}
	g, err := loadGTK()
	if err != nil {
		t.Fatal(err)
	}
	if g.init(0, 0) == 0 {
		t.Fatal("GTK could not open display")
	}
	w := newWindow(g, space, "test")
	w.on(w.win, "destroy", g.quit)
	w.show(w.win)
	w.showPage(pageProfiles)
	w.comboSet(w.presetFilter, 1)
	w.selectRow(w.presetList, w.listRow(w.presetList, 0))
	if item, ok := w.selectedPreset(); !ok || item.custom || item.Name != pki.ServicePresets()[0].Name {
		t.Error("the ready list did not select the visible preset")
	}
	if w.isSensitive(w.actions.presetRequest) == 0 || w.isSensitive(w.actions.presetEdit) != 0 || w.isSensitive(w.actions.presetDelete) != 0 {
		t.Error("a ready profile must allow CSR creation and keep editing disabled")
	}
	w.comboSet(w.presetFilter, 2)
	w.selectRow(w.presetList, w.listRow(w.presetList, 0))
	if item, ok := w.selectedPreset(); !ok || !item.custom || item.Name != "Custom TLS" || w.isSensitive(w.actions.presetEdit) == 0 {
		t.Error("the custom list did not select an editable preset")
	}
	w.showPage(pageCertificates)
	w.selectCertificate(cert)
	if selected, ok := w.certificate(); !ok || selected.Serial != cert.Serial {
		t.Error("issued certificate cannot be selected in GUI")
	}
	if w.isSensitive(w.actions.certPath) == 0 {
		t.Fatal("chain action is disabled")
	}
	w.comboSet(w.certFilter, 4)
	if w.isSensitive(w.actions.certPath) != 0 {
		t.Fatal("chain action enabled with no certificate")
	}
	if len(w.certificates) != 0 {
		t.Error("external-certificate filter did not update")
	}
	w.comboSet(w.certFilter, 0)
	if len(w.certificates) != 1 {
		t.Error("resetting the filter did not restore the journal")
	}
	w.entrySet(w.certSearch, "NGINX.LAB.TEST")
	if len(w.certificates) != 1 {
		t.Error("certificate search did not match the hostname")
	}
	w.entrySet(w.certSearch, "unrelated.test")
	if len(w.certificates) != 0 {
		t.Error("certificate search did not exclude a nonmatching certificate")
	}
	w.entrySet(w.certSearch, "")
	if dir := os.Getenv("EDI_CA_TEST_CRYPTOPRO_PFX_DIR"); dir != "" {
		bundle, err := pki.OpenPFX(filepath.Join(dir, "pfx1.pfx"), []byte("12345"))
		if err != nil {
			t.Fatal(err)
		}
		defer bundle.Close()
		var chain []*x509.Certificate
		for _, der := range bundle.CertificatesDER() {
			parsed, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			chain = append(chain, parsed)
		}
		if len(chain) < 2 {
			t.Fatal("expected more than one certificate in the PFX fixture")
		}
		d, box := w.details("PFX")
		preview := w.addCertificateFilePreview(d, box, chain, bundle, "pfx1.pfx")
		if preview.selected() != chain[0] || w.isSensitive(preview.key) == 0 {
			t.Error("the primary certificate must have the PFX key actions")
		}
		w.comboSet(preview.chain, 1)
		if preview.selected() != chain[1] || w.isSensitive(preview.key) != 0 {
			t.Error("a chain certificate must have its own preview and no key export")
		}
		preview.cleanup()
		w.destroy(d)
	}
	w.comboSet(w.authorityChoice, 1)
	if w.store.Authority().CN != "TLS Test CA" || len(w.certificates) != 0 {
		t.Error("switching the active CA did not switch the journal")
	}
	w.comboSet(w.authorityChoice, 0)
	if w.store.Authority().CN != "EDI Test CA" || len(w.certificates) != 1 {
		t.Error("switching back did not restore the journal")
	}
	w.showPage(pageAuthority)
	if w.stackVisible(w.pages) != pageAuthority {
		t.Error("CA management is not reachable")
	}
	dialog, box := w.form("EKU GTK smoke", "Сохранить")
	editor, cleanup := w.ekuForm(box, []string{pki.ClientAuthOID}, "DNS:api.edi.test")
	if editor.names() != "" {
		t.Error("the client-only profile accepted SAN")
	}
	w.toggleSet(editor.checks[0], 1)
	w.entrySet(editor.custom, "1.2.3.4.5.6")
	if !slices.Equal(editor.usages(), []string{pki.ServerAuthOID, pki.ClientAuthOID, "1.2.3.4.5.6"}) ||
		editor.names() != "DNS:api.edi.test" {
		t.Error("the GTK editor did not combine selected uses, custom OID and SAN")
	}
	cleanup()
	w.destroy(dialog)
	g.timeout(120, purego.NewCallback(func(uintptr) uintptr {
		w.destroy(w.win)
		return 0
	}), 0)
	g.main()
}
