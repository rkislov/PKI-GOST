package desktop

import "github.com/rkislov/PKI-GOST/assets"

func (w *window) addBrandIcon(brand widget) {
	loader := w.pixbufLoader()
	defer w.unref(loader)
	loaded := w.pixbufLoaderWrite(loader, &assets.IconPNG[0], uintptr(len(assets.IconPNG)), 0)
	if closed := w.pixbufLoaderClose(loader, 0); loaded == 0 || closed == 0 {
		return
	}
	icon := w.pixbufLoaderPixbuf(loader)
	if icon == 0 {
		return
	}
	w.windowSetIcon(w.win, icon)
	const bilinear = 2 // GDK_INTERP_BILINEAR
	small := w.pixbufScale(icon, 44, 44, bilinear)
	if small != 0 {
		defer w.unref(small)
		w.pack(brand, w.imageFromPixbuf(small), 0, 0, 0)
	}
}
