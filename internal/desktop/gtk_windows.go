package desktop

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func gtkLookup() (func(string) (uintptr, error), error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	root := filepath.Join(filepath.Dir(exe), "runtime")
	bin := filepath.Join(root, "bin")
	share := filepath.Join(root, "share")
	dllDirectory, err := windows.UTF16PtrFromString(bin)
	if err != nil {
		return nil, err
	}
	if _, err := windows.AddDllDirectory(dllDirectory); err != nil {
		return nil, err
	}
	if err := windows.SetDefaultDllDirectories(windows.LOAD_LIBRARY_SEARCH_SYSTEM32 | windows.LOAD_LIBRARY_SEARCH_USER_DIRS); err != nil {
		return nil, err
	}
	for name, value := range map[string]string{
		"GDK_BACKEND":          "win32",
		"GSETTINGS_SCHEMA_DIR": filepath.Join(share, "glib-2.0", "schemas"),
		"GTK_DATA_PREFIX":      root,
		"GTK_PATH":             filepath.Join(root, "gtk-modules"),
		"GIO_MODULE_DIR":       filepath.Join(root, "gio-modules"),
		"XDG_DATA_DIRS":        share,
	} {
		if err := os.Setenv(name, value); err != nil {
			return nil, err
		}
	}
	names := []string{"libgtk-3-0.dll", "libgdk-3-0.dll", "libgdk_pixbuf-2.0-0.dll", "libgobject-2.0-0.dll", "libglib-2.0-0.dll"}
	var handles []windows.Handle
	for _, name := range names {
		h, err := windows.LoadLibraryEx(filepath.Join(bin, name), 0,
			windows.LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
		if err != nil {
			for _, loaded := range handles {
				windows.FreeLibrary(loaded)
			}
			return nil, fmt.Errorf("загрузить %s: %w", name, err)
		}
		handles = append(handles, h)
	}
	return func(symbol string) (uintptr, error) {
		candidates := []string{symbol}
		switch symbol {
		case "gtk_file_chooser_get_filename":
			candidates = []string{symbol + "_utf8", symbol}
		}
		for _, candidate := range candidates {
			for _, h := range handles {
				if address, err := windows.GetProcAddress(h, candidate); err == nil {
					return address, nil
				}
			}
		}
		return 0, windows.ERROR_PROC_NOT_FOUND
	}, nil
}
