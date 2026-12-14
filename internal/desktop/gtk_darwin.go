package desktop

import (
	"fmt"
	"os"
	"path/filepath"
)

func gtkLibrary() (string, error) {
	executable, err := os.Executable()
	if err != nil {
		return "", err
	}
	macOS := filepath.Dir(executable)
	contents := filepath.Dir(macOS)
	if filepath.Base(macOS) != "MacOS" || filepath.Base(contents) != "Contents" {
		if path, ok := os.LookupEnv("CUS_GOST_GTK"); ok {
			return path, nil
		}
		return "/opt/homebrew/lib/libgtk-3.0.dylib", nil
	}

	resources := filepath.Join(contents, "Resources")
	for name, value := range map[string]string{
		"GDK_BACKEND":            "quartz",
		"GSETTINGS_SCHEMA_DIR":   filepath.Join(resources, "share", "glib-2.0", "schemas"),
		"GTK_DATA_PREFIX":        resources,
		"GTK_PATH":               filepath.Join(resources, "gtk-modules"),
		"GIO_MODULE_DIR":         filepath.Join(resources, "gio-modules"),
		"GDK_PIXBUF_MODULE_FILE": os.DevNull,
		"XDG_DATA_DIRS":          filepath.Join(resources, "share"),
		"FONTCONFIG_FILE":        filepath.Join(resources, "fonts.conf"),
	} {
		if err := os.Setenv(name, value); err != nil {
			return "", fmt.Errorf("настроить GTK: %w", err)
		}
	}
	return filepath.Join(contents, "Frameworks", "libgtk-3.0.dylib"), nil
}
