package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/rkislov/PKI-GOST/internal/desktop"
	"github.com/rkislov/PKI-GOST/internal/pki"
)

var version = "0.7.3"
var reportDesktopError = func(error) {}

func main() {
	dir := flag.String("data-dir", "", "каталог рабочей области УЦ")
	showVersion := flag.Bool("version", false, "вывести версию")
	exports := map[string]*bool{
		"export-cert":        flag.Bool("export-cert", false, "основной сертификат в PEM"),
		"export-cert-der":    flag.Bool("export-cert-der", false, "основной сертификат в DER"),
		"export-public-key":  flag.Bool("export-public-key", false, "открытый ключ основного сертификата в PEM"),
		"export-ca":          flag.Bool("export-ca", false, "сертификат УЦ в PEM"),
		"export-ca-key":      flag.Bool("export-ca-key", false, "открытый ключ УЦ в PEM"),
		"export-key-pair":    flag.Bool("export-key-pair", false, "два файла PEM из PFX по префиксу, закрытый ключ без пароля"),
		"export-private-key": flag.Bool("export-private-key", false, "закрытый ключ из PFX в PKCS#8 PEM без пароля"),
		"export-tk26":        flag.Bool("export-tk26", false, "преобразовать входной PFX в транспортный PFX ТК-26"),
	}
	flag.Parse()
	if *showVersion {
		fmt.Println("cus-gost", version)
		return
	}
	var err error
	mode := ""
	for name, enabled := range exports {
		if !*enabled {
			continue
		}
		if mode != "" {
			fmt.Fprintln(os.Stderr, "Выберите один формат экспорта")
			os.Exit(2)
		}
		mode = name
	}
	if mode != "" {
		err = runPFXExport(flag.Args(), mode)
	} else {
		err = run(*dir)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "cus-gost:", err)
		if mode == "" {
			reportDesktopError(err)
		}
		os.Exit(1)
	}
}

func run(dir string) error {
	if dir == "" {
		var err error
		dir, err = defaultWorkspace()
		if err != nil {
			return err
		}
	}
	store, err := pki.OpenWorkspace(dir)
	if err != nil {
		return err
	}
	defer store.Close()
	return desktop.Run(store, version)
}

func defaultWorkspace() (string, error) {
	if runtime.GOOS == "windows" {
		base, err := os.UserCacheDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(base, "ЦУС-ГОСТ", "Workspace"), nil
	}
	if base := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(base) {
		return workspacePath(filepath.Join(base, "cus-gost"), filepath.Join(base, "edi-ca")), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	local := filepath.Join(home, ".local", "share")
	dir := filepath.Join(local, "cus-gost")
	if runtime.GOOS == "darwin" {
		dir = filepath.Join(home, "Library", "Application Support", "ЦУС-ГОСТ")
	}
	return workspacePath(dir, filepath.Join(local, "edi-ca")), nil
}

func workspacePath(current, existing string) string {
	if _, err := os.Lstat(current); os.IsNotExist(err) {
		if _, err := os.Lstat(existing); !os.IsNotExist(err) {
			return existing
		}
	}
	return current
}
