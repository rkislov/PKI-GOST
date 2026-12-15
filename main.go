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

var version = "0.6.1-dev"
var reportDesktopError = func(error) {}

func main() {
	dir := flag.String("data-dir", "", "каталог рабочей области УЦ")
	showVersion := flag.Bool("version", false, "вывести версию")
	exportCert := flag.Bool("export-cert", false, "извлечь основной сертификат из PFX в PEM без закрытого ключа")
	exportTK26 := flag.Bool("export-tk26", false, "преобразовать входной PFX в транспортный PFX ТК-26")
	flag.Parse()
	if *showVersion {
		fmt.Println("cus-gost", version)
		return
	}
	var err error
	if *exportTK26 && *exportCert {
		fmt.Fprintln(os.Stderr, "Выберите один формат экспорта")
		os.Exit(2)
	}
	if *exportTK26 || *exportCert {
		err = runPFXExport(flag.Args(), *exportCert)
	} else {
		err = run(*dir)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "cus-gost:", err)
		if !*exportTK26 && !*exportCert {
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
	return desktop.Run(store)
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
