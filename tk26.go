package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	"github.com/rkislov/PKI-GOST/internal/pki"
	"golang.org/x/term"
)

func runPFXExport(args []string, certOnly bool) error {
	if len(args) != 2 {
		if certOnly {
			return errors.New("использование: cus-gost --export-cert client.pfx client.crt")
		}
		return errors.New("использование: cus-gost --export-tk26 исходный.pfx транспортный.pfx")
	}
	if _, err := os.Lstat(args[1]); err == nil {
		return errors.New("выходной файл уже существует. Выберите новое имя")
	} else if !os.IsNotExist(err) {
		return err
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return errors.New("для ввода паролей запустите команду в терминале")
	}
	sourcePassword, err := readTerminalPassword(fd, "Пароль исходного PFX")
	if err != nil {
		return err
	}
	bundle, err := pki.OpenPFX(args[0], sourcePassword)
	clear(sourcePassword)
	if err != nil {
		return err
	}
	defer bundle.Close()
	if certOnly {
		f, err := os.OpenFile(args[1], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		_, writeErr := f.Write(pki.CertificatePEM(bundle.CertificateDER()))
		if err = errors.Join(writeErr, f.Close()); err != nil {
			os.Remove(args[1])
			return err
		}
		fmt.Println(args[1])
		return nil
	}
	password, err := readTerminalPassword(fd, "Пароль нового PFX")
	if err != nil {
		return err
	}
	defer clear(password)
	confirm, err := readTerminalPassword(fd, "Повторите пароль")
	if err != nil {
		return err
	}
	defer clear(confirm)
	if len(password) == 0 || !bytes.Equal(password, confirm) {
		return errors.New("пароли нового PFX должны совпадать и быть непустыми")
	}
	if err := bundle.SaveTK26(args[1], password); err != nil {
		return err
	}
	fmt.Println(args[1])
	return nil
}

func readTerminalPassword(fd int, prompt string) ([]byte, error) {
	fmt.Fprintf(os.Stderr, "%s: ", prompt)
	password, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	return password, err
}
