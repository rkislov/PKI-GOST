package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"os"

	"github.com/rkislov/PKI-GOST/internal/pki"
	"golang.org/x/term"
)

func runPFXExport(args []string, mode string) error {
	if len(args) != 2 {
		return fmt.Errorf("использование: cus-gost --%s исходный_файл выходной_файл", mode)
	}
	private := mode == "export-key-pair" || mode == "export-private-key"
	path := args[1]
	public := ""
	if mode == "export-key-pair" {
		path = args[1] + ".private.pem"
		public = args[1] + ".public.pem"
	}
	if _, err := os.Lstat(path); err == nil {
		return errors.New("выходной файл уже существует. Выберите новое имя")
	} else if !os.IsNotExist(err) {
		return err
	}
	certs, err := pki.ReadCertificateFile(args[0])
	if err == nil {
		if private || mode == "export-tk26" {
			return errors.New("для этого экспорта нужен исходный PFX с закрытым ключом")
		}
		return exportPublicPart(certs, mode, args[1])
	}
	if !errors.Is(err, pki.ErrPKCS12File) {
		return err
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return errors.New("для ввода паролей запустите команду в терминале")
	}
	if private {
		fmt.Fprintln(os.Stderr, "Внимание! Закрытый ключ PKCS#8 будет записан без пароля. Для отмены нажмите Ctrl+C.")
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
	if private {
		if err := bundle.SavePEMKeys(path, public); err != nil {
			return err
		}
		fmt.Println(path)
		if public != "" {
			fmt.Println(public)
		}
		return nil
	}
	if mode != "export-tk26" {
		certs, err = bundle.ParseCertificates()
		if err != nil {
			return err
		}
		return exportPublicPart(certs, mode, args[1])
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

func exportPublicPart(certs []*x509.Certificate, mode, path string) error {
	if len(certs) == 0 {
		return errors.New("нет сертификатов в файле")
	}
	cert := certs[0]
	if mode == "export-ca" || mode == "export-ca-key" {
		var err error
		cert, err = pki.ExportCA(certs)
		if err != nil {
			return err
		}
	}
	format := pki.CertificatePEMFormat
	switch mode {
	case "export-cert-der":
		format = pki.CertificateDERFormat
	case "export-public-key", "export-ca-key":
		format = pki.PublicKeyPEMFormat
	}
	if err := pki.ExportCertificatePart(path, cert, format, false); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Файл проверен · %s · SHA-256 сертификата %x\n", format, sha256.Sum256(cert.Raw))
	fmt.Println(path)
	return nil
}
