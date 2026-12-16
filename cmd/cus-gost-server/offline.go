package main

import (
	"errors"
	"flag"
	"fmt"

	"github.com/rkislov/PKI-GOST/internal/pki"
)

func offline(command string, args []string) error {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	dir := flags.String("data-dir", "", "dedicated private offline root directory")
	var operation func(*pki.Store) error
	switch command {
	case "root-init":
		name := flags.String("name", "", "root CA common name")
		algorithm := flags.String("algorithm", "rsa", "rsa, ecdsa, gost-256 or gost-512")
		days := flags.Int("days", 3650, "root certificate lifetime in days")
		crlDays := flags.Int("crl-days", 90, "root CRL lifetime in days")
		crlURL := flags.String("crl-url", "", "public root CRL URL")
		operation = func(store *pki.Store) error {
			return store.InitOfflineRoot(*name, pki.Algorithm(*algorithm), *days, *crlDays, *crlURL)
		}
	case "root-sign":
		path := flags.String("csr", "", "issuing CA CSR")
		out := flags.String("out", "", "destination PEM chain")
		days := flags.Int("days", 730, "issuing CA certificate lifetime in days")
		operation = func(store *pki.Store) error {
			if *path == "" || *out == "" {
				return errors.New("требуются --csr и --out")
			}
			req, err := pki.RequestFile(*path)
			if err != nil {
				return err
			}
			cert, err := store.IssueIntermediate(req, *days)
			if err != nil {
				return err
			}
			if err := pki.Save(*out, append(pki.CertificatePEM(cert.DER), store.ChainPEM()...)); err != nil {
				return err
			}
			fmt.Println(cert.Serial)
			return nil
		}
	case "root-publish":
		out := flags.String("out", "", "existing separate public output directory")
		operation = func(store *pki.Store) error {
			if *out == "" {
				return errors.New("требуется --out")
			}
			if err := store.SetPublicationDir(*out); err != nil {
				return err
			}
			path, err := store.PublicationStatus()
			if err == nil {
				fmt.Println(path)
			}
			return err
		}
	case "root-crl":
		operation = (*pki.Store).RefreshCRL
	case "root-revoke":
		serial := flags.String("serial", "", "serial number in hexadecimal")
		reason := flags.Int("reason", 0, "0, 1, 2, 3, 4 or 5")
		operation = func(store *pki.Store) error {
			return store.Revoke(*serial, pki.Reason(*reason))
		}
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *dir == "" || flags.NArg() != 0 {
		return errors.New("укажите отдельный каталог корня через --data-dir")
	}
	store, err := pki.Open(*dir)
	if err != nil {
		return err
	}
	defer store.Close()
	if command != "root-init" {
		if err := store.RequireOfflineRoot(); err != nil {
			return err
		}
	}
	return operation(store)
}
