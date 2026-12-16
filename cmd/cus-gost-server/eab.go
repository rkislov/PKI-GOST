package main

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"
)

// Never put the enrollment secret on stdout, in arguments or in server.json.
func createEAB(args []string) error {
	flags := flag.NewFlagSet("acme-eab", flag.ContinueOnError)
	path := flags.String("out", "", "new private JSON file")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *path == "" || flags.NArg() != 0 {
		return errors.New("укажите новый файл через --out")
	}
	key := make([]byte, 32)
	defer clear(key)
	rand.Read(key)
	f, err := os.OpenFile(*path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(f, "{\"key\":\"%s\"}\n", base64.RawURLEncoding.EncodeToString(key))
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		os.Remove(*path)
	}
	return err
}
