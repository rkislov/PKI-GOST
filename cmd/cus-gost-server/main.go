package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/rkislov/PKI-GOST/internal/deployment"
	"github.com/rkislov/PKI-GOST/internal/directory"
	"github.com/rkislov/PKI-GOST/internal/pki"
	"github.com/rkislov/PKI-GOST/internal/server"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("cus-gost-server: команды serve, rng-check, rng-mix, acme-eab, directory-inspect, issuer-csr, import-issuer, token, root-init, root-sign, root-publish, root-crl и root-revoke")
	}
	switch args[0] {
	case "rng-check", "rng-mix":
		return hardwareRandom(args[0], args[1:])
	case "acme-eab":
		return createEAB(args[1:])
	case "directory-inspect":
		flags := flag.NewFlagSet("directory-inspect", flag.ContinueOnError)
		path := flags.String("config", "/etc/cus-gost-server/server.json", "private configuration")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		var cfg server.Config
		if err := deployment.ReadPrivateJSON(*path, &cfg); err != nil {
			return err
		}
		if flags.NArg() != 0 || cfg.Directory == nil {
			return errors.New("требуется секция directory")
		}
		client, err := directory.New(*cfg.Directory)
		if err != nil {
			return err
		}
		inv, err := client.Inspect()
		if err != nil {
			return err
		}
		out := json.NewEncoder(os.Stdout)
		out.SetIndent("", "  ")
		return out.Encode(inv)
	case "serve":
		return serve(args[1:])
	case "issuer-csr":
		return issuerCSR(args[1:])
	case "import-issuer":
		return importIssuer(args[1:])
	case "root-init", "root-sign", "root-publish", "root-crl", "root-revoke":
		return offline(args[0], args[1:])
	case "token":
		if len(args) != 1 {
			return errors.New("команда token не принимает аргументы")
		}
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return err
		}
		token := fmt.Sprintf("%x", raw)
		fmt.Printf("token=%s\ntoken_sha256=%x\n", token, sha256.Sum256([]byte(token)))
		return nil
	default:
		return errors.New("неизвестная команда")
	}
}

func issuerCSR(args []string) error {
	flags := flag.NewFlagSet("issuer-csr", flag.ContinueOnError)
	name := flags.String("name", "", "common name of the issuing CA")
	algorithm := flags.String("algorithm", "rsa", "rsa, ecdsa, gost-256 or gost-512")
	out := flags.String("out", "", "new private output directory")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *name == "" || *out == "" || flags.NArg() != 0 {
		return errors.New("требуются --name и --out")
	}
	req, key, err := pki.GenerateIssuerCSR(*name, pki.Algorithm(*algorithm))
	if err != nil {
		return err
	}
	defer clear(key)
	if err := os.Mkdir(*out, 0700); err != nil {
		return err
	}
	if err := pki.Save(filepath.Join(*out, "issuer.key"), key); err != nil {
		return err
	}
	return pki.Save(filepath.Join(*out, "issuer.csr"), pki.RequestPEM(req))
}

func importIssuer(args []string) error {
	flags := flag.NewFlagSet("import-issuer", flag.ContinueOnError)
	dir := flags.String("data-dir", "/var/lib/cus-gost-server", "private CA state")
	chain := flags.String("chain", "", "issuing CA followed by root in PEM")
	key := flags.String("key", "", "issuing CA private key")
	baseline := flags.String("baseline", "", "existing full direct CRL")
	fresh := flags.Bool("fresh", false, "new, previously unused issuing CA")
	crl := flags.String("crl-url", "", "public HTTPS URL of issuer.crl")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *chain == "" || *key == "" || *crl == "" || flags.NArg() != 0 {
		return errors.New("требуются --chain, --key, --crl-url и --fresh либо --baseline")
	}
	store, err := pki.Open(*dir)
	if err != nil {
		return err
	}
	defer store.Close()
	return store.ImportIssuingCA(*chain, *key, *baseline, *crl, *fresh)
}

func serve(args []string) error {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	configPath := flags.String("config", "/etc/cus-gost-server/server.json", "private configuration")
	data := flags.String("data-dir", "/var/lib/cus-gost-server", "private CA state")
	socket := flags.String("socket", "/run/cus-gost-server/http.sock", "Unix socket for nginx")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || !filepath.IsAbs(*socket) {
		return errors.New("нужен абсолютный путь к Unix-сокету")
	}
	var cfg server.Config
	if err := deployment.ReadPrivateJSON(*configPath, &cfg); err != nil {
		return err
	}
	store, err := pki.Open(*data)
	if err != nil {
		return err
	}
	defer store.Close()
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	handler, err := server.New(store, cfg, logger)
	if err != nil {
		return err
	}
	if err := handler.RefreshDue(); err != nil {
		logger.Error("CRL refresh failed", "error", err)
	}
	listener, err := net.Listen("unix", *socket)
	if err != nil {
		return err
	}
	defer listener.Close()
	if err := os.Chmod(*socket, 0660); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	httpServer := &http.Server{Handler: handler.Handler(), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 20 * time.Second, WriteTimeout: 35 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32 << 10}
	publicationDone := make(chan struct{})
	go func() { defer close(publicationDone); handler.RunPublication(ctx) }()
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if err := handler.RefreshDue(); err != nil {
					logger.Error("CRL refresh failed", "error", err)
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdown); err != nil {
			_ = httpServer.Close()
		}
	}()
	err = httpServer.Serve(listener)
	stop()
	<-stopped
	<-publicationDone
	<-shutdownDone
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
