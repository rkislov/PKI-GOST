package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/rkislov/PKI-GOST/internal/acmeproof"
	"golang.org/x/crypto/acme"
)

// The hook runs only an operator-configured executable with separate argv.
// Its present action must wait until the CA can resolve the new record.
func (c config) hook(ctx context.Context, action, name, value string) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.DNSHook, action, name, value)
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("dns_hook %s: %w", action, err)
	}
	return nil
}

func (c config) listen(ctx context.Context, cli *acme.Client, ch *acme.Challenge, name string) (func(), error) {
	addr := c.Listen
	if addr == "" {
		addr = ":80"
		if ch.Type == "tls-alpn-01" {
			addr = ":443"
		}
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if ch.Type == "tls-alpn-01" {
		cert, err := cli.TLSALPN01ChallengeCert(ch.Token, name)
		if err != nil {
			ln.Close()
			return nil, err
		}
		config := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{acme.ALPNProto},
			GetCertificate: func(hi *tls.ClientHelloInfo) (*tls.Certificate, error) {
				if !strings.EqualFold(hi.ServerName, acmeproof.SNI(name)) || len(hi.SupportedProtos) != 1 || hi.SupportedProtos[0] != acme.ALPNProto {
					return nil, errors.New("неверный SNI или ALPN")
				}
				return &cert, nil
			}}
		// Do not expose an HTTP endpoint on acme-tls/1. Bound concurrent handshakes.
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			slots := make(chan struct{}, 16)
			for {
				conn, e := ln.Accept()
				if e != nil {
					return
				}
				select {
				case slots <- struct{}{}:
				default:
					conn.Close()
					continue
				}
				go func(raw net.Conn) {
					defer func() { <-slots }()
					defer raw.Close()
					_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
					_ = tls.Server(raw, config).HandshakeContext(ctx)
				}(conn)
			}
		}()
		return func() { ln.Close(); <-stopped }, nil
	}
	value, err := cli.HTTP01ChallengeResponse(ch.Token)
	if err != nil {
		ln.Close()
		return nil, err
	}
	path := cli.HTTP01ChallengePath(ch.Token)
	srv := &http.Server{ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 8192, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != path {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		fmt.Fprint(w, value)
	})}
	go srv.Serve(ln)
	return func() { _ = srv.Close(); _ = ln.Close() }, nil
}
