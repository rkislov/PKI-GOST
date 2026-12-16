// Command cus-gost-acme is a standalone ACME v2 client for PKI-GOST.
package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/rkislov/PKI-GOST/internal/pki"
	"golang.org/x/crypto/acme"
)

const version = "0.7.2-dev"

//go:embed client.example.json
var example []byte

type config struct {
	Directory string   `json:"directory"`
	ID        string   `json:"client_id"`
	Names     []string `json:"names"`
	Algorithm string   `json:"algorithm"`
	Challenge string   `json:"challenge"`
	DNSHook   string   `json:"dns_hook,omitempty"`
	Listen    string   `json:"listen,omitempty"`
	Webroot   string   `json:"webroot"`
	TLSCA     string   `json:"tls_ca"`
	Root      string   `json:"issuer_root"`
	dir       string
}

func (c config) path(name string) string {
	if filepath.IsAbs(name) {
		return name
	}
	return filepath.Join(c.dir, name)
}

func readPrivate(path string) ([]byte, error) {
	f, err := pki.OpenPrivate(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if len(b) > 1<<20 {
		return nil, errors.New("файл больше 1 МиБ")
	}
	return b, err
}

func load(dir string) (config, error) {
	c := config{dir: dir}
	raw, err := readPrivate(c.path("client.json"))
	if err != nil {
		return c, fmt.Errorf("client.json: %w", err)
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err = d.Decode(&c); err != nil || d.Decode(new(any)) != io.EOF {
		return c, errors.New("проверьте JSON в client.json")
	}
	u, err := url.Parse(c.Directory)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "/acme/directory" || u.RawQuery != "" || u.Fragment != "" || c.ID == "" || c.Root == "" {
		return c, errors.New("нужны HTTPS /acme/directory, client_id и issuer_root")
	}
	if len(c.Names) < 1 || len(c.Names) > 32 {
		return c, errors.New("задайте от 1 до 32 имён или адресов")
	}
	dns := c.Challenge == "dns-01" || c.Challenge == "dns-account-01"
	if !dns && c.Challenge != "http-01" && c.Challenge != "tls-alpn-01" {
		return c, errors.New("проверьте тип challenge")
	}
	if c.DNSHook != "" && (!dns || !filepath.IsAbs(c.DNSHook)) {
		return c, errors.New("для DNS задайте абсолютный путь к программе dns_hook")
	}
	for i, n := range c.Names {
		kind := pki.ACMEIdentifierType(n)
		if kind == "" || slices.Contains(c.Names[:i], n) || kind == "ip" && dns || strings.HasPrefix(n, "*.") && !dns {
			return c, fmt.Errorf("имя или адрес %q недопустим для %s", n, c.Challenge)
		}
	}
	if c.Algorithm != "ecdsa" && c.Algorithm != "rsa" && c.Algorithm != string(pki.GOST) && c.Algorithm != string(pki.GOST512) {
		return c, errors.New("допустимы ecdsa, rsa, gost-256 и gost-512")
	}
	if c.Challenge == "http-01" && c.Webroot != "" {
		if !filepath.IsAbs(c.Webroot) || c.Listen != "" {
			return c, errors.New("укажите абсолютный webroot или listen")
		}
		web, e := filepath.EvalSymlinks(c.Webroot)
		if e != nil {
			return c, e
		}
		state, e := filepath.EvalSymlinks(dir)
		if e != nil {
			return c, e
		}
		if nested(web, state) || nested(state, web) {
			return c, errors.New("каталог клиента и webroot должны быть разделены")
		}
	}
	return c, nil
}

func nested(parent, child string) bool {
	d, e := filepath.Rel(parent, child)
	return e == nil && filepath.IsLocal(d)
}

func keyFile(path, alg string, create bool) (crypto.Signer, error) {
	if alg != "rsa" && alg != "ecdsa" {
		return nil, errors.New("для этого ключа требуется rsa или ecdsa")
	}
	raw, err := readPrivate(path)
	if err == nil {
		block, _ := pem.Decode(raw)
		if block == nil {
			return nil, errors.New("не удалось открыть закрытый ключ PEM")
		}
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		switch v := k.(type) {
		case *ecdsa.PrivateKey:
			if alg == "ecdsa" && v.Curve == elliptic.P256() {
				return v, nil
			}
		case *rsa.PrivateKey:
			if alg == "rsa" && v.N.BitLen() >= 2048 {
				return v, nil
			}
		}
		return nil, errors.New("существующий ключ не соответствует алгоритму")
	}
	if !create || !os.IsNotExist(err) {
		return nil, err
	}
	if _, e := os.Lstat(path); !os.IsNotExist(e) {
		return nil, errors.New("путь ключа занят")
	}
	var k crypto.Signer
	if alg == "rsa" {
		k, err = rsa.GenerateKey(rand.Reader, 3072)
	} else {
		k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	return k, pki.Save(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func roots(path string) (*x509.CertPool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("не удалось загрузить доверенный корень %s", path)
	}
	return pool, nil
}

// Refuse redirects or directory entries that would send a signed request,
// EAB or CSR outside the configured PKI-GOST service.
type transport struct {
	origin string
	base   *http.Transport
}

func (t transport) RoundTrip(req *http.Request) (*http.Response, error) {
	u := req.URL
	if u.Scheme != "https" || u.Host != t.origin || u.User != nil || !strings.HasPrefix(u.Path, "/acme/") || strings.Contains(u.Path, "..") {
		return nil, errors.New("адрес за пределами настроенного ACME")
	}
	return t.base.RoundTrip(req)
}

func (c config) connect(ctx context.Context, register bool) (*acme.Client, error) {
	var pool *x509.CertPool
	var err error
	if c.TLSCA != "" {
		pool, err = roots(c.path(c.TLSCA))
		if err != nil {
			return nil, err
		}
	}
	account, err := keyFile(c.path("account.pem"), "ecdsa", register)
	if err != nil {
		return nil, fmt.Errorf("account.pem: %w", err)
	}
	u, _ := url.Parse(c.Directory)
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	cli := &acme.Client{DirectoryURL: c.Directory, Key: account, UserAgent: "cus-gost-acme/" + version, HTTPClient: &http.Client{
		Timeout: 30 * time.Second, Transport: transport{u.Host, tr}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	a, err := cli.GetReg(ctx, "")
	if errors.Is(err, acme.ErrNoAccount) && register {
		b, e := readPrivate(c.path("eab.json"))
		if e != nil {
			return nil, fmt.Errorf("первая регистрация требует eab.json: %w", e)
		}
		var binding struct{ Key string }
		if json.Unmarshal(b, &binding) != nil {
			return nil, errors.New("ошибка формата eab.json")
		}
		secret, e := base64.RawURLEncoding.Strict().DecodeString(binding.Key)
		if e != nil || len(secret) != 32 {
			return nil, errors.New("нужен 256-битный ключ EAB")
		}
		defer clear(secret)
		a, err = cli.Register(ctx, &acme.Account{ExternalAccountBinding: &acme.ExternalAccountBinding{KID: c.ID, Key: secret}}, func(string) bool { return false })
	}
	if err != nil {
		return nil, err
	}
	if a.Status != "valid" || a.URI != "https://"+u.Host+"/acme/account/"+c.ID {
		return nil, errors.New("аккаунт отключён или не соответствует client_id")
	}
	cli.KID = acme.KeyID(a.URI)
	return cli, nil
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	usage := "cus-gost-acme init|issue|status|renew|revoke --state DIR [--serial HEX] [--force]"
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Println(usage)
		return nil
	}
	if args[0] == "--version" {
		fmt.Println("cus-gost-acme", version)
		return nil
	}
	cmd := args[0]
	if !slices.Contains([]string{"init", "issue", "status", "renew", "revoke"}, cmd) {
		return errors.New(usage)
	}
	f := flag.NewFlagSet(cmd, flag.ContinueOnError)
	force := f.Bool("force", false, "продлить досрочно")
	state := f.String("state", "", "закрытый каталог клиента")
	serial := f.String("serial", "", "серийный номер для отзыва")
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if *force && cmd != "renew" || *state == "" || f.NArg() != 0 || (*serial != "") != (cmd == "revoke") {
		return errors.New(usage)
	}
	dir, err := filepath.Abs(*state)
	if err != nil {
		return err
	}
	if cmd != "init" {
		if _, err = os.Stat(dir); err != nil {
			return err
		}
	}
	lock, err := pki.LockClientDir(dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	if cmd == "init" {
		path := filepath.Join(dir, "client.json")
		if _, err = os.Lstat(path); !os.IsNotExist(err) {
			return errors.New("client.json уже существует или недоступен")
		}
		if err = pki.Save(path, example); err == nil {
			fmt.Println("Настройте", path)
		}
		return err
	}
	c, err := load(dir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	return c.execute(ctx, cmd, *serial, *force)
}
