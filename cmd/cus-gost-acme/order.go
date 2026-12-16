package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/rkislov/PKI-GOST/internal/acmeproof"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/rkislov/PKI-GOST/internal/pki"
	"golang.org/x/crypto/acme"
)

func (c config) challenge(ctx context.Context, cli *acme.Client, a *acme.Authorization, reader *bufio.Reader) error {
	name := a.Identifier.Value
	if a.Wildcard {
		name = "*." + name
	}
	if a.Identifier.Type != pki.ACMEIdentifierType(name) || !slices.Contains(c.Names, name) || strings.HasPrefix(a.Identifier.Value, "*.") {
		return errors.New("неожиданное имя в авторизации")
	}
	if a.Status == acme.StatusValid {
		return nil
	}
	for _, ch := range a.Challenges {
		if ch.Type != c.Challenge {
			continue
		}
		token, err := base64.RawURLEncoding.Strict().DecodeString(ch.Token)
		if err != nil || len(token) < 16 || len(token) > 128 || base64.RawURLEncoding.EncodeToString(token) != ch.Token {
			return errors.New("некорректный токен ACME")
		}
		if ch.Type == "dns-01" || ch.Type == "dns-account-01" {
			txt, err := cli.DNS01ChallengeRecord(ch.Token)
			if err != nil {
				return err
			}
			label := acmeproof.TXT(ch.Type, string(cli.KID), name)
			if c.DNSHook != "" {
				defer func() {
					if e := c.hook(context.Background(), "cleanup", label, txt); e != nil {
						fmt.Fprintln(os.Stderr, "Проверьте удаление TXT", label, e)
					}
				}()
				if err = c.hook(ctx, "present", label, txt); err != nil {
					return err
				}
			} else {
				fmt.Printf("Создайте TXT %s со значением %s\nПосле публикации нажмите Enter.\n", label, txt)
				if _, err = reader.ReadString('\n'); err != nil {
					return err
				}
				defer fmt.Printf("Удалите созданное значение TXT для %s\n", label)
			}
		} else if ch.Type == "tls-alpn-01" || c.Webroot == "" {
			closeListener, e := c.listen(ctx, cli, ch, name)
			if e != nil {
				return e
			}
			defer closeListener()
		} else {
			value, err := cli.HTTP01ChallengeResponse(ch.Token)
			if err != nil {
				return err
			}
			root, err := os.OpenRoot(c.Webroot)
			if err != nil {
				return err
			}
			defer root.Close()
			for _, dir := range []string{".well-known", filepath.Join(".well-known", "acme-challenge")} {
				if err = root.Mkdir(dir, 0755); err != nil && !os.IsExist(err) {
					return err
				}
			}
			path := filepath.Join(".well-known", "acme-challenge", ch.Token)
			f, err := root.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
			if err != nil {
				return err
			}
			defer root.Remove(path)
			_, err = f.WriteString(value)
			if e := f.Close(); err == nil {
				err = e
			}
			if err != nil {
				return err
			}
		}
		if _, err = cli.Accept(ctx, ch); err != nil {
			return err
		}
		_, err = cli.WaitAuthorization(ctx, a.URI)
		return err
	}
	return fmt.Errorf("УЦ не предлагает %s", c.Challenge)
}

func (c config) issue(ctx context.Context, cli *acme.Client, key crypto.Signer, roots *x509.CertPool) error {
	var ids []acme.AuthzID
	var csrRequest x509.CertificateRequest
	for _, n := range c.Names {
		ids = append(ids, acme.AuthzID{Type: pki.ACMEIdentifierType(n), Value: n})
		if ip := net.ParseIP(n); ip != nil {
			csrRequest.IPAddresses = append(csrRequest.IPAddresses, ip)
		} else {
			csrRequest.DNSNames = append(csrRequest.DNSNames, n)
		}
	}
	o, err := cli.AuthorizeOrder(ctx, ids)
	if err != nil {
		return err
	}
	reader := bufio.NewReader(os.Stdin)
	for _, link := range o.AuthzURLs {
		a, err := cli.GetAuthorization(ctx, link)
		if err != nil {
			return err
		}
		if err = c.challenge(ctx, cli, a, reader); err != nil {
			return err
		}
	}
	o, err = cli.WaitOrder(ctx, o.URI)
	if err != nil {
		return err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &csrRequest, key)
	if err != nil {
		return err
	}
	chain, _, err := cli.CreateOrderCert(ctx, o.FinalizeURL, csr, true)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	for _, der := range chain {
		if err = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			return err
		}
	}
	leaf, err := c.validate(buf.Bytes(), key, roots, time.Now())
	if err != nil {
		return err
	}
	if err = pki.Save(c.path("fullchain.pem"), buf.Bytes()); err != nil {
		return err
	}
	fmt.Printf("Сертификат установлен, serial=%x, действует до %s\n", leaf.SerialNumber, leaf.NotAfter.Format(time.RFC3339))
	return nil
}

func (c config) validate(raw []byte, key crypto.Signer, pool *x509.CertPool, now time.Time) (*x509.Certificate, error) {
	mid := x509.NewCertPool()
	var leaf *x509.Certificate
	for len(bytes.TrimSpace(raw)) != 0 {
		b, rest := pem.Decode(raw)
		if b == nil || b.Type != "CERTIFICATE" {
			return nil, errors.New("ошибка PEM цепочки")
		}
		cert, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, err
		}
		if leaf == nil {
			leaf = cert
		} else {
			mid.AddCert(cert)
		}
		raw = rest
	}
	pub, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil || leaf == nil || leaf.IsCA || !bytes.Equal(leaf.RawSubjectPublicKeyInfo, pub) || len(leaf.DNSNames)+len(leaf.IPAddresses) != len(c.Names) || len(leaf.URIs)+len(leaf.EmailAddresses) > 0 {
		return nil, errors.New("проверьте ключ и имена сертификата")
	}
	for _, n := range c.Names {
		if ip := net.ParseIP(n); ip != nil {
			if !slices.ContainsFunc(leaf.IPAddresses, ip.Equal) {
				return nil, fmt.Errorf("в SAN отсутствует адрес %s", n)
			}
		} else if !slices.Contains(leaf.DNSNames, n) {
			return nil, fmt.Errorf("в SAN отсутствует %s", n)
		}
	}
	_, err = leaf.Verify(x509.VerifyOptions{Roots: pool, Intermediates: mid, CurrentTime: now, DNSName: c.Names[0], KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return leaf, err
}

func (c config) execute(ctx context.Context, cmd, serial string, force bool) error {
	b, err := readPrivate(c.path("fullchain.pem"))
	if err != nil && (!os.IsNotExist(err) || cmd != "issue") {
		return err
	}
	if cmd == "issue" && err == nil {
		return errors.New("сертификат уже установлен, используйте renew")
	}
	pool, err := roots(c.path(c.Root))
	if err != nil {
		return err
	}
	key, err := keyFile(c.path("privkey.pem"), c.Algorithm, cmd == "issue")
	if err != nil {
		return err
	}
	if cmd != "issue" {
		now := time.Now()
		leaf, err := c.validate(b, key, pool, now)
		if err != nil {
			var invalid x509.CertificateInvalidError
			if cmd != "renew" || leaf == nil || !now.After(leaf.NotAfter) || !errors.As(err, &invalid) || invalid.Reason != x509.Expired {
				return err
			}
			// An expired leaf still has to match the trusted issuer and the private key.
			leaf, err = c.validate(b, key, pool, leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore)/2))
			if err != nil {
				return err
			}
		}
		id := leaf.SerialNumber.Text(16)
		fmt.Printf("serial=%s, SAN=%s, срок до %s\n", id, strings.Join(c.Names, ", "), leaf.NotAfter.Format(time.RFC3339))
		revoked, err := readPrivate(c.path("revoked.txt"))
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if string(revoked) == id {
			return errors.New("сертификат отозван клиентом, автоматическое продление остановлено")
		}
		if cmd == "status" {
			return nil
		}
		if cmd == "revoke" {
			if !strings.EqualFold(serial, id) {
				return errors.New("серийный номер не совпадает")
			}
			cli, err := c.connect(ctx, false)
			if err != nil {
				return err
			}
			if err = cli.RevokeCert(ctx, nil, leaf.Raw, acme.CRLReasonCessationOfOperation); err != nil {
				return err
			}
			if err = pki.Save(c.path("revoked.txt"), []byte(id)); err != nil {
				return err
			}
			fmt.Println("Отозван", id)
			return nil
		}
		if !force && leaf.NotAfter.Sub(now) > leaf.NotAfter.Sub(leaf.NotBefore)/3 {
			fmt.Println("Продление пока не требуется")
			return nil
		}
		if strings.HasPrefix(c.Challenge, "dns-") && c.DNSHook == "" && !force {
			return errors.New("для ручного DNS запустите renew --force в терминале")
		}
	}
	cli, err := c.connect(ctx, cmd == "issue")
	if err != nil {
		return err
	}
	return c.issue(ctx, cli, key, pool)
}
