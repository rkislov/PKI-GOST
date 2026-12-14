package pki

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/tarantool/go-gostcrypto/gost3410sign"
)

const maxCRLBytes = 16 * 1024 * 1024

type CRLQuery struct {
	cert    *x509.Certificate
	issuers []*x509.Certificate
}

type CRLResult struct {
	RevokedAt  time.Time
	ThisUpdate time.Time
	NextUpdate time.Time
	Source     string
	DER        []byte
}

func (s *Store) CRLQuery(item Certificate) (CRLQuery, error) {
	cert, err := x509.ParseCertificate(item.DER)
	if err != nil {
		return CRLQuery{}, err
	}
	query := CRLQuery{cert: cert}
	if s.Initialized() {
		query.addIssuer(s.data.CertificateDER)
	}
	for _, existing := range s.data.Certificates {
		query.addIssuer(existing.DER)
	}
	for _, bundled := range OfficialCatalog() {
		query.addIssuer(bundled.DER)
	}
	for _, chain := range s.data.ChainDER {
		query.addIssuer(chain)
	}
	return query, nil
}

func (q *CRLQuery) addIssuer(der []byte) {
	issuer, err := x509.ParseCertificate(der)
	if err == nil && matchesIssuer(q.cert, issuer) &&
		(issuer.KeyUsage == 0 || issuer.KeyUsage&x509.KeyUsageCRLSign != 0) {
		q.issuers = append(q.issuers, issuer)
	}
}

func matchesIssuer(cert, parent *x509.Certificate) bool {
	if !parent.BasicConstraintsValid || !parent.IsCA ||
		(parent.KeyUsage != 0 && parent.KeyUsage&x509.KeyUsageCertSign == 0) ||
		len(parent.UnhandledCriticalExtensions) != 0 ||
		!bytes.Equal(cert.RawIssuer, parent.RawSubject) ||
		(len(cert.AuthorityKeyId) > 0 && len(parent.SubjectKeyId) > 0 && !bytes.Equal(cert.AuthorityKeyId, parent.SubjectKeyId)) {
		return false
	}
	return cert.CheckSignatureFrom(parent) == nil || verifyGost(parent, cert.Raw)
}

func verifyGost(parent *x509.Certificate, der []byte) bool {
	var signed signedObject
	if decode(der, &signed) != nil || !signed.Algorithm.Algorithm.Equal(oidSign) || signed.Signature.BitLength != 512 {
		return false
	}
	params := signed.Algorithm.Parameters.FullBytes
	if len(params) != 0 && !bytes.Equal(params, []byte{5, 0}) {
		return false
	}
	var info publicKeyInfo
	if decode(parent.RawSubjectPublicKeyInfo, &info) != nil {
		return false
	}
	curve, key, err := publicMaterial(info)
	if err != nil {
		return false
	}
	digest := gostDigest(signed.TBS.FullBytes)
	return gost3410sign.VerifyDigest(curve, key, digest[:], signed.Signature.Bytes)
}

func (q CRLQuery) CheckFile(path string) (CRLResult, error) {
	data, err := readFile(path, maxCRLBytes)
	if err != nil {
		return CRLResult{}, err
	}
	return q.check(data, path)
}

func (q CRLQuery) check(data []byte, source string) (CRLResult, error) {
	if len(q.issuers) == 0 {
		return CRLResult{}, errors.New("сертификат издателя не подтверждён. Импортируйте сертификат УЦ, выпустившего этот сертификат")
	}
	der, err := objectDER(data, "X509 CRL")
	if err != nil {
		return CRLResult{}, err
	}
	list, err := x509.ParseRevocationList(der)
	if err != nil {
		return CRLResult{}, err
	}
	for _, ext := range list.Extensions {
		if ext.Id.Equal(oidCRLScope) {
			if !servesDistributionPoint(q.cert, ext.Value) {
				return CRLResult{}, errors.New("область действия CRL не подтверждена для этого сертификата")
			}
			continue
		}
		if ext.Critical || ext.Id.Equal(oidDeltaCRL) {
			return CRLResult{}, errors.New("ожидается полный прямой CRL издателя без неподдерживаемых расширений")
		}
	}
	now := nowUTC()
	if list.ThisUpdate.After(now) || !list.NextUpdate.After(now) {
		return CRLResult{}, errors.New("CRL вышел из срока действия или ещё не действует")
	}
	valid := false
	for _, issuer := range q.issuers {
		if verifyCRLIssuer(list, issuer) {
			valid = true
			break
		}
	}
	if !valid {
		return CRLResult{}, errors.New("CRL не подписан подтверждённым издателем сертификата")
	}
	result := CRLResult{ThisUpdate: list.ThisUpdate, NextUpdate: list.NextUpdate, Source: source, DER: der}
	for _, entry := range list.RevokedCertificateEntries {
		for _, ext := range entry.Extensions {
			if ext.Critical || ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 29}) {
				return CRLResult{}, errors.New("CRL содержит непрямые записи или неизвестные критические расширения")
			}
		}
		if q.cert.SerialNumber.Cmp(entry.SerialNumber) == 0 {
			result.RevokedAt = entry.RevocationTime
		}
	}
	return result, nil
}

func verifyCRLIssuer(list *x509.RevocationList, issuer *x509.Certificate) bool {
	return bytes.Equal(list.RawIssuer, issuer.RawSubject) &&
		(len(list.AuthorityKeyId) == 0 || len(issuer.SubjectKeyId) == 0 || bytes.Equal(list.AuthorityKeyId, issuer.SubjectKeyId)) &&
		(issuer.KeyUsage == 0 || issuer.KeyUsage&x509.KeyUsageCRLSign != 0) &&
		!issuer.NotBefore.After(list.ThisUpdate) && !issuer.NotAfter.Before(list.ThisUpdate) &&
		(list.CheckSignatureFrom(issuer) == nil || verifyGost(issuer, list.Raw))
}

func (q CRLQuery) HasOnlineSources() bool {
	for _, raw := range q.cert.CRLDistributionPoints {
		if u, err := url.Parse(raw); err == nil && publicURL(u) == nil {
			return true
		}
	}
	return false
}

func (q CRLQuery) CheckOnline(ctx context.Context) (CRLResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 22*time.Second)
	defer cancel()
	client := publicClient()
	defer client.CloseIdleConnections()
	return q.checkOnline(func(address string, limit int64) ([]byte, error) {
		return download(ctx, client, address, limit)
	})
}

func (q CRLQuery) checkOnline(fetch func(string, int64) ([]byte, error)) (CRLResult, error) {
	if !q.HasOnlineSources() {
		return CRLResult{}, errors.New("в сертификате нет HTTP(S)-адреса CRL Distribution Points")
	}

	if len(q.issuers) == 0 {
		for _, address := range firstURLs(q.cert.IssuingCertificateURL) {
			data, err := fetch(address, maxCertificateBytes)
			if err == nil {
				if der, err := objectDER(data, "CERTIFICATE"); err == nil {
					q.addIssuer(der)
				}
			}
			if len(q.issuers) != 0 {
				break
			}
		}
	}
	if len(q.issuers) == 0 {
		return CRLResult{}, errors.New("не удалось подтвердить издателя. Импортируйте его сертификат и повторите проверку")
	}
	last := errors.New("подходящий адрес CRL не найден")
	for _, address := range firstURLs(q.cert.CRLDistributionPoints) {
		data, err := fetch(address, maxCRLBytes)
		if err == nil {
			result, err := q.check(data, address)
			if err == nil {
				return result, nil
			}
			last = err
		} else {
			last = err
		}
	}
	return CRLResult{}, fmt.Errorf("не удалось получить пригодный CRL: %w", last)
}

func firstURLs(addresses []string) []string { return addresses[:min(len(addresses), 6)] }

func download(ctx context.Context, client *http.Client, address string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	if err := publicURL(req.URL); err != nil {
		return nil, err
	}
	response, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("сервер вернул HTTP %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if len(data) > int(limit) {
		return nil, errors.New("ответ сервера превышает допустимый размер")
	}
	return data, err
}

func publicURL(u *url.URL) error {
	if u == nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil ||
		(u.Port() != "" && !(u.Scheme == "http" && u.Port() == "80") && !(u.Scheme == "https" && u.Port() == "443")) {
		return errors.New("разрешены публичные HTTP(S)-адреса на стандартных портах")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if ip, err := netip.ParseAddr(host); err == nil {
		if publicIP(ip) {
			return nil
		}
		return errors.New("внутренние IP-адреса недоступны для автоматической проверки")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || !strings.Contains(host, ".") {
		return errors.New("ожидается публичное DNS-имя")
	}
	return nil
}

var blockedNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("2002::/16"),
}

func publicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" {
		return false
	}
	for _, network := range blockedNetworks {
		if network.Contains(ip) {
			return false
		}
	}
	return true
}

func publicClient() *http.Client {
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	return &http.Client{
		Timeout: 6 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(address)
				if err != nil {
					return nil, err
				}
				ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
				if err != nil {
					return nil, err
				}
				last := errors.New("публичный IP сервера не найден")
				for _, ip := range ips {
					if !publicIP(ip) {
						continue
					}
					conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
					if err == nil {
						return conn, nil
					}
					last = err
				}
				return nil, last
			},
		},
		CheckRedirect: func(req *http.Request, redirects []*http.Request) error {
			if len(redirects) >= 4 {
				return errors.New("слишком много перенаправлений")
			}
			return publicURL(req.URL)
		},
	}
}
