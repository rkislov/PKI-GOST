package pki

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type Profile string

const (
	Client Profile = "clientAuth"
	Server Profile = "serverAuth"
)

type Names struct {
	DNS []string
	IP  []string
}

type Request struct {
	Owner             string   `json:",omitempty"`
	OwnerLogin        string   `json:",omitempty"`
	ExtendedKeyUsages []string `json:",omitempty"`
	LocallyGenerated  bool     `json:",omitempty"`
	PresetName        string
	ValidityDays      int
	Algorithm         Algorithm
	ID                string
	Subject           string
	CN                string
	CreatedAt         time.Time
	IssuedSerial      string
	RejectedAt        time.Time
	Rejection         string
	SAN               Names
	Profile           Profile
	DER               []byte
}

type Certificate struct {
	ExtendedKeyUsages []string `json:",omitempty"`
	Algorithm         Algorithm
	Serial            string
	RequestID         string
	Subject           string
	CN                string
	SAN               Names
	Profile           Profile
	NotBefore         time.Time
	NotAfter          time.Time
	Previous          string
	External          bool
	RevokedAt         time.Time
	RevokeReason      Reason
	DER               []byte
}

type Reason int

const (
	Unspecified          Reason = 0
	KeyCompromise        Reason = 1
	CACompromise         Reason = 2
	AffiliationChanged   Reason = 3
	Superseded           Reason = 4
	CessationOfOperation Reason = 5
)

type Authority struct {
	Algorithm        Algorithm
	ChainDER         [][]byte
	Imported         bool
	CRLURL           string
	CN               string
	NotAfter         time.Time
	CertificateDER   []byte
	CRL              []byte
	CRLNumber        int64
	CRLThis, CRLNext time.Time
}

type record struct {
	Authority
	FileIssuers    [][]byte `json:",omitempty"`
	PublicationDir string   `json:",omitempty"`
	OfflineCRLDays int      `json:",omitempty"`
	Baseline       []pkix.RevokedCertificate
	Private        []byte
	Requests       []Request
	Certificates   []Certificate
}

type Store struct {
	ocspURL        string
	dir            string
	lock           *os.File
	data           record
	publicationErr error
}

func Open(dir string) (_ *Store, result error) {
	if err := ensurePrivateDirectory(dir); err != nil {
		return nil, err
	}
	lock, err := lockStore(filepath.Join(dir, ".lock"))
	if err != nil {
		return nil, err
	}
	defer func() {
		if result != nil {
			lock.Close()
		}
	}()
	s := &Store{dir: dir, lock: lock}
	file, err := openStateFile(filepath.Join(dir, "state.json"))
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if err := json.NewDecoder(file).Decode(&s.data); err != nil {
		return nil, fmt.Errorf("прочитать хранилище УЦ: %w", err)
	}
	if s.Initialized() {
		if (s.data.CRLNumber < 1 || len(s.data.CRL) == 0) && !s.data.Imported {
			return nil, errors.New("хранилище УЦ неполное")
		}
		var err error
		if s.data.Algorithm.IsGOST() {
			_, _, err = caMaterial(s.data)
		} else {
			_, _, err = standardIssuer(s.data)
		}
		if err != nil {
			return nil, err
		}
	} else if len(s.data.Private) != 0 || s.data.CRLNumber != 0 || len(s.data.CRL) != 0 {
		return nil, errors.New("хранилище УЦ неполное")
	}
	if s.data.PublicationDir != "" {
		_ = s.Publish()
	}
	return s, nil
}

func (s *Store) Close() error { return s.lock.Close() }

// SetOCSPURL configures AIA for subsequent leaf certificates in this process.
func (s *Store) SetOCSPURL(url string)       { s.ocspURL = url }
func (s *Store) Initialized() bool           { return len(s.data.CertificateDER) != 0 }
func (s *Store) Authority() Authority        { return s.data.Authority }
func (s *Store) CanRevoke() bool             { return s.Initialized() && s.data.CRLNumber > 0 }
func (s *Store) Accepts(a Algorithm) bool    { return s.data.Algorithm.IsGOST() == a.IsGOST() }
func (s *Store) Requests() []Request         { return s.data.Requests }
func (s *Store) Certificates() []Certificate { return s.data.Certificates }

func (s *Store) commit(next record) error {
	file, err := createTempFile(s.dir, ".state-", 0600)
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = json.NewEncoder(file).Encode(next)
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err := replaceFile(file.Name(), filepath.Join(s.dir, "state.json")); err != nil {
		return err
	}
	changed := next.PublicationDir != s.data.PublicationDir ||
		len(next.Certificates) != len(s.data.Certificates) || !bytes.Equal(next.CRL, s.data.CRL)
	s.data = next
	if err := syncDirectory(s.dir); err != nil {
		return err
	}
	if changed {
		_ = s.Publish()
	}
	return nil
}

func nowUTC() time.Time { return time.Now().UTC().Truncate(time.Second) }

func (s *Store) Initialize(cn string, days int, crlURL string) error {
	return s.InitializeWithAlgorithm(cn, days, crlURL, GOST)
}

func (s *Store) InitializeWithAlgorithm(cn string, days int, crlURL string, algorithm Algorithm) error {
	if s.Initialized() {
		return errors.New("УЦ уже создан")
	}
	if days < 2 || days > 3650 {
		return errors.New("срок действия УЦ должен быть от 2 до 3650 дней")
	}
	crlURL, err := validateCRLURL(crlURL)
	if err != nil {
		return err
	}

	serial, err := randomSerial()
	if err != nil {
		return err
	}
	now := nowUTC()
	until := now.AddDate(0, 0, days)
	cert, key, err := issueRoot(cn, algorithm, serial, now.Add(-time.Minute), until)
	if err != nil {
		return err
	}
	next := s.data
	next.Authority = Authority{CN: strings.TrimSpace(cn), NotAfter: until, CertificateDER: cert, CRLURL: crlURL, Algorithm: algorithm}
	next.Private = key
	return s.commitCRL(next)
}

func validateCRLURL(crlURL string) (string, error) {
	crlURL = strings.TrimSpace(crlURL)
	if crlURL != "" {
		u, err := url.Parse(crlURL)
		if err != nil || len(crlURL) > 500 || (u.Scheme != "https" && u.Scheme != "http") ||
			u.Hostname() == "" || u.User != nil || u.Fragment != "" || strings.ContainsAny(crlURL, " \t\n\r") ||
			strings.IndexFunc(crlURL, func(r rune) bool { return r < 32 || r > 126 }) >= 0 {
			return "", errors.New("укажите абсолютный HTTP(S)-адрес публикации CRL")
		}
	}
	return crlURL, nil
}

func (s *Store) SetCRLURL(value string) error {
	if !s.Initialized() {
		return errors.New("сначала создайте или импортируйте УЦ")
	}
	cdp, err := validateCRLURL(value)
	if err != nil {
		return err
	}
	next := s.data
	next.CRLURL = cdp
	return s.commit(next)
}

func randomSerial() (*big.Int, error) {
	// Use a positive 159-bit value that fits within RFC 5280's 20-octet limit.
	var serial [20]byte
	if _, err := rand.Read(serial[:]); err != nil {
		return nil, err
	}
	serial[0] = serial[0]&0x7f | 0x40
	return new(big.Int).SetBytes(serial[:]), nil
}

func caMaterial(data record) (asn1.RawValue, publicKeyInfo, error) {
	cert, err := parseSigningCertificate(data)
	profile := data.Algorithm.gostProfile()
	if err != nil || profile == nil || len(data.Private) != profile.size {
		return asn1.RawValue{}, publicKeyInfo{}, errors.New("сертификат или ключ УЦ повреждён")
	}
	var info publicKeyInfo
	if err := decode(cert.RawSubjectPublicKeyInfo, &info); err != nil {
		return asn1.RawValue{}, publicKeyInfo{}, err
	}
	curve, raw, err := publicMaterial(info)
	if err != nil {
		return asn1.RawValue{}, publicKeyInfo{}, err
	}
	curveOID, err := profile.parameters(info.Algorithm)
	if err != nil || !curveOID.Equal(profile.curve) {
		return asn1.RawValue{}, publicKeyInfo{}, errors.New("ключ УЦ не соответствует алгоритму ГОСТ и набору параметров A")
	}
	if !bytes.Equal(raw, derivePublic(curve, data.Private)) {
		return asn1.RawValue{}, publicKeyInfo{}, errors.New("ключ не соответствует сертификату УЦ")
	}
	return asn1.RawValue{FullBytes: cert.RawSubject}, info, nil
}

var dnsLabel = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func ParseNames(value string) (Names, error) { return parseNames(value, false) }

func parseNames(value string, allowWildcard bool) (Names, error) {
	var names Names
	namesSeen := make(map[string]bool)
	for _, field := range strings.FieldsFunc(value, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t'
	}) {
		field = strings.ToLower(field)
		kind, name, typed := strings.Cut(field, ":")
		if !typed || (kind != "dns" && kind != "ip") {
			name = field
			kind = "dns"
			if net.ParseIP(name) != nil {
				kind = "ip"
			}
		}
		if kind == "ip" {
			ip := net.ParseIP(name)
			if ip == nil {
				return Names{}, fmt.Errorf("некорректный IP в SAN: %s", name)
			}
			name = ip.String()
		} else {
			if len(name) > 253 {
				return Names{}, errors.New("DNS-имя в SAN слишком длинное")
			}
			base := name
			if allowWildcard {
				base = strings.TrimPrefix(name, "*.")
			}
			for _, label := range strings.Split(base, ".") {
				if !dnsLabel.MatchString(label) {
					return Names{}, fmt.Errorf("некорректное DNS-имя в SAN: %s", name)
				}
			}
		}
		if namesSeen[kind+":"+name] {
			continue
		}
		if len(namesSeen) >= 32 {
			return Names{}, errors.New("в SAN допускается до 32 имён")
		}
		namesSeen[kind+":"+name] = true
		if kind == "dns" {
			names.DNS = append(names.DNS, name)
		} else {
			names.IP = append(names.IP, name)
		}
	}
	return names, nil
}

func (names Names) String() string {
	values := make([]string, 0, len(names.DNS)+len(names.IP))
	for _, name := range names.DNS {
		values = append(values, "DNS:"+name)
	}
	for _, name := range names.IP {
		values = append(values, "IP:"+name)
	}
	return strings.Join(values, ", ")
}

func GenerateRequest(cn string, profile Profile, sanText string) (Request, []byte, error) {
	return GenerateRequestWithAlgorithm(cn, profile, sanText, GOST)
}

func GenerateRequestWithAlgorithm(cn string, profile Profile, sanText string, algorithm Algorithm) (Request, []byte, error) {
	return GenerateRequestWithEKU(cn, sanText, algorithm, DefaultEKU(profile, nil))
}

func GenerateRequestWithEKU(cn, sanText string, algorithm Algorithm, usages []string) (Request, []byte, error) {
	san, err := ParseNames(sanText)
	if err != nil {
		return Request{}, nil, err
	}
	canonical, identifiers, err := parseEKU(usages)
	if err != nil {
		return Request{}, nil, err
	}
	if err := checkUsageSAN(canonical, san); err != nil {
		return Request{}, nil, err
	}
	if !algorithm.IsGOST() {
		return generateStandardRequest(cn, san, algorithm, identifiers)
	}
	subject, err := subjectName(cn)
	if err != nil {
		return Request{}, nil, err
	}
	key, err := algorithm.gostProfile().newKey()
	if err != nil {
		return Request{}, nil, err
	}
	der, err := key.request(subject, san, identifiers)
	if err != nil {
		return Request{}, nil, err
	}
	req, err := ReadRequest(der)
	if err != nil {
		return Request{}, nil, err
	}
	req.LocallyGenerated = true
	pkcs8, err := key.pkcs8()
	return req, pemBytes("PRIVATE KEY", pkcs8), err
}

func (key keyPair) request(subject asn1.RawValue, san Names, identifiers []asn1.ObjectIdentifier) ([]byte, error) {
	var extensions extensionSet
	extensions.add(oidEKU, false, identifiers)
	if len(san.DNS)+len(san.IP) != 0 {
		extensions.add(oidSAN, false, san.generalNames())
	}
	if extensions.err != nil {
		return nil, extensions.err
	}
	attr, err := asn1.Marshal(struct {
		Type   asn1.ObjectIdentifier
		Values [][]pkix.Extension `asn1:"set"`
	}{oidExtension, [][]pkix.Extension{extensions.items}})
	if err != nil {
		return nil, err
	}
	return key.public.profile().sign(requestInfo{0, subject, key.public, []asn1.RawValue{{FullBytes: attr}}}, key.private)
}

func ReadRequest(input []byte) (Request, error) {
	if len(input) > 128*1024 {
		return Request{}, errors.New("PKCS#10 превышает 128 КиБ")
	}
	der := input
	trimmed := bytes.TrimSpace(input)
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) {
		block, rest := pem.Decode(trimmed)
		if block == nil || (block.Type != "CERTIFICATE REQUEST" && block.Type != "NEW CERTIFICATE REQUEST") ||
			len(bytes.TrimSpace(rest)) != 0 || len(block.Headers) != 0 {
			return Request{}, errors.New("ожидается один PKCS#10 в PEM или DER")
		}
		der = block.Bytes
	}
	parsed, _, algorithm, err := validateRequest(der)
	if err != nil {
		return Request{}, err
	}
	sum := sha256.Sum256(der)
	req := Request{Algorithm: algorithm, ID: hex.EncodeToString(sum[:]), DER: bytes.Clone(der), CN: parsed.Subject.CommonName,
		Subject: parsed.Subject.String(), CreatedAt: nowUTC(), SAN: Names{DNS: parsed.DNSNames}}
	for _, ip := range parsed.IPAddresses {
		req.SAN.IP = append(req.SAN.IP, ip.String())
	}
	req.ExtendedKeyUsages = readEKU(parsed.Extensions)
	req.Profile = UsageProfile(req.ExtendedKeyUsages)
	return req, nil
}

func RequestFile(path string) (Request, error) {
	data, err := readFile(path, 128*1024)
	if err != nil {
		return Request{}, err
	}
	return ReadRequest(data)
}

func (s *Store) RejectRequest(id, reason string) error {
	reason = strings.TrimSpace(reason)
	if reason == "" || len([]rune(reason)) > 250 {
		return errors.New("укажите причину отклонения длиной до 250 символов")
	}
	next := s.data
	next.Requests = append([]Request(nil), next.Requests...)
	for i := range next.Requests {
		req := &next.Requests[i]
		if req.ID != id {
			continue
		}
		if req.IssuedSerial != "" || !req.RejectedAt.IsZero() {
			return errors.New("решение по заявке уже принято")
		}
		req.RejectedAt, req.Rejection = nowUTC(), reason
		return s.commit(next)
	}
	return errors.New("заявка отсутствует в очереди")
}

func (s *Store) AddRequest(req Request) error {
	for _, existing := range s.data.Requests {
		if existing.ID == req.ID {
			return nil
		}
	}
	next := s.data
	next.Requests = append(append([]Request(nil), next.Requests...), req)
	return s.commit(next)
}

func (s *Store) Issue(req Request, profile Profile, sanText string, days int, previous string) (Certificate, error) {
	return s.IssueWithEKU(req, sanText, days, previous, DefaultEKU(profile, nil))
}

func (s *Store) IssueWithEKU(req Request, sanText string, days int, previous string, usages []string) (Certificate, error) {
	return s.issueWithEKU(req, sanText, days, previous, usages, false)
}
func (s *Store) issueWithEKU(req Request, sanText string, days int, previous string, usages []string, acme bool) (Certificate, error) {
	if s.data.OfflineCRLDays != 0 {
		return Certificate{}, errors.New("автономный корень выпускает только сертификаты выпускающих УЦ")
	}
	if !s.Initialized() {
		return Certificate{}, errors.New("сначала создайте УЦ")
	}
	san, err := parseNames(sanText, acme)
	if err != nil {
		return Certificate{}, err
	}
	canonical, identifiers, err := parseEKU(usages)
	if err != nil {
		return Certificate{}, err
	}
	if err := checkUsageSAN(canonical, san); err != nil {
		return Certificate{}, err
	}
	from := nowUTC()
	until := from.AddDate(0, 0, days)
	if days < 1 || days > 397 || until.After(s.data.NotAfter) {
		return Certificate{}, errors.New("срок должен быть от 1 до 397 дней и не превышать срок УЦ")
	}
	next := s.data
	next.Requests = append([]Request(nil), next.Requests...)
	index := -1
	for i, item := range next.Requests {
		if item.ID == req.ID {
			req, index = item, i
			break
		}
	}
	if !req.RejectedAt.IsZero() || (previous == "" && req.IssuedSerial != "") {
		return Certificate{}, errors.New("решение по заявке уже принято")
	}
	parsed, key, algorithm, err := validateCSR(req.DER, acme)
	if err != nil {
		return Certificate{}, err
	}
	if acme {
		subject, err := subjectName(req.CN)
		if err != nil {
			return Certificate{}, err
		}
		parsed.RawSubject = subject.FullBytes
	}
	if previous != "" {
		priorFound := false
		for _, cert := range next.Certificates {
			if cert.External || cert.Serial != previous {
				continue
			}
			old, err := x509.ParseCertificate(cert.DER)
			priorFound = err == nil && bytes.Equal(parsed.RawSubjectPublicKeyInfo, old.RawSubjectPublicKeyInfo)
			break
		}
		if !priorFound {
			return Certificate{}, errors.New("предыдущий сертификат и запрос не соответствуют друг другу")
		}
	}
	for _, cert := range next.Certificates {
		if cert.External || cert.RevokeReason != KeyCompromise {
			continue
		}
		old, err := x509.ParseCertificate(cert.DER)
		if err == nil && bytes.Equal(old.RawSubjectPublicKeyInfo, parsed.RawSubjectPublicKeyInfo) {
			return Certificate{}, errors.New("для скомпрометированного ключа создайте новый ключ и новый CSR")
		}
	}

	serial, err := randomSerial()
	if err != nil {
		return Certificate{}, err
	}
	date := from.Add(-time.Minute)
	if ca, err := x509.ParseCertificate(s.data.CertificateDER); err == nil && date.Before(ca.NotBefore) {
		date = ca.NotBefore
	}
	der, err := issueLeaf(s.data, parsed, key, serial, date, until, identifiers, san, algorithm, s.ocspURL)
	if err != nil {
		return Certificate{}, err
	}
	cert := Certificate{Algorithm: algorithm, Serial: serial.Text(16), RequestID: req.ID, Subject: req.Subject, CN: req.CN,
		SAN: san, Profile: UsageProfile(canonical), ExtendedKeyUsages: canonical, NotBefore: date, NotAfter: until, Previous: previous, DER: der}
	req.Algorithm = algorithm
	if previous == "" {
		req.IssuedSerial = cert.Serial
	}
	if index < 0 {
		next.Requests = append(next.Requests, req)
	} else {
		next.Requests[index] = req
	}
	next.Certificates = append(append([]Certificate(nil), next.Certificates...), cert)
	return cert, s.commit(next)
}

func (s *Store) Revoke(serial string, reason Reason) error {
	switch reason {
	case Unspecified, KeyCompromise, AffiliationChanged, Superseded, CessationOfOperation:
	case CACompromise:
		if s.data.OfflineCRLDays == 0 {
			return errors.New("причина компрометации УЦ применяется на автономном корне")
		}
	default:
		return errors.New("недопустимая причина отзыва")
	}
	next := s.data
	next.Certificates = append([]Certificate(nil), next.Certificates...)
	for i := range next.Certificates {
		cert := &next.Certificates[i]
		if cert.External || cert.Serial != serial {
			continue
		}
		if !cert.RevokedAt.IsZero() {
			return errors.New("сертификат уже отозван")
		}
		cert.RevokedAt, cert.RevokeReason = nowUTC(), reason
		return s.commitCRL(next)
	}
	return errors.New("серийный номер отсутствует в журнале")
}

func (s *Store) RefreshCRL() error { return s.commitCRL(s.data) }

func (s *Store) commitCRL(next record) error {
	return s.commitCRLWithInitial(next, false)
}

func (s *Store) commitCRLWithInitial(next record, allowInitial bool) error {
	if len(next.CertificateDER) == 0 {
		return errors.New("сначала создайте УЦ")
	}
	if next.Imported && next.CRLNumber == 0 && !allowInitial {
		return errors.New("сначала импортируйте исходный CRL этого УЦ")
	}
	now := nowUTC()
	days := 7
	if next.OfflineCRLDays != 0 {
		days = next.OfflineCRLDays
	}
	expires := now.AddDate(0, 0, days)
	if next.NotAfter.Before(expires) {
		expires = next.NotAfter
	}
	if !expires.After(now) {
		return errors.New("срок УЦ истёк")
	}
	entries := append([]pkix.RevokedCertificate(nil), next.Baseline...)
	listed := make(map[string]bool, len(entries))
	for _, item := range entries {
		listed[item.SerialNumber.Text(16)] = true
	}
	for _, cert := range next.Certificates {
		if cert.RevokedAt.IsZero() || listed[cert.Serial] {
			continue
		}
		serial, ok := new(big.Int).SetString(cert.Serial, 16)
		if !ok {
			return errors.New("повреждён серийный номер в журнале")
		}
		item := pkix.RevokedCertificate{SerialNumber: serial, RevocationTime: cert.RevokedAt.UTC()}
		if cert.RevokeReason != Unspecified {
			reason, err := extension(asn1.ObjectIdentifier{2, 5, 29, 21}, false, asn1.Enumerated(cert.RevokeReason))
			if err != nil {
				return err
			}
			item.Extensions = []pkix.Extension{reason}
		}
		entries = append(entries, item)
	}
	next.CRLNumber++
	next.CRLThis, next.CRLNext = now, expires
	crl, err := signRevocationList(next, entries, next.CRLNumber, now, expires)
	if err != nil {
		return err
	}
	next.CRL = crl
	return s.commit(next)
}

func RequestPEM(req Request) []byte    { return pemBytes("CERTIFICATE REQUEST", req.DER) }
func CertificatePEM(der []byte) []byte { return pemBytes("CERTIFICATE", der) }
func CRLPEM(der []byte) []byte         { return pemBytes("X509 CRL", der) }

func RequestBundle(req Request, private []byte) ([]byte, error) {
	var result bytes.Buffer
	archive := zip.NewWriter(&result)
	for _, item := range []struct {
		name string
		data []byte
	}{
		{"tls.key", private},
		{"tls.csr.pem", RequestPEM(req)},
		{"tls.csr.der", req.DER},
	} {
		header := &zip.FileHeader{Name: item.name, Method: zip.Deflate}
		header.SetMode(0600)
		file, err := archive.CreateHeader(header)
		if err != nil {
			return nil, err
		}
		if _, err := file.Write(item.data); err != nil {
			return nil, err
		}
	}
	err := archive.Close()
	return result.Bytes(), err
}

func Save(path string, data []byte) error {
	return saveWithMode(path, data, 0600)
}

func saveWithMode(path string, data []byte, mode os.FileMode) error {
	f, err := createTempFile(filepath.Dir(path), ".cus-gost-", mode)
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, writeErr := f.Write(data)
	if writeErr == nil {
		writeErr = f.Sync()
	}
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return replaceFile(f.Name(), path)
}

// DataDir is the private directory locked for the lifetime of this store.
func (s *Store) DataDir() string { return s.dir }
