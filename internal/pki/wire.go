package pki

import (
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"time"
	"unicode"

	"github.com/tarantool/go-gostcrypto/gost3410curves"
	"github.com/tarantool/go-gostcrypto/gost3410sign"
	"github.com/tarantool/go-gostcrypto/streebog"
)

var (
	oidKey       = asn1.ObjectIdentifier{1, 2, 643, 7, 1, 1, 1, 1}
	oidSign      = asn1.ObjectIdentifier{1, 2, 643, 7, 1, 1, 3, 2}
	oidHash      = asn1.ObjectIdentifier{1, 2, 643, 7, 1, 1, 2, 2}
	oidCurve     = asn1.ObjectIdentifier{1, 2, 643, 7, 1, 2, 1, 1, 1}
	oidExtension = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 14}
	oidSAN       = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidEKU       = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidClient    = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 2}
	oidServer    = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}
	signatureAlg = pkix.AlgorithmIdentifier{Algorithm: oidSign}
)

type publicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	Key       asn1.BitString
}

type requestInfo struct {
	Version    int
	Subject    asn1.RawValue
	PublicKey  publicKeyInfo
	Attributes []asn1.RawValue `asn1:"tag:0,set"`
}

type signedObject struct {
	TBS       asn1.RawValue
	Algorithm pkix.AlgorithmIdentifier
	Signature asn1.BitString
}

type certificateInfo struct {
	Version    int `asn1:"explicit,tag:0"`
	Serial     *big.Int
	Algorithm  pkix.AlgorithmIdentifier
	Issuer     asn1.RawValue
	Validity   struct{ NotBefore, NotAfter time.Time }
	Subject    asn1.RawValue
	PublicKey  publicKeyInfo
	Extensions []pkix.Extension `asn1:"explicit,tag:3"`
}

type crlInfo struct {
	Version    int
	Algorithm  pkix.AlgorithmIdentifier
	Issuer     asn1.RawValue
	ThisUpdate time.Time
	NextUpdate time.Time
	Revoked    []pkix.RevokedCertificate `asn1:"optional"`
	Extensions []pkix.Extension          `asn1:"explicit,tag:0"`
}

type keyPair struct {
	private []byte
	public  publicKeyInfo
}

func decode(der []byte, target any) error {
	rest, err := asn1.Unmarshal(der, target)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return errors.New("лишние данные после DER")
	}
	return nil
}

func newKey() (keyPair, error) {
	curve, err := gost3410curves.CurveByOID(oidCurve.String())
	if err != nil {
		return keyPair{}, err
	}
	d, err := scalar(curve)
	if err != nil {
		return keyPair{}, err
	}
	return gostKeyPair(curve, d)
}

func gostKeyPair(curve *gost3410curves.Curve, d *big.Int) (keyPair, error) {
	if d.Sign() <= 0 || d.Cmp(curve.Q) >= 0 {
		return keyPair{}, errors.New("закрытый ключ вне диапазона ГОСТ")
	}
	private := d.FillBytes(make([]byte, curve.PointSize()))
	reverse(private)
	raw := derivePublic(curve, private)
	if len(raw) != 64 {
		return keyPair{}, errors.New("не удалось создать открытый ключ ГОСТ")
	}
	keyDER, err := asn1.Marshal(raw)
	if err != nil {
		return keyPair{}, err
	}
	parameters, err := asn1.Marshal([]asn1.ObjectIdentifier{oidCurve})
	return keyPair{private, publicKeyInfo{
		pkix.AlgorithmIdentifier{Algorithm: oidKey, Parameters: asn1.RawValue{FullBytes: parameters}},
		bitString(keyDER),
	}}, err
}

func scalar(curve *gost3410curves.Curve) (*big.Int, error) {
	max := new(big.Int).Sub(curve.Q, big.NewInt(1))
	n, err := rand.Int(rand.Reader, max)
	if err != nil {
		return nil, err
	}
	return n.Add(n, big.NewInt(1)), nil
}

func (key keyPair) pkcs8() ([]byte, error) {
	return asn1.Marshal(struct {
		Version   int
		Algorithm pkix.AlgorithmIdentifier
		Private   []byte
	}{0, key.public.Algorithm, key.private})
}

func publicMaterial(info publicKeyInfo) (*gost3410curves.Curve, []byte, error) {
	var parameters []asn1.ObjectIdentifier
	if !info.Algorithm.Algorithm.Equal(oidKey) ||
		decode(info.Algorithm.Parameters.FullBytes, &parameters) != nil ||
		(len(parameters) != 1 && len(parameters) != 2) ||
		(len(parameters) == 2 && !parameters[1].Equal(oidHash)) {
		return nil, nil, errors.New("ожидается открытый ключ ГОСТ Р 34.10-2012/256")
	}
	return checkedGOSTPoint(info, parameters[0], 32)
}

func checkedGOSTPoint(info publicKeyInfo, oid asn1.ObjectIdentifier, size int) (*gost3410curves.Curve, []byte, error) {
	curve, err := gost3410curves.CurveByOID(oid.String())
	var raw []byte
	if err != nil || curve.PointSize() != size || info.Key.BitLength != len(info.Key.Bytes)*8 ||
		decode(info.Key.Bytes, &raw) != nil || len(raw) != 2*size {
		return nil, nil, errors.New("недопустимые параметры открытого ключа ГОСТ")
	}
	coords := bytes.Clone(raw)
	reverse(coords[:size])
	reverse(coords[size:])
	point := gost3410curves.Point{X: new(big.Int).SetBytes(coords[:size]), Y: new(big.Int).SetBytes(coords[size:])}
	if point.X.Cmp(curve.P) >= 0 || point.Y.Cmp(curve.P) >= 0 ||
		!curve.IsOnCurve(point) || !curve.ScalarMult(curve.Q, point).IsInfinity() {
		return nil, nil, errors.New("открытый ключ вне группы ГОСТ")
	}
	return curve, raw, nil
}

func derivePublic(curve *gost3410curves.Curve, private []byte) []byte {
	return gost3410sign.PublicKeyRaw(curve, private)
}

func reverse(data []byte) {
	for l, r := 0, len(data)-1; l < r; l, r = l+1, r-1 {
		data[l], data[r] = data[r], data[l]
	}
}

func gostDigest(tbs []byte) [32]byte {
	digest := streebog.Sum256(tbs)
	// Streebog returns bytes in wire order. SignDigest reads the scalar big-endian.
	reverse(digest[:])
	return digest
}

func sign(tbs any, private []byte) ([]byte, error) {
	der, err := asn1.Marshal(tbs)
	if err != nil {
		return nil, err
	}
	curve, err := gost3410curves.CurveByOID(oidCurve.String())
	if err != nil {
		return nil, err
	}
	digest := gostDigest(der)
	for range 8 {
		k, err := scalar(curve)
		if err != nil {
			return nil, err
		}
		signature := gost3410sign.SignDigest(curve, private, digest[:], k.FillBytes(make([]byte, 32)))
		if signature != nil {
			return asn1.Marshal(signedObject{asn1.RawValue{FullBytes: der}, signatureAlg, bitString(signature)})
		}
	}
	return nil, errors.New("не удалось создать подпись ГОСТ")
}

func bitString(data []byte) asn1.BitString {
	return asn1.BitString{Bytes: data, BitLength: len(data) * 8}
}

func subjectName(cn string) (asn1.RawValue, error) {
	cn = strings.TrimSpace(cn)
	if cn == "" || len([]rune(cn)) > 64 || strings.ContainsFunc(cn, unicode.IsControl) {
		return asn1.RawValue{}, errors.New("укажите CN длиной от 1 до 64 символов")
	}
	der, err := asn1.Marshal(pkix.Name{CommonName: cn}.ToRDNSequence())
	return asn1.RawValue{FullBytes: der}, err
}

func extension(oid asn1.ObjectIdentifier, critical bool, value any) (pkix.Extension, error) {
	der, err := asn1.Marshal(value)
	return pkix.Extension{Id: oid, Critical: critical, Value: der}, err
}

type extensionSet struct {
	items []pkix.Extension
	err   error
}

func (set *extensionSet) add(oid asn1.ObjectIdentifier, critical bool, value any) {
	if set.err == nil {
		var item pkix.Extension
		item, set.err = extension(oid, critical, value)
		set.items = append(set.items, item)
	}
}

func keyID(info publicKeyInfo) []byte {
	// RFC 5280 method 1. SHA-1 identifies a public key here, never signs it.
	id := sha1.Sum(info.Key.Bytes)
	return id[:]
}

func issueCertificate(subject, issuer asn1.RawValue, subjectKey, issuerKey publicKeyInfo,
	serial *big.Int, from, until time.Time, private []byte, pathLen int, eku []asn1.ObjectIdentifier, san Names, crlURI, ocspURL string) ([]byte, error) {
	var extensions extensionSet
	ca := pathLen >= 0
	extensions.add(asn1.ObjectIdentifier{2, 5, 29, 19}, true, struct {
		CA      bool `asn1:"optional"`
		PathLen int  `asn1:"optional,default:-1"`
	}{ca, pathLen})
	bits, length := byte(0x80), 1
	if ca {
		bits, length = 0x06, 7 // keyCertSign, cRLSign
	} else {
		extensions.add(oidEKU, false, eku)
		if len(san.DNS)+len(san.IP) != 0 {
			extensions.add(oidSAN, false, san.generalNames())
		}
	}
	if ocspURL != "" && !ca {
		type access struct {
			Method   asn1.ObjectIdentifier
			Location asn1.RawValue
		}
		extensions.add(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 1}, false, []access{{asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1}, asn1.RawValue{Class: 2, Tag: 6, Bytes: []byte(ocspURL)}}})
	}
	if crlURI != "" {
		points, err := crlPoint(crlURI)
		if err != nil {
			return nil, err
		}
		extensions.add(asn1.ObjectIdentifier{2, 5, 29, 31}, false, points)
	}
	extensions.add(asn1.ObjectIdentifier{2, 5, 29, 15}, true, asn1.BitString{Bytes: []byte{bits}, BitLength: length})
	extensions.add(asn1.ObjectIdentifier{2, 5, 29, 14}, false, keyID(subjectKey))
	extensions.add(asn1.ObjectIdentifier{2, 5, 29, 35}, false, authorityKeyID{keyID(issuerKey)})
	if extensions.err != nil {
		return nil, extensions.err
	}
	return sign(certificateInfo{2, serial, signatureAlg, issuer, struct{ NotBefore, NotAfter time.Time }{from, until},
		subject, subjectKey, extensions.items}, private)
}

type distributionPoint struct {
	Name asn1.RawValue
}

func crlPoint(uri string) ([]distributionPoint, error) {
	uriDER, err := asn1.Marshal(asn1.RawValue{Class: 2, Tag: 6, Bytes: []byte(uri)})
	if err != nil {
		return nil, err
	}
	fullName, err := asn1.Marshal(asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: uriDER})
	if err != nil {
		return nil, err
	}
	return []distributionPoint{{asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: fullName}}}, nil
}

type authorityKeyID struct {
	ID []byte `asn1:"tag:0"`
}

func makeCRL(issuer asn1.RawValue, key publicKeyInfo, private []byte, entries []pkix.RevokedCertificate,
	number int64, now, next time.Time) ([]byte, error) {
	var extensions extensionSet
	extensions.add(asn1.ObjectIdentifier{2, 5, 29, 35}, false, authorityKeyID{keyID(key)})
	extensions.add(asn1.ObjectIdentifier{2, 5, 29, 20}, false, big.NewInt(number))
	if extensions.err != nil {
		return nil, extensions.err
	}
	return sign(crlInfo{1, signatureAlg, issuer, now, next, entries, extensions.items}, private)
}

func verifyRequest(der []byte) (*x509.CertificateRequest, publicKeyInfo, error) {
	bad := func(err error) (*x509.CertificateRequest, publicKeyInfo, error) {
		return nil, publicKeyInfo{}, fmt.Errorf("некорректный PKCS#10: %w", err)
	}
	var envelope signedObject
	if err := decode(der, &envelope); err != nil {
		return bad(err)
	}
	params := envelope.Algorithm.Parameters.FullBytes
	if !envelope.Algorithm.Algorithm.Equal(oidSign) ||
		(len(params) != 0 && !bytes.Equal(params, []byte{5, 0})) || envelope.Signature.BitLength != 512 {
		return bad(errors.New("ожидается подпись ГОСТ Р 34.10-2012/256"))
	}
	var inner requestInfo
	if err := decode(envelope.TBS.FullBytes, &inner); err != nil {
		return bad(err)
	}
	if inner.Version != 0 {
		return bad(errors.New("неподдерживаемая версия PKCS#10"))
	}
	curve, raw, err := publicMaterial(inner.PublicKey)
	if err != nil {
		return bad(err)
	}
	digest := gostDigest(envelope.TBS.FullBytes)
	if !gost3410sign.VerifyDigest(curve, raw, digest[:], envelope.Signature.Bytes) {
		return bad(errors.New("подпись запроса не прошла проверку"))
	}
	request, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return bad(err)
	}
	if _, err := subjectName(request.Subject.CommonName); err != nil {
		return bad(err)
	}
	return request, inner.PublicKey, nil
}

func pemBytes(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func (names Names) generalNames() []asn1.RawValue {
	var result []asn1.RawValue
	for _, name := range names.DNS {
		result = append(result, asn1.RawValue{Class: 2, Tag: 2, Bytes: []byte(name)})
	}
	for _, name := range names.IP {
		ip := net.ParseIP(name)
		raw := ip.To4()
		if raw == nil {
			raw = ip.To16()
		}
		result = append(result, asn1.RawValue{Class: 2, Tag: 7, Bytes: raw})
	}
	return result
}
