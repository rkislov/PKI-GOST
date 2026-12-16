package pki

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"time"

	"golang.org/x/crypto/ocsp"
)

// RFC 6960, single CertID, unsigned request. The nonce belongs to the
// ResponseData extensions, not to the per-certificate SingleResponse.
var nonceOID = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 2}

type certID struct {
	Digest    pkix.AlgorithmIdentifier
	Name, Key []byte
	Serial    *big.Int
}
type statusRequest struct {
	TBS struct {
		List       []struct{ ID certID }
		Extensions []pkix.Extension `asn1:"optional,explicit,tag:2"`
	}
}
type statusEntry struct {
	ID     certID
	Status asn1.RawValue
	This   time.Time `asn1:"generalized"`
	Next   time.Time `asn1:"generalized,explicit,tag:0"`
}
type statusData struct {
	Responder  asn1.RawValue
	Produced   time.Time `asn1:"generalized"`
	Entries    []statusEntry
	Extensions []pkix.Extension `asn1:"optional,explicit,tag:1"`
}

func parseStatusRequest(raw []byte) (certID, []pkix.Extension, bool) {
	var req statusRequest
	if decode(raw, &req) != nil || len(req.TBS.List) != 1 {
		return certID{}, nil, false
	}
	// encoding/asn1 otherwise silently drops unparsed trailing sequence fields.
	encoded, err := asn1.Marshal(req)
	if err != nil || !bytes.Equal(encoded, raw) {
		return certID{}, nil, false
	}
	id := req.TBS.List[0].ID
	if id.Serial == nil || id.Serial.Sign() < 0 || id.Serial.BitLen() > 160 {
		return certID{}, nil, false
	}
	if p := id.Digest.Parameters.FullBytes; len(p) != 0 && !bytes.Equal(p, asn1.NullBytes) {
		return certID{}, nil, false
	}
	var echo []pkix.Extension
	for _, ext := range req.TBS.Extensions {
		if ext.Id.Equal(nonceOID) {
			var n []byte
			if echo != nil || decode(ext.Value, &n) != nil || len(n) < 1 || len(n) > 128 {
				return certID{}, nil, false
			}
			echo = []pkix.Extension{ext}
		} else if ext.Critical {
			return certID{}, nil, false
		}
	}
	return id, echo, true
}

func (s *Store) signStatus(data statusData) ([]byte, error) {
	if s.data.Algorithm.IsGOST() {
		return s.data.Algorithm.gostProfile().sign(data, s.data.Private)
	}
	_, signer, err := standardIssuer(s.data)
	if err != nil {
		return nil, err
	}
	der, err := asn1.Marshal(data)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(der)
	var opts crypto.SignerOpts = crypto.SHA256
	digest := h[:]
	var alg pkix.AlgorithmIdentifier
	switch signer.Public().(type) {
	case *rsa.PublicKey:
		alg = pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}, Parameters: asn1.NullRawValue}
	case *ecdsa.PublicKey:
		alg.Algorithm = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	case ed25519.PublicKey:
		alg.Algorithm = asn1.ObjectIdentifier{1, 3, 101, 112}
		digest = der
		opts = crypto.Hash(0)
	default:
		return nil, errors.New("неподдерживаемая подпись OCSP")
	}
	sig, err := signer.Sign(rand.Reader, digest, opts)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(signedObject{asn1.RawValue{FullBytes: der}, alg, bitString(sig)})
}

// OCSPResponse signs only responses about this issuer. A missing journal
// record is never inferred to be good from absence in a CRL.
func (s *Store) OCSPResponse(raw []byte) ([]byte, error) {
	id, echo, ok := parseStatusRequest(raw)
	if !ok {
		return ocsp.MalformedRequestErrorResponse, nil
	}
	var hash func([]byte) []byte
	switch id.Digest.Algorithm.String() {
	case "1.3.14.3.2.26":
		hash = func(b []byte) []byte { h := sha1.Sum(b); return h[:] }
	case "2.16.840.1.101.3.4.2.1":
		hash = func(b []byte) []byte { h := sha256.Sum256(b); return h[:] }
	default:
		return ocsp.MalformedRequestErrorResponse, nil
	}
	ca, err := x509.ParseCertificate(s.data.CertificateDER)
	if err != nil {
		return nil, err
	}
	var pub publicKeyInfo
	if err = decode(ca.RawSubjectPublicKeyInfo, &pub); err != nil {
		return nil, err
	}
	if !bytes.Equal(hash(ca.RawSubject), id.Name) || !bytes.Equal(hash(pub.Key.RightAlign()), id.Key) {
		return ocsp.UnauthorizedErrorResponse, nil
	}
	now := nowUTC()
	next := now.Add(10 * time.Minute)
	for _, limit := range []time.Time{ca.NotAfter, s.data.CRLNext} {
		if limit.Before(next) {
			next = limit
		}
	}
	if now.Before(ca.NotBefore) || !next.After(now) || s.data.CRLThis.After(now) {
		return ocsp.TryLaterErrorResponse, nil
	}
	status := asn1.RawValue{Class: 2, Tag: 2}
	var revoked time.Time
	var reason Reason
	for _, c := range s.data.Certificates {
		if !c.External && c.Serial == id.Serial.Text(16) {
			status.Tag = 0
			revoked, reason = c.RevokedAt, c.RevokeReason
			break
		}
	}
	for _, c := range s.data.Baseline {
		if c.SerialNumber.Cmp(id.Serial) == 0 {
			revoked, reason = c.RevocationTime, revocationReason(c.Extensions)
			break
		}
	}
	if !revoked.IsZero() {
		fields := struct {
			Time   time.Time       `asn1:"generalized"`
			Reason asn1.Enumerated `asn1:"optional,explicit,tag:0"`
		}{revoked.UTC(), asn1.Enumerated(reason)}
		b, err := asn1.MarshalWithParams(fields, "tag:1")
		if err != nil {
			return nil, err
		}
		status = asn1.RawValue{FullBytes: b}
	}
	data := statusData{asn1.RawValue{Class: 2, Tag: 1, IsCompound: true, Bytes: ca.RawSubject}, now, []statusEntry{{id, status, now, next}}, echo}
	body, err := s.signStatus(data)
	if err != nil {
		return nil, err
	}
	type responseBytes struct {
		Type     asn1.ObjectIdentifier
		Response []byte
	}
	return asn1.Marshal(struct {
		Status asn1.Enumerated
		Bytes  responseBytes `asn1:"explicit,tag:0"`
	}{0, responseBytes{asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}, body}})
}
