package pki

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"slices"
)

var (
	oidCRLDistribution = asn1.ObjectIdentifier{2, 5, 29, 31}
	oidCRLScope        = asn1.ObjectIdentifier{2, 5, 29, 28}
	oidDeltaCRL        = asn1.ObjectIdentifier{2, 5, 29, 27}
)

// servesDistributionPoint implements direct, all-reasons CRL scopes with URI
// full names and optional end-entity/CA constraints (RFC 5280, 5.2.5 and 6.3.3).
func servesDistributionPoint(cert *x509.Certificate, value []byte) bool {
	var fields []asn1.RawValue
	if decode(value, &fields) != nil || len(fields) == 0 {
		return false
	}
	var previous = -1
	for _, field := range fields {
		if field.Class != asn1.ClassContextSpecific || field.Tag <= previous {
			return false
		}
		previous = field.Tag
		switch field.Tag {
		case 0:
			if !matchesPoint(cert, pointURIs(field)) {
				return false
			}
		case 1, 2:
			if cert.Version != 3 || field.IsCompound || !bytes.Equal(field.Bytes, []byte{0xff}) ||
				(field.Tag == 2) != cert.IsCA {
				return false
			}
		default:
			// Partial reason coverage, indirect lists and attribute certificates
			// are not enough to determine the status of an X.509 certificate.
			return false
		}
	}
	return true
}

func matchesPoint(cert *x509.Certificate, uris []string) bool {
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(oidCRLDistribution) {
			continue
		}
		var points [][]asn1.RawValue
		if decode(ext.Value, &points) != nil {
			return false
		}
		for _, fields := range points {
			// The CRL is direct and covers all reasons. Skip distribution points
			// that name another CRL issuer or specify a reasons restriction.
			if len(fields) != 1 {
				continue
			}
			for _, uri := range pointURIs(fields[0]) {
				if slices.Contains(uris, uri) {
					return true
				}
			}
		}
	}
	return false
}

func pointURIs(field asn1.RawValue) []string {
	var fullName asn1.RawValue
	if !field.IsCompound || field.Class != asn1.ClassContextSpecific || field.Tag != 0 ||
		decode(field.Bytes, &fullName) != nil || !fullName.IsCompound || fullName.Class != asn1.ClassContextSpecific ||
		fullName.Tag != 0 {
		return nil
	}
	var uris []string
	for data := fullName.Bytes; len(data) != 0; {
		var name asn1.RawValue
		rest, err := asn1.Unmarshal(data, &name)
		if err != nil {
			return nil
		}
		if name.Class == asn1.ClassContextSpecific && name.Tag == 6 && !name.IsCompound && len(name.Bytes) > 0 {
			uris = append(uris, string(name.Bytes))
		}
		data = rest
	}
	return uris
}
