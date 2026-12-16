package pki

import (
	"encoding/asn1"
	"errors"
	"slices"
	"strings"
)

// ReadACMERequest accepts only the authorized DNS identifiers. Do not copy
// arbitrary subject attributes, URI SANs, EKUs or CA extensions from clients.
func ReadACMERequest(der []byte, authorized []string) (Request, error) {
	bad := errors.New("CSR должен содержать только DNS SAN из заказа и необязательный CN из того же списка")
	if len(authorized) == 0 || len(der) > 128*1024 {
		return Request{}, bad
	}
	csr, _, alg, err := validateCSR(der, true)
	if err != nil {
		return Request{}, err
	}
	for _, attr := range csr.Subject.Names {
		if !attr.Type.Equal(asn1.ObjectIdentifier{2, 5, 4, 3}) || len(csr.Subject.Names) > 1 {
			return Request{}, bad
		}
	}
	names := []string{}
	for _, ext := range csr.Extensions {
		if !ext.Id.Equal(oidSAN) {
			continue
		}
		var sans []asn1.RawValue
		if decode(ext.Value, &sans) != nil {
			return Request{}, bad
		}
		for _, san := range sans {
			dns := strings.ToLower(string(san.Bytes))
			if san.Class != 2 || san.Tag != 2 || san.IsCompound || !slices.Contains(authorized, dns) || slices.Contains(names, dns) {
				return Request{}, bad
			}
			names = append(names, dns)
		}
	}
	if len(names) != len(authorized) {
		return Request{}, bad
	}
	cn := strings.ToLower(csr.Subject.CommonName)
	if cn == "" {
		cn = names[0]
	}
	if !slices.Contains(names, cn) {
		return Request{}, bad
	}
	if _, err = subjectName(cn); err != nil {
		return Request{}, err
	}
	return Request{ID: Fingerprint(der), DER: der, Subject: "CN=" + cn, CN: cn, Algorithm: alg, CreatedAt: nowUTC(), Profile: Server, SAN: Names{DNS: names}}, nil
}

// Use an order-scoped ID to permit renewals that reuse a CSR. The server
// recovers the committed result by this ID after an interrupted finalization.
func (s *Store) IssueACME(req Request, order string, days int) (Certificate, error) {
	req.ID = ACMERequestID(order)
	req.ValidityDays = days
	return s.issueWithEKU(req, req.SAN.String(), days, "", DefaultEKU(Server, nil), true)
}

func ACMERequestID(order string) string { return Fingerprint([]byte("acme:" + order)) }
