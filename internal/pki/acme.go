package pki

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"net/netip"
	"slices"
	"strings"
)

// ACMEIdentifierType accepts only canonical names and addresses. A wildcard
// in policy authorizes just that literal wildcard, never other identifiers.
func ACMEIdentifierType(s string) string {
	if ip, err := netip.ParseAddr(s); err == nil {
		if ip.String() == s && ip.IsGlobalUnicast() && !ip.Is4In6() && ip.Zone() == "" {
			return "ip"
		}
		return ""
	}
	base := strings.TrimPrefix(s, "*.")
	n, err := ParseNames(base)
	if err != nil || len(s) > 253 || len(n.DNS) != 1 || n.DNS[0] != base || !strings.Contains(base, ".") || strings.HasSuffix(base, ".onion") {
		return ""
	}
	return "dns"
}

// ReadACMERequest accepts only the authorized identifiers. Do not copy
// arbitrary subject attributes, URI SANs, EKUs or CA extensions from clients.
func ReadACMERequest(der []byte, authorized []string) (Request, error) {
	bad := errors.New("CSR должен содержать только DNS и IP SAN из заказа и необязательный CN из того же списка")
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
	names, err := acmeSAN(csr.Extensions, authorized)
	if err != nil {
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
	var result Names
	for _, n := range names {
		if _, err := netip.ParseAddr(n); err == nil {
			result.IP = append(result.IP, n)
		} else {
			result.DNS = append(result.DNS, n)
		}
	}
	return Request{ID: Fingerprint(der), DER: der, Subject: "CN=" + cn, CN: cn, Algorithm: alg, CreatedAt: nowUTC(), Profile: Server, SAN: result}, nil
}

// acmeSAN checks the raw GeneralNames too: x509 ignores some SAN types.
func acmeSAN(extensions []pkix.Extension, authorized []string) ([]string, error) {
	bad := errors.New("SAN не соответствует заказу ACME")
	names := []string{}
	for _, ext := range extensions {
		if !ext.Id.Equal(oidSAN) {
			continue
		}
		var sans []asn1.RawValue
		if decode(ext.Value, &sans) != nil {
			return nil, bad
		}
		for _, san := range sans {
			if san.Class != 2 || san.IsCompound {
				return nil, bad
			}
			var name string
			switch san.Tag {
			case 2:
				name = strings.ToLower(string(san.Bytes))
				if ACMEIdentifierType(name) != "dns" {
					return nil, bad
				}
			case 7:
				ip, ok := netip.AddrFromSlice(san.Bytes)
				if !ok || ACMEIdentifierType(ip.String()) != "ip" {
					return nil, bad
				}
				name = ip.String()
			default:
				return nil, bad
			}
			if !slices.Contains(authorized, name) || slices.Contains(names, name) {
				return nil, bad
			}
			names = append(names, name)
		}
	}
	if len(names) != len(authorized) {
		return nil, bad
	}
	return names, nil
}

// Use an order-scoped ID to permit renewals that reuse a CSR. The server
// recovers the committed result by this ID after an interrupted finalization.
func (s *Store) IssueACME(req Request, order string, days int) (Certificate, error) {
	req.ID = ACMERequestID(order)
	req.ValidityDays = days
	return s.issueWithEKU(req, req.SAN.String(), days, "", DefaultEKU(Server, nil), true)
}

func ACMERequestID(order string) string { return Fingerprint([]byte("acme:" + order)) }
