package pki

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

const (
	ServerAuthOID      = "1.3.6.1.5.5.7.3.1"
	ClientAuthOID      = "1.3.6.1.5.5.7.3.2"
	CodeSigningOID     = "1.3.6.1.5.5.7.3.3"
	EmailProtectionOID = "1.3.6.1.5.5.7.3.4"
)

// DefaultEKU preserves the implicit single usage of presets and records saved
// before explicit EKU settings were introduced.
func DefaultEKU(profile Profile, stored []string) []string {
	if stored != nil {
		return stored
	}
	switch profile {
	case Server:
		return []string{ServerAuthOID}
	case Client:
		return []string{ClientAuthOID}
	default:
		return nil
	}
}

func UsageProfile(usages []string) Profile {
	if slices.Contains(usages, ServerAuthOID) {
		return Server
	}
	if slices.Contains(usages, ClientAuthOID) {
		return Client
	}
	return ""
}

func parseEKU(values []string) ([]string, []asn1.ObjectIdentifier, error) {
	if len(values) == 0 {
		return nil, nil, errors.New("выберите хотя бы одно назначение или добавьте свой OID")
	}
	canonical := make([]string, 0, min(len(values), 32))
	identifiers := make([]asn1.ObjectIdentifier, 0, cap(canonical))
	seen := make(map[string]bool)
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		if seen[value] {
			continue
		}
		if len(identifiers) == 32 {
			return nil, nil, errors.New("в Extended Key Usage допускается до 32 разных OID")
		}
		identifier, err := parseOID(value)
		if err != nil {
			return nil, nil, err
		}
		seen[value] = true
		canonical = append(canonical, value)
		identifiers = append(identifiers, identifier)
	}
	return canonical, identifiers, nil
}

func parseOID(value string) (asn1.ObjectIdentifier, error) {
	invalid := func() error {
		return fmt.Errorf("некорректный OID %q. Ожидается номер вида 1.2.3.4", value)
	}
	if len(value) > 160 {
		return nil, errors.New("OID длиннее 160 символов")
	}
	arcs := strings.Split(value, ".")
	if len(arcs) < 2 {
		return nil, invalid()
	}
	oid := make(asn1.ObjectIdentifier, len(arcs))
	for i, arc := range arcs {
		if arc == "" || (len(arc) > 1 && arc[0] == '0') || strings.IndexFunc(arc, func(r rune) bool {
			return r < '0' || r > '9'
		}) >= 0 {
			return nil, invalid()
		}
		n, err := strconv.ParseUint(arc, 10, 31)
		if err != nil {
			return nil, invalid()
		}
		oid[i] = int(n)
	}
	// The Go DER decoder bounds each encoded subidentifier to a signed
	// 32-bit value. The first subidentifier combines the first two arcs.
	if oid[0] > 2 || (oid[0] < 2 && oid[1] > 39) || (oid[0] == 2 && oid[1] > (1<<31)-1-80) {
		return nil, invalid()
	}
	return oid, nil
}

func AllowsSAN(usages []string) bool {
	return slices.Contains(usages, ServerAuthOID) || !slices.Contains(usages, ClientAuthOID)
}

func checkUsageSAN(usages []string, san Names) error {
	hasNames := len(san.DNS)+len(san.IP) != 0
	if slices.Contains(usages, ServerAuthOID) && !hasNames {
		return errors.New("для serverAuth укажите хотя бы одно DNS-имя или IP в SAN")
	}
	if hasNames && !AllowsSAN(usages) {
		return errors.New("для клиентского сертификата без serverAuth профиль УЦ исключает SAN")
	}
	return nil
}

// readEKU reports the actual extension, including OIDs unknown to crypto/x509.
// It is used for inspection, never to authorize options from an external CSR.
func readEKU(extensions []pkix.Extension) []string {
	for _, ext := range extensions {
		if ext.Id.Equal(oidEKU) {
			var identifiers []asn1.ObjectIdentifier
			if decode(ext.Value, &identifiers) != nil {
				return nil
			}
			usages := make([]string, 0, len(identifiers))
			for _, identifier := range identifiers {
				usages = append(usages, identifier.String())
			}
			return usages
		}
	}
	return nil
}
