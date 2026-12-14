package pki

import (
	"crypto/sha256"
	"embed"
	"fmt"
)

//go:embed catalog/*.cer
var officialFiles embed.FS

type OfficialCA struct {
	Name, Edition, Source, CRLURL string
	DER                           []byte
}

func (c OfficialCA) Fingerprint() string { return fmt.Sprintf("%x", sha256.Sum256(c.DER)) }

const (
	taxSource      = "https://www.nalog.gov.ru/rn77/related_activities/ucfns/ccenter_res/"
	treasurySource = "https://roskazna.gov.ru/gis/udostoveryayushchij-centr/kornevye-sertifikaty"
	bankSource     = "https://cbr.ru/certification_center_br/resursy_udostoveryayuschego_centra/"
)

func OfficialCatalog() []OfficialCA {
	var catalog []OfficialCA
	for _, item := range []struct{ name, edition, source, file, crl string }{
		{"Минцифры России", "ГУЦ · 2026", taxSource, "guc26", "http://crl.gosuslugi.ru/cdp/guc2026.crl"},
		{"Минцифры России", "ГУЦ · 2022", taxSource, "guc22", "http://crl.gosuslugi.ru/cdp/guc2022.crl"},
		{"Минкомсвязь России", "ГУЦ · 2021", "http://reestr-pki.ru/cdp/guc2021.crt", "guc21", "http://reestr-pki.ru/cdp/guc2021.crl"},
		{"Федеральное казначейство", "УЦ ФК · 2026", treasurySource, "fk26", "http://crl.roskazna.ru/crl/ucfk_2026.crl"},
		{"Федеральное казначейство", "УЦ ФК · 2026, второй сертификат", treasurySource, "fk26-1", "http://crl.roskazna.ru/crl/ucfk_2026_1.crl"},
		{"Банк России", "УЦ Банка России · 2025", bankSource, "cbr25", "http://crl1.ca.cbr.ru/aucbr-F2F41239BBBBD2F5A5BB37E873CDD17197840033.crl"},
		{"Банк России", "УЦ Банка России · 2023", bankSource, "cbr23", "http://crl1.ca.cbr.ru/aucbr-D944F67B23B815C9803690ECFE34B2C5F09652A2.crl"},
		{"Банк России", "УЦ Банка России · 2021", bankSource, "cbr21", "http://crl1.ca.cbr.ru/aucbr-E32A8B7149692178FBDE279355947A99E4B04AA4.crl"},
	} {
		der, err := officialFiles.ReadFile("catalog/" + item.file + ".cer")
		if err != nil {
			panic(err) // The paths above refer to checked-in, embedded files.
		}
		catalog = append(catalog, OfficialCA{item.name, item.edition, item.source, item.crl, der})
	}
	return catalog
}
