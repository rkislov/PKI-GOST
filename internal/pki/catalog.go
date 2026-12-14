package pki

import (
	"crypto/sha256"
	"embed"
	"fmt"
)

//go:embed catalog/*.cer
var officialFiles embed.FS

type OfficialCA struct {
	Name, Edition, Source string
	DER                   []byte
}

func (c OfficialCA) Fingerprint() string { return fmt.Sprintf("%x", sha256.Sum256(c.DER)) }

const (
	taxSource      = "https://www.nalog.gov.ru/rn77/related_activities/ucfns/ccenter_res/"
	treasurySource = "https://roskazna.gov.ru/gis/udostoveryayushchij-centr/kornevye-sertifikaty"
	bankSource     = "https://cbr.ru/certification_center_br/resursy_udostoveryayuschego_centra/"
)

func OfficialCatalog() []OfficialCA {
	var catalog []OfficialCA
	for _, item := range []struct{ name, edition, source, file string }{
		{"Минцифры России", "ГУЦ · 2026", taxSource, "guc26"},
		{"Минцифры России", "ГУЦ · 2022", taxSource, "guc22"},
		{"Минкомсвязь России", "ГУЦ · 2021", "http://reestr-pki.ru/cdp/guc2021.crt", "guc21"},
		{"Федеральное казначейство", "УЦ ФК · 2026", treasurySource, "fk26"},
		{"Федеральное казначейство", "УЦ ФК · 2026, второй сертификат", treasurySource, "fk26-1"},
		{"Банк России", "УЦ Банка России · 2025", bankSource, "cbr25"},
		{"Банк России", "УЦ Банка России · 2023", bankSource, "cbr23"},
		{"Банк России", "УЦ Банка России · 2021", bankSource, "cbr21"},
	} {
		der, err := officialFiles.ReadFile("catalog/" + item.file + ".cer")
		if err != nil {
			panic(err) // The paths above refer to checked-in, embedded files.
		}
		catalog = append(catalog, OfficialCA{item.name, item.edition, item.source, der})
	}
	return catalog
}
