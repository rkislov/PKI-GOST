package desktop

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"strings"
	"testing"
)

func TestReadableSubject(t *testing.T) {
	name := pkix.Name{Names: []pkix.AttributeTypeAndValue{
		{Type: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: "custom"},
		{Type: asn1.ObjectIdentifier{1, 2, 643, 100, 3}, Value: "00100200345"},
		{Type: asn1.ObjectIdentifier{2, 5, 4, 11}, Value: "Отдел А, Б + В"},
		{Type: asn1.ObjectIdentifier{2, 5, 4, 11}, Value: "Отдел Г"},
		{Type: asn1.ObjectIdentifier{1, 2, 643, 100, 4}, Value: "0123456789"},
		{Type: asn1.ObjectIdentifier{2, 5, 4, 4}, Value: "Орлова"},
		{Type: asn1.ObjectIdentifier{2, 5, 4, 42}, Value: "Анна Сергеевна"},
		{Type: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: "second"},
	}}
	if n := readableName(name); n != "Орлова Анна Сергеевна" || initials(n) != "ОА" {
		t.Fatalf("name %s", n)
	}
	fields := subjectFields(name)
	if len(fields) != 8 || fields[2].value != "Отдел А, Б + В" || fields[3].value != "Отдел Г" || fields[4].value != "0123456789" || fields[5].label != "СНИЛС" || fields[5].value != "00100200345" || fields[6].label != "OID 1.2.3.4" || fields[7].value != "second" {
		t.Fatalf("fields %+v", fields)
	}
	if n := certificateDisplayName(&x509.Certificate{DNSNames: []string{"app.example.test"}}); n != "app.example.test" {
		t.Errorf("fallback %q", n)
	}
}
func TestFullSubjectDN(t *testing.T) {
	oid := asn1.ObjectIdentifier{2, 5, 4, 11}
	raw, err := asn1.Marshal(pkix.RDNSequence{{{Type: oid, Value: "A,B"}, {Type: oid, Value: "C+D"}}})
	if err != nil {
		t.Fatal(err)
	}
	got := distinguishedName(raw, pkix.Name{})
	if !strings.Contains(got, "OU=A\\,B") || !strings.Contains(got, "OU=C\\+D") || !strings.Contains(got, "+OU=") {
		t.Fatal(got)
	}
}
