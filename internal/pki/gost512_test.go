package pki

import (
	"encoding/asn1"
	"testing"
)

func TestACMEGOST512RejectsMismatchedParameters(t *testing.T) {
	key, err := gost512.newKey()
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"test.example.org"}
	der, err := (&ACMEGOSTKey{pair: key}).CSR(names)
	if err != nil {
		t.Fatal(err)
	}
	var signed signedObject
	if err := decode(der, &signed); err != nil {
		t.Fatal(err)
	}
	if len(signed.Signature.Bytes) != 128 || !signed.Algorithm.Algorithm.Equal(gost512.signature) {
		t.Fatal("expected GOST-512 signature")
	}
	var info requestInfo
	if err := decode(signed.TBS.FullBytes, &info); err != nil {
		t.Fatal(err)
	}
	reject := func(der []byte, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ReadACMERequest(der, names); err == nil {
			t.Fatal("accepted mismatched GOST CSR")
		}
	}
	t.Run("signature", func(t *testing.T) {
		wrong := signed
		wrong.Algorithm = gost256.sigAlg()
		der, err := asn1.Marshal(wrong)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ReadACMERequest(der, names); err == nil {
			t.Fatal("accepted GOST-256 signature OID")
		}
	})
	if _, err := gost512.sign(info, key.private[:32]); err == nil {
		t.Fatal("accepted short private key")
	}
	// Re-sign the modified request so that signature corruption cannot mask a parameter error.
	for _, params := range [][]asn1.ObjectIdentifier{{gost256.curve, gost512.hash}, {gost512.curve, gost256.hash}} {
		wrong := info
		paramDER, err := asn1.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		wrong.PublicKey.Algorithm.Parameters = asn1.RawValue{FullBytes: paramDER}
		reject(gost512.sign(wrong, key.private))
	}
	info.PublicKey.Algorithm.Algorithm = gost256.key
	reject(gost512.sign(info, key.private))
}
