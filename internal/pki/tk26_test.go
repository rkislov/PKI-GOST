//go:build gostssl && cgo

package pki

import (
	"bytes"
	"encoding/asn1"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestExportTK26(t *testing.T) {
	t.Setenv("GOST_PBE_HMAC", "md_gost94")
	store, err := Open(filepath.Join(t.TempDir(), "authority"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.InitializeWithAlgorithm("TK26 fixture", 30, "", GOST); err != nil {
		t.Fatal(err)
	}
	keyPEM, err := store.PrivateKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	key, _ := pem.Decode(keyPEM)
	bundle := &PFX{certificates: [][]byte{store.Authority().CertificateDER}, privateKey: key.Bytes}
	defer bundle.Close()
	verifyTK26RoundTrip(t, bundle)
}

func verifyTK26RoundTrip(t *testing.T, input *PFX) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "transport.pfx")
	password := []byte("тест-transport-42")
	if err := input.SaveTK26(path, nil); err == nil {
		t.Fatal("exported PFX without password")
	}
	if err := input.SaveTK26(path, password); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var pfx struct {
		Version  int
		AuthSafe asn1.RawValue
		MAC      struct {
			Digest struct {
				Algorithm asn1.RawValue
				Value     []byte
			}
			Salt       []byte
			Iterations int
		}
	}
	oidStreebog := asn1.ObjectIdentifier{1, 2, 643, 7, 1, 1, 2, 3}
	oidDER, err := asn1.Marshal(oidStreebog)
	if err != nil {
		t.Fatal(err)
	}
	if err := decode(data, &pfx); err != nil || pfx.Version != 3 ||
		!bytes.Equal(pfx.MAC.Digest.Algorithm.Bytes, oidDER) ||
		len(pfx.MAC.Digest.Value) != 64 || len(pfx.MAC.Salt) != 32 || pfx.MAC.Iterations != 10000 {
		t.Fatalf("unexpected TK-26 MacData: version %d, digest %x, salt length %d, iterations %d, error %v",
			pfx.Version, pfx.MAC.Digest.Algorithm.Bytes, len(pfx.MAC.Salt), pfx.MAC.Iterations, err)
	}
	assertTransportEncryption(t, pfx.AuthSafe.FullBytes)
	if _, err := OpenPFX(path, []byte("wrong")); err == nil {
		t.Fatal("export accepted incorrect password")
	}
	output, err := OpenPFX(path, password)
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	for _, cert := range input.certificates {
		found := false
		for _, candidate := range output.certificates {
			if bytes.Equal(cert, candidate) {
				found = true
				break
			}
		}
		if !found {
			t.Fatal("export lost a certificate from the source PFX")
		}
	}
	if !bytes.Equal(input.CertificateDER(), output.CertificateDER()) || !bytes.Equal(input.privateKey, output.privateKey) {
		t.Fatal("export changed the certificate or private key")
	}
}

func assertTransportEncryption(t *testing.T, der []byte) {
	t.Helper()
	type contentInfo struct {
		Type  asn1.ObjectIdentifier
		Value asn1.RawValue `asn1:"explicit,tag:0"`
	}
	type algorithmIdentifier struct {
		OID        asn1.ObjectIdentifier
		Parameters asn1.RawValue
	}
	type encryptedPrivateKey struct {
		Algorithm algorithmIdentifier
		Data      []byte
	}
	var authSafe contentInfo
	var encodedSafes []byte
	var safes []contentInfo
	if decode(der, &authSafe) != nil || decode(authSafe.Value.Bytes, &encodedSafes) != nil ||
		decode(encodedSafes, &safes) != nil || len(safes) != 2 {
		t.Fatal("expected independent encrypted certificate and private key SafeContents")
	}
	var encryptedSafe struct {
		Version int
		Content struct {
			Type      asn1.ObjectIdentifier
			Algorithm algorithmIdentifier
			Data      asn1.RawValue
		}
	}
	if decode(safes[0].Value.Bytes, &encryptedSafe) != nil {
		t.Fatal("certificate SafeContents are not encrypted")
	}

	var encodedBags []byte
	var bags []contentInfo
	var encryptedKey encryptedPrivateKey
	if decode(safes[1].Value.Bytes, &encodedBags) != nil || decode(encodedBags, &bags) != nil || len(bags) != 1 ||
		decode(bags[0].Value.Bytes, &encryptedKey) != nil || len(encryptedKey.Data) == 0 {
		t.Fatal("private key is not a PKCS8ShroudedKeyBag")
	}

	for _, alg := range []algorithmIdentifier{encryptedSafe.Content.Algorithm, encryptedKey.Algorithm} {
		var params struct {
			KDF    algorithmIdentifier
			Cipher algorithmIdentifier
		}
		var pbkdf struct {
			Salt       []byte
			Iterations int
			KeyLength  int `asn1:"optional"`
			PRF        algorithmIdentifier
		}
		var ukm struct{ Value []byte }
		if alg.OID.String() != "1.2.840.113549.1.5.13" ||
			decode(alg.Parameters.FullBytes, &params) != nil ||
			params.KDF.OID.String() != "1.2.840.113549.1.5.12" ||
			decode(params.KDF.Parameters.FullBytes, &pbkdf) != nil ||
			pbkdf.PRF.OID.String() != "1.2.643.7.1.1.4.2" || pbkdf.Iterations != 10000 ||
			len(pbkdf.Salt) < 8 || len(pbkdf.Salt) > 32 ||
			params.Cipher.OID.String() != "1.2.643.7.1.1.5.2.1" ||
			decode(params.Cipher.Parameters.FullBytes, &ukm) != nil || len(ukm.Value) != 16 {
			t.Fatalf("unexpected PBES2 parameters: KDF %s, PRF %s, cipher %s, ukm length %d", params.KDF.OID, pbkdf.PRF.OID, params.Cipher.OID, len(ukm.Value))
		}
	}
}
