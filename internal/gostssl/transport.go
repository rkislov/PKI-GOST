//go:build gostssl && cgo

package gostssl

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"

	"github.com/tarantool/go-gostcrypto/streebog"
)

const transportIterations = 10000

var oidCMSData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
var oidStreebog512 = asn1.ObjectIdentifier{1, 2, 643, 7, 1, 1, 2, 3}

type pfxAuthSafe struct {
	Type    asn1.ObjectIdentifier
	Content []byte `asn1:"explicit,tag:0"`
}

type pfxDigest struct {
	Algorithm pkix.AlgorithmIdentifier
	Value     []byte
}

type pfxMac struct {
	Digest     pfxDigest
	Salt       []byte
	Iterations int
}

type pfxWithMAC struct {
	Version  int
	AuthSafe asn1.RawValue
	MAC      pfxMac `asn1:"optional"`
}

func authenticateTransportPFX(encoded, password []byte) ([]byte, error) {
	var pfx pfxWithMAC
	var safe pfxAuthSafe
	rest, err := asn1.Unmarshal(encoded, &pfx)
	if err != nil || len(rest) != 0 || pfx.Version != 3 || len(pfx.MAC.Digest.Value) != 0 {
		return nil, errors.New("библиотека вернула некорректный транспортный контейнер")
	}
	rest, err = asn1.Unmarshal(pfx.AuthSafe.FullBytes, &safe)
	if err != nil || len(rest) != 0 || !safe.Type.Equal(oidCMSData) || len(safe.Content) == 0 {
		return nil, errors.New("в транспортном контейнере отсутствует AuthSafe")
	}
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	// RFC 9548, section 7. Use the last 32 bytes from the 96-byte derivation.
	derived, err := pbkdf2.Key(streebog.New512, string(password), salt, transportIterations, 96)
	if err != nil {
		return nil, err
	}
	defer clear(derived)
	mac := hmac.New(streebog.New512, derived[64:])
	mac.Write(safe.Content)
	pfx.MAC = pfxMac{
		Digest: pfxDigest{Algorithm: pkix.AlgorithmIdentifier{Algorithm: oidStreebog512}, Value: mac.Sum(nil)},
		Salt:   salt, Iterations: transportIterations,
	}
	return asn1.Marshal(pfx)
}
