//go:build !gostssl

package gostssl

import "errors"

func DecodePKCS12(_, _ []byte) (Identity, error) {
	return Identity{}, errors.New("импорт PKCS#12 доступен в сборке со встроенной библиотекой ГОСТ")
}

func EncodeTK26(_ Identity, _ []byte) ([]byte, error) {
	return nil, errors.New("экспорт ТК-26 доступен в сборке со встроенной библиотекой ГОСТ")
}
