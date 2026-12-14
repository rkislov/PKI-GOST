//go:build gostssl && cgo

package gostssl

/*
#include <stdlib.h>
#include "pkcs12.h"
*/
import "C"

import (
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"
	"sync"
	"unicode/utf8"
	"unsafe"
)

var initialize = sync.OnceValue(func() bool { return C.edi_gostssl_init() == 1 })

func validPassword(password []byte) bool {
	return len(password) <= 1024 && bytes.IndexByte(password, 0) < 0 && utf8.Valid(password)
}

func DecodePKCS12(data, password []byte) (Identity, error) {
	if len(data) == 0 || len(data) > 1024*1024 {
		return Identity{}, errors.New("файл PKCS#12 пуст или превышает 1 МиБ")
	}
	if !validPassword(password) {
		return Identity{}, errors.New("недопустимый пароль PKCS#12")
	}
	if !initialize() {
		return Identity{}, errors.New("не удалось загрузить встроенную библиотеку ГОСТ")
	}

	secret := make([]byte, len(password)+1)
	defer clear(secret)
	copy(secret, password)
	var out *C.BIO
	var detail [200]C.char
	code := C.edi_decode_pfx((*C.uchar)(unsafe.Pointer(&data[0])), C.long(len(data)),
		(*C.char)(unsafe.Pointer(&secret[0])), &out, &detail[0], C.size_t(len(detail)))
	switch code {
	case C.EDI_PFX_OK:
	case C.EDI_PFX_INVALID:
		return Identity{}, errors.New("некорректный контейнер PKCS#12 или отсутствует контроль целостности")
	case C.EDI_PFX_PASSWORD:
		return Identity{}, errors.New("неверный пароль PKCS#12 или повреждён контейнер")
	default:
		return Identity{}, fmt.Errorf("не удалось прочитать PKCS#12: %s", C.GoString(&detail[0]))
	}

	defer C.edi_clear_pfx_output(out)
	var buffer *C.char
	size := C.edi_pfx_output(out, &buffer)
	if size <= 0 || size > 2*1024*1024 {
		return Identity{}, errors.New("результат импорта PKCS#12 превышает допустимый размер")
	}
	raw := C.GoBytes(unsafe.Pointer(buffer), C.int(size))
	defer clear(raw)
	var identity Identity
	for tail := raw; len(tail) != 0; {
		var block *pem.Block
		block, tail = pem.Decode(tail)
		if block == nil {
			clear(identity.PrivateKey)
			return Identity{}, errors.New("не удалось прочитать результат импорта PKCS#12")
		}
		switch block.Type {
		case "CERTIFICATE":
			identity.Certificates = append(identity.Certificates, block.Bytes)
		case "PRIVATE KEY":
			identity.PrivateKey = block.Bytes
		}
	}
	return identity, nil
}

// EncodeTK26 encrypts a GOST identity in a transport PFX for ViPNet OSSL.
func EncodeTK26(identity Identity, password []byte) ([]byte, error) {
	if len(password) == 0 || !validPassword(password) {
		return nil, errors.New("введите непустой пароль транспортного PFX")
	}
	certs := bytes.Join(identity.Certificates, nil)
	if len(certs) == 0 || len(identity.PrivateKey) == 0 {
		return nil, errors.New("для экспорта ТК-26 нужны сертификат и закрытый ключ ГОСТ")
	}
	if !initialize() {
		return nil, errors.New("не удалось загрузить встроенную библиотеку ГОСТ")
	}
	secret := make([]byte, len(password)+1)
	defer clear(secret)
	copy(secret, password)

	var out *C.BIO
	var detail [200]C.char
	if C.edi_encode_transport_pfx((*C.uchar)(unsafe.Pointer(&certs[0])), C.long(len(certs)),
		(*C.uchar)(unsafe.Pointer(&identity.PrivateKey[0])), C.long(len(identity.PrivateKey)),
		(*C.char)(unsafe.Pointer(&secret[0])), transportIterations, &out, &detail[0], C.size_t(len(detail))) != 1 {
		return nil, fmt.Errorf("не удалось сформировать транспортный PFX: %s", C.GoString(&detail[0]))
	}
	defer C.edi_clear_pfx_output(out)
	var buffer *C.char
	size := C.edi_pfx_output(out, &buffer)
	if size <= 0 || size > 1024*1024-256 {
		return nil, errors.New("транспортный PFX превышает допустимый размер")
	}
	return authenticateTransportPFX(C.GoBytes(unsafe.Pointer(buffer), C.int(size)), password)
}
