package dstu

// #include "dstu_core.h"
// #include <stdlib.h>
import "C"

import (
	"strings"
	"unsafe"
)

// EncodeKeyLine returns key as the line of text uacrypt keeps in its key files, final newline
// included, so that one key file serves both (T-348). kind is the kind's name, as uacrypt
// key-import --kind takes it: "symmetric" (a SecretstreamKey), or "sign163", "sign257", "sign431",
// "box256", "box384", "box512" followed by "-secret" or "-public". Only the key's length is checked. A
// line of a secret kind is as secret as the key. Returns an *ArgumentError for an unknown kind or a
// key of another length.
func EncodeKeyLine(kind string, key []byte) ([]byte, error) {
	return keyLineCall(kind, key, func(k *C.char, in *C.uint8_t, inLen C.size_t, out *C.uint8_t, outLen *C.size_t) C.DstuStatus {
		return C.dstu_key_line_encode(k, in, inLen, out, C.DSTU_KEY_LINE_MAX_BYTES, outLen)
	})
}

// DecodeKeyLine returns the raw key in line, which must hold a key of expectedKind (see
// EncodeKeyLine). Returns a *CryptoError for a damaged line or a line of another kind, an
// *ArgumentError for an unknown kind.
func DecodeKeyLine(expectedKind string, line []byte) ([]byte, error) {
	return keyLineCall(expectedKind, line, func(k *C.char, in *C.uint8_t, inLen C.size_t, out *C.uint8_t, outLen *C.size_t) C.DstuStatus {
		return C.dstu_key_line_decode(k, in, inLen, out, C.DSTU_KEY_LINE_MAX_BYTES, outLen)
	})
}

func keyLineCall(kind string, input []byte, call func(*C.char, *C.uint8_t, C.size_t, *C.uint8_t, *C.size_t) C.DstuStatus) ([]byte, error) {
	// The C side stops at the first NUL, which would accept "symmetric\x00...".
	if strings.IndexByte(kind, 0) >= 0 {
		return nil, &ArgumentError{"unknown key kind"}
	}
	cKind := C.CString(kind)
	defer C.free(unsafe.Pointer(cKind))
	buffer := make([]byte, C.DSTU_KEY_LINE_MAX_BYTES)
	defer clear(buffer)
	inPtr, inLen := cBytes(input)
	outPtr, _ := cBytes(buffer)
	var n C.size_t
	status := call(cKind, inPtr, inLen, outPtr, &n)
	if status == C.DSTU_ERR_INVALID_LENGTH {
		return nil, &ArgumentError{"the key is not of this kind's length"}
	}
	if err := statusError(status); err != nil {
		return nil, err
	}
	return append([]byte(nil), buffer[:n]...), nil
}
