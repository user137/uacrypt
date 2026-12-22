package dstu

import "testing"

// The shared cases (api_spec_test.go) cover the rest; a NUL is this binding's own trap, because the C
// side stops reading the kind there.
func TestKeyLineKindWithNulIsRefused(t *testing.T) {
	if _, err := EncodeKeyLine("symmetric\x00x", make([]byte, 32)); !isArgumentError(err) {
		t.Errorf("EncodeKeyLine: want an argument error, got %v", err)
	}
	if _, err := DecodeKeyLine("symmetric\x00", nil); !isArgumentError(err) {
		t.Errorf("DecodeKeyLine: want an argument error, got %v", err)
	}
}
