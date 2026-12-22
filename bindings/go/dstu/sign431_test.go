package dstu

import (
	"bytes"
	"testing"
)

// SigningKey431/VerifyingKey431 (crypto_sign431, DSTU 4145 m=431) - m=431 sibling of
// SigningKey/VerifyingKey (T-338). Correctness (round trip, determinism of the nonce
// derivation), rejection (wrong message/wrong key), misuse (invalid signing key -
// zero/out-of-range, wrong-length key/signature).

func TestSign431VerifyRoundTrips(t *testing.T) {
	signingKey, _ := GenerateSigningKey431()
	defer signingKey.Close()
	verifyingKey := signingKey.VerifyingKey()
	defer verifyingKey.Close()
	message := []byte("a message whose origin and integrity matter")
	sig := mustSign(t, signingKey, message)
	ok, err := verifyingKey.Verify(message, sig)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("expected the signature to verify")
	}
}

func TestSign431IsDeterministic(t *testing.T) {
	signingKey, _ := GenerateSigningKey431()
	defer signingKey.Close()
	message := []byte("same message every time")
	a := mustSign(t, signingKey, message)
	b := mustSign(t, signingKey, message)
	if !bytes.Equal(a, b) {
		t.Fatal("expected the same signature twice")
	}
}

func TestSign431WrongMessageIsRejected(t *testing.T) {
	signingKey, _ := GenerateSigningKey431()
	defer signingKey.Close()
	verifyingKey := signingKey.VerifyingKey()
	defer verifyingKey.Close()
	sig := mustSign(t, signingKey, []byte("original message"))
	ok, err := verifyingKey.Verify([]byte("a different message"), sig)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("expected verification to fail")
	}
}

func TestSign431WrongKeyIsRejected(t *testing.T) {
	signingKey, _ := GenerateSigningKey431()
	defer signingKey.Close()
	otherSigningKey, _ := GenerateSigningKey431()
	defer otherSigningKey.Close()
	otherVerifyingKey := otherSigningKey.VerifyingKey()
	defer otherVerifyingKey.Close()
	message := []byte("message")
	sig := mustSign(t, signingKey, message)
	ok, err := otherVerifyingKey.Verify(message, sig)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("expected verification to fail")
	}
}

func TestZeroSigningKey431IsRejected(t *testing.T) {
	if _, err := SigningKey431FromBytes(make([]byte, Sign431PrivateKeyBytes)); !isArgumentError(err) {
		t.Fatalf("got %v, want *ArgumentError", err)
	}
}

func TestWrongLengthSigningKey431IsRejected(t *testing.T) {
	if _, err := SigningKey431FromBytes(make([]byte, 5)); !isArgumentError(err) {
		t.Fatalf("got %v, want *ArgumentError", err)
	}
}

func TestWrongLengthVerifyingKey431IsRejected(t *testing.T) {
	if _, err := VerifyingKey431FromBytes(make([]byte, 5)); !isArgumentError(err) {
		t.Fatalf("got %v, want *ArgumentError", err)
	}
}

func TestWrongLengthSignature431IsRejected(t *testing.T) {
	signingKey, _ := GenerateSigningKey431()
	defer signingKey.Close()
	verifyingKey := signingKey.VerifyingKey()
	defer verifyingKey.Close()
	if _, err := verifyingKey.Verify([]byte("message"), make([]byte, 5)); !isArgumentError(err) {
		t.Fatalf("got %v, want *ArgumentError", err)
	}
}
