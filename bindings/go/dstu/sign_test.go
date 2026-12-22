package dstu

import (
	"bytes"
	"testing"
)

// SigningKey/VerifyingKey (crypto_sign, DSTU 4145) - the official Annex B.1 verify vector is
// already covered by SelfTest (TestSelfTest); this file covers what that single vector doesn't
// reach: correctness (round trip, determinism of the nonce derivation), rejection (wrong
// message/wrong key), misuse (invalid signing key - zero/out-of-range, wrong-length key/
// signature).

func mustSign(t *testing.T, key interface{ Sign([]byte) ([]byte, error) }, message []byte) []byte {
	t.Helper()
	sig, err := key.Sign(message)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func TestSignVerifyRoundTrips(t *testing.T) {
	signingKey, _ := GenerateSigningKey()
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

func TestSigningIsDeterministic(t *testing.T) {
	signingKey, _ := GenerateSigningKey()
	defer signingKey.Close()
	message := []byte("same message every time")
	a := mustSign(t, signingKey, message)
	b := mustSign(t, signingKey, message)
	if !bytes.Equal(a, b) {
		t.Fatal("expected the same signature twice")
	}
}

func TestSignWrongMessageIsRejected(t *testing.T) {
	signingKey, _ := GenerateSigningKey()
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

func TestSignWrongKeyIsRejected(t *testing.T) {
	signingKey, _ := GenerateSigningKey()
	defer signingKey.Close()
	otherSigningKey, _ := GenerateSigningKey()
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

func TestZeroSigningKeyIsRejected(t *testing.T) {
	if _, err := SigningKeyFromBytes(make([]byte, SignPrivateKeyBytes)); !isArgumentError(err) {
		t.Fatalf("got %v, want *ArgumentError", err)
	}
}

func TestWrongLengthSigningKeyIsRejected(t *testing.T) {
	if _, err := SigningKeyFromBytes(make([]byte, 5)); !isArgumentError(err) {
		t.Fatalf("got %v, want *ArgumentError", err)
	}
}

func TestWrongLengthVerifyingKeyIsRejected(t *testing.T) {
	if _, err := VerifyingKeyFromBytes(make([]byte, 5)); !isArgumentError(err) {
		t.Fatalf("got %v, want *ArgumentError", err)
	}
}

func TestWrongLengthSignatureIsRejected(t *testing.T) {
	signingKey, _ := GenerateSigningKey()
	defer signingKey.Close()
	verifyingKey := signingKey.VerifyingKey()
	defer verifyingKey.Close()
	if _, err := verifyingKey.Verify([]byte("message"), make([]byte, 5)); !isArgumentError(err) {
		t.Fatalf("got %v, want *ArgumentError", err)
	}
}
