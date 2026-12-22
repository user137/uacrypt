package main

import (
	"fmt"

	"github.com/user137/uacrypt/bindings/go/dstu"
)

// crypto_sign (DSTU 4145): generate a signing keypair, sign a message, verify it.
func runSign() error {
	//lint:ignore SA1019 this example shows the legacy m=163 API on purpose (T-334)
	signingKey, err := dstu.GenerateSigningKey()
	if err != nil {
		return err
	}
	defer signingKey.Close()
	verifyingKey := signingKey.VerifyingKey()
	defer verifyingKey.Close()

	message := []byte("a message whose origin and integrity matter")
	sig, err := signingKey.Sign(message)
	if err != nil {
		return err
	}
	ok, err := verifyingKey.Verify(message, sig)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("verification failed")
	}
	fmt.Printf("signed and verified a %d-byte message\n", len(message))

	ok, err = verifyingKey.Verify([]byte("a different message"), sig)
	if err != nil {
		return err
	}
	if !ok {
		fmt.Println("signature over a different message correctly rejected")
	}
	return nil
}
