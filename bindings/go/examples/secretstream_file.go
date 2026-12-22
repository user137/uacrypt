package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/user137/uacrypt/bindings/go/dstu"
)

// crypto_secretstream: encrypt/decrypt a file incrementally, chunk by chunk, via
// SecretStreamEncryptWriter/SecretStreamDecryptReader (D-118). The wire format matches
// uacrypt encrypt/decrypt exactly - a file this writes is decryptable by the uacrypt CLI and
// vice versa. Neither the plaintext nor the encrypted file is ever whole in memory.
func runSecretstreamFile() error {
	key, err := dstu.GenerateSecretstreamKey()
	if err != nil {
		return err
	}
	defer key.Close()

	tempDir, err := os.MkdirTemp("", "dstu-core-example-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tempDir)

	plainPath := filepath.Join(tempDir, "message.txt")
	encryptedPath := filepath.Join(tempDir, "message.enc")
	decryptedPath := filepath.Join(tempDir, "message.dec")
	message := bytes.Repeat([]byte("a message spread across more than one 8 KiB chunk\n"), 1000)
	if err := os.WriteFile(plainPath, message, 0o600); err != nil {
		return err
	}

	if err := encryptFile(key, plainPath, encryptedPath); err != nil {
		return err
	}
	if err := decryptFile(key, encryptedPath, decryptedPath); err != nil {
		return err
	}

	// The example's own check; it does load the file.
	recovered, err := os.ReadFile(decryptedPath)
	if err != nil {
		return err
	}
	if !bytes.Equal(recovered, message) {
		return fmt.Errorf("round trip failed")
	}
	info, err := os.Stat(encryptedPath)
	if err != nil {
		return err
	}
	fmt.Printf("%d bytes -> %d bytes on disk, round-tripped OK\n", len(message), info.Size())
	return nil
}

func encryptFile(key *dstu.SecretstreamKey, source, target string) error {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(target)
	if err != nil {
		return err
	}
	defer out.Close()

	w, err := dstu.NewSecretStreamEncryptWriter(out, key, true)
	if err != nil {
		return err
	}
	defer w.Close()
	if _, err := io.Copy(w, in); err != nil {
		return err
	}
	// Writes the last chunk: without it nobody can decrypt the file.
	if err := w.Complete(); err != nil {
		return err
	}
	return out.Close()
}

// decryptFile's target is good only if the error is nil: a cut or damaged file shows only when its
// bad chunk is reached.
func decryptFile(key *dstu.SecretstreamKey, source, target string) error {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(target)
	if err != nil {
		return err
	}
	defer out.Close()

	r, err := dstu.NewSecretStreamDecryptReader(in, key, true)
	if err != nil {
		return err
	}
	defer r.Close()
	if _, err := io.Copy(out, r); err != nil {
		return err
	}
	return out.Close()
}
