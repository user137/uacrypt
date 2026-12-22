package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/user137/uacrypt/bindings/go/dstu"
)

// Four jobs with real files: keep a key in a file, encrypt with a passphrase, encrypt to a public
// key, sign a large file. No file is ever whole in memory, and uacrypt can use every file made
// here. dir is an empty directory to leave the files in; "" means a temporary one.
func runKeysAndFiles(dir string) error {
	if dir == "" {
		tempDir, err := os.MkdirTemp("", "dstu-core-example-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tempDir)
		dir = tempDir
	}

	report := filepath.Join(dir, "report.bin")
	if err := writeReport(report); err != nil {
		return err
	}
	for _, job := range []func(dir, report string) error{keyInAFile, passphrase, toAPublicKey, signALargeFile} {
		if err := job(dir, report); err != nil {
			return err
		}
	}
	return nil
}

// createPrivate never replaces a file that is already there. Only the owner can read the new one; on
// Windows the mode does nothing, and the rights come from the folder.
func createPrivate(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}

func saveKey(path, kind string, key []byte) error {
	line, err := dstu.EncodeKeyLine(kind, key)
	if err != nil {
		return err
	}
	f, err := createPrivate(path)
	if err != nil {
		return err
	}
	_, err = f.Write(line)
	return errors.Join(err, f.Close())
}

// loadKey refuses a damaged file and a key of another kind.
func loadKey(path, kind string) ([]byte, error) {
	line, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return dstu.DecodeKeyLine(kind, line)
}

type newWriter func(io.Writer) (*dstu.SecretStreamEncryptWriter, error)
type newReader func(io.Reader) (*dstu.SecretStreamDecryptReader, error)

func saveEncrypted(source, target string, open newWriter) error {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(target)
	if err != nil {
		return err
	}
	return errors.Join(encryptInto(out, in, open), out.Close())
}

func encryptInto(out io.Writer, in io.Reader, open newWriter) error {
	w, err := open(out)
	if err != nil {
		return err
	}
	defer w.Close()
	if _, err := io.Copy(w, in); err != nil {
		return err
	}
	// Writes the last chunk: without it nobody can decrypt the file.
	return w.Complete()
}

// saveDecrypted gives the plaintext its real name after the last chunk is checked: a cut or damaged
// file shows only when its bad chunk is reached.
func saveDecrypted(source, target string, open newReader) error {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	part := target + ".part"
	out, err := createPrivate(part)
	if err != nil {
		return err
	}
	err = errors.Join(decryptInto(out, in, open), out.Close())
	if err == nil {
		err = os.Rename(part, target)
	}
	if err != nil {
		return errors.Join(err, os.Remove(part))
	}
	return nil
}

func decryptInto(out io.Writer, in io.Reader, open newReader) error {
	r, err := open(in)
	if err != nil {
		return err
	}
	defer r.Close()
	_, err = io.Copy(out, r)
	return err
}

func keyInAFile(dir, report string) error {
	generated, err := dstu.GenerateSecretstreamKey()
	if err != nil {
		return err
	}
	defer generated.Close()
	if err := saveKey(filepath.Join(dir, "symmetric.key"), "symmetric", generated.Bytes()); err != nil {
		return err
	}

	raw, err := loadKey(filepath.Join(dir, "symmetric.key"), "symmetric")
	if err != nil {
		return err
	}
	key, err := dstu.SecretstreamKeyFromBytes(raw)
	if err != nil {
		return err
	}
	defer key.Close()
	err = saveEncrypted(report, filepath.Join(dir, "report.enc"), func(w io.Writer) (*dstu.SecretStreamEncryptWriter, error) {
		return dstu.NewSecretStreamEncryptWriter(w, key, true)
	})
	if err != nil {
		return err
	}
	fmt.Println("saved a key, loaded it and encrypted a file with it")
	return nil
}

func passphrase(dir, report string) error {
	// Each side runs Argon2id once: about a second and 256 MiB of memory.
	secret := []byte("correct horse battery staple")
	encrypted := filepath.Join(dir, "report.pass")
	err := saveEncrypted(report, encrypted, func(w io.Writer) (*dstu.SecretStreamEncryptWriter, error) {
		return dstu.NewPassphraseEncryptWriter(w, secret, true)
	})
	if err != nil {
		return err
	}
	err = saveDecrypted(encrypted, filepath.Join(dir, "report.from-pass"), func(r io.Reader) (*dstu.SecretStreamDecryptReader, error) {
		return dstu.NewPassphraseDecryptReader(r, secret, true)
	})
	if err != nil {
		return err
	}
	fmt.Println("encrypted and decrypted a file with a passphrase")
	return nil
}

func toAPublicKey(dir, report string) error {
	secretKey, err := dstu.GenerateBox384SecretKey()
	if err != nil {
		return err
	}
	defer secretKey.Close()
	derived := secretKey.PublicKey()
	defer derived.Close()
	if err := saveKey(filepath.Join(dir, "box-secret.key"), "box384-secret", secretKey.Bytes()); err != nil {
		return err
	}
	if err := saveKey(filepath.Join(dir, "box-public.key"), "box384-public", derived.Bytes()); err != nil {
		return err
	}

	// The sender needs the public key only.
	raw, err := loadKey(filepath.Join(dir, "box-public.key"), "box384-public")
	if err != nil {
		return err
	}
	publicKey, err := dstu.Box384PublicKeyFromBytes(raw)
	if err != nil {
		return err
	}
	defer publicKey.Close()
	encrypted := filepath.Join(dir, "report.box")
	err = saveEncrypted(report, encrypted, func(w io.Writer) (*dstu.SecretStreamEncryptWriter, error) {
		return dstu.NewBox384EncryptWriter(w, publicKey, true)
	})
	if err != nil {
		return err
	}
	err = saveDecrypted(encrypted, filepath.Join(dir, "report.from-box"), func(r io.Reader) (*dstu.SecretStreamDecryptReader, error) {
		return dstu.NewBox384DecryptReader(r, secretKey, true)
	})
	if err != nil {
		return err
	}
	fmt.Println("encrypted a file to a public key and decrypted it with the secret key")
	return nil
}

func hashFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	hasher := dstu.NewKupyna256Hasher()
	defer hasher.Close()
	buffer := make([]byte, 64*1024)
	for {
		n, err := f.Read(buffer)
		if updateErr := hasher.Update(buffer[:n]); updateErr != nil {
			return nil, updateErr
		}
		if err == io.EOF {
			return hasher.Finalize()
		}
		if err != nil {
			return nil, err
		}
	}
}

func signALargeFile(dir, report string) error {
	signingKey, err := dstu.GenerateSigningKey257()
	if err != nil {
		return err
	}
	defer signingKey.Close()
	verifyingKey := signingKey.VerifyingKey()
	defer verifyingKey.Close()
	if err := saveKey(filepath.Join(dir, "sign-secret.key"), "sign257-secret", signingKey.Bytes()); err != nil {
		return err
	}
	if err := saveKey(filepath.Join(dir, "sign-public.key"), "sign257-public", verifyingKey.Bytes()); err != nil {
		return err
	}

	digest, err := hashFile(report)
	if err != nil {
		return err
	}
	signature, err := signingKey.SignDigest(digest)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "report.sig"), signature, 0o644); err != nil {
		return err
	}

	digest, err = hashFile(report)
	if err != nil {
		return err
	}
	ok, err := verifyingKey.VerifyDigest(digest, signature)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("the signature does not match the file")
	}
	fmt.Println("hashed a file in parts, signed the hash and verified the signature")
	return nil
}

func writeReport(path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	for number := 0; number <= 20000; number++ {
		fmt.Fprintf(w, "line %05d of a report\n", number)
	}
	// Flush returns the first error of any write above.
	return errors.Join(w.Flush(), f.Close())
}
