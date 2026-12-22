package dstu

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// SecretstreamKey/SecretStreamEncryptWriter/SecretStreamDecryptReader (crypto_secretstream) -
// correctness (round trip across chunk-boundary sizes, plus real byte-for-byte interop with
// uacrypt encrypt/decrypt's own wire format), rejection (tamper, oversized chunk, trailing data,
// truncation), misuse (wrong-length key, write-after-Complete).

func TestSecretstreamWrongLengthKeyIsRejected(t *testing.T) {
	if _, err := SecretstreamKeyFromBytes(make([]byte, 10)); !isArgumentError(err) {
		t.Fatalf("got %v, want *ArgumentError", err)
	}
}

func TestSecretstreamRoundTripsAcrossChunkBoundaries(t *testing.T) {
	for _, size := range []int{0, 1, 100, 8 * 1024, 8*1024 + 1, 8 * 1024 * 3, 8*1024*3 + 777} {
		size := size
		t.Run("", func(t *testing.T) {
			key, err := GenerateSecretstreamKey()
			if err != nil {
				t.Fatal(err)
			}
			defer key.Close()
			plaintext, err := RandomBytes(size)
			if err != nil {
				t.Fatal(err)
			}

			var buf bytes.Buffer
			w, err := NewSecretStreamEncryptWriter(&buf, key, true)
			if err != nil {
				t.Fatal(err)
			}
			const step = 777
			for i := 0; i < len(plaintext); i += step {
				end := i + step
				if end > len(plaintext) {
					end = len(plaintext)
				}
				if _, err := w.Write(plaintext[i:end]); err != nil {
					t.Fatal(err)
				}
			}
			if err := w.Complete(); err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}

			r, err := NewSecretStreamDecryptReader(&buf, key, true)
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(r)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, plaintext) {
				t.Fatalf("round trip mismatch at size %d: got %d bytes, want %d", size, len(got), len(plaintext))
			}
		})
	}
}

func TestSecretstreamInteropWithUacryptCli(t *testing.T) {
	uacrypt := findUacrypt(t)
	if uacrypt == "" {
		t.Skip("uacrypt binary not built (cargo build -p uacrypt)")
	}

	tempDir := t.TempDir()
	key, err := GenerateSecretstreamKey()
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()
	rawKeyPath := filepath.Join(tempDir, "key.bin")
	if err := os.WriteFile(rawKeyPath, key.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	// uacrypt reads typed key files (D-212): convert the raw key once.
	keyPath := filepath.Join(tempDir, "key.txt")
	runUacrypt(t, uacrypt, "key-import", "--kind", "symmetric", "--in", rawKeyPath, "--out", keyPath)
	plaintext, err := RandomBytes(8*1024*2 + 555)
	if err != nil {
		t.Fatal(err)
	}
	plainPath := filepath.Join(tempDir, "plain.bin")
	if err := os.WriteFile(plainPath, plaintext, 0o600); err != nil {
		t.Fatal(err)
	}

	goEncryptedPath := filepath.Join(tempDir, "go_encrypted.bin")
	f, err := os.Create(goEncryptedPath)
	if err != nil {
		t.Fatal(err)
	}
	w, err := NewSecretStreamEncryptWriter(f, key, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plaintext); err != nil {
		t.Fatal(err)
	}
	if err := w.Complete(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	uacryptDecryptedPath := filepath.Join(tempDir, "uacrypt_decrypted.bin")
	runUacrypt(t, uacrypt, "decrypt", "--key", keyPath, "--in", goEncryptedPath, "--out", uacryptDecryptedPath)
	got, err := os.ReadFile(uacryptDecryptedPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatal("uacrypt decrypt of the Go-encrypted stream did not match the original plaintext")
	}

	uacryptEncryptedPath := filepath.Join(tempDir, "uacrypt_encrypted.bin")
	runUacrypt(t, uacrypt, "encrypt", "--key", keyPath, "--in", plainPath, "--out", uacryptEncryptedPath)
	uf, err := os.Open(uacryptEncryptedPath)
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewSecretStreamDecryptReader(uf, key, false)
	if err != nil {
		t.Fatal(err)
	}
	got, err = io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatal("Go decrypt of the uacrypt-encrypted stream did not match the original plaintext")
	}
}

func runUacrypt(t *testing.T, uacrypt string, args ...string) {
	t.Helper()
	cmd := exec.Command(uacrypt, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("uacrypt failed: %v: %s", err, stderr.String())
	}
}

func TestSecretstreamTamperedChunkIsRejected(t *testing.T) {
	key, _ := GenerateSecretstreamKey()
	defer key.Close()
	var buf bytes.Buffer
	w, err := NewSecretStreamEncryptWriter(&buf, key, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("secret message")); err != nil {
		t.Fatal(err)
	}
	if err := w.Complete(); err != nil {
		t.Fatal(err)
	}

	data := buf.Bytes()
	data[len(data)-1] ^= 1 // last byte of the Final chunk's auth tag
	r, err := NewSecretStreamDecryptReader(bytes.NewReader(data), key, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(r); !isCryptoError(err) {
		t.Fatalf("got %v, want *CryptoError", err)
	}
}

func TestSecretstreamTruncatedStreamIsRejected(t *testing.T) {
	key, _ := GenerateSecretstreamKey()
	defer key.Close()
	var buf bytes.Buffer
	w, err := NewSecretStreamEncryptWriter(&buf, key, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(make([]byte, 20000)); err != nil {
		t.Fatal(err)
	}
	if err := w.Complete(); err != nil {
		t.Fatal(err)
	}

	truncated := buf.Bytes()[:100]
	r, err := NewSecretStreamDecryptReader(bytes.NewReader(truncated), key, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(r); !isCryptoError(err) {
		t.Fatalf("got %v, want *CryptoError", err)
	}
	// The reader has failed for good: the spec's state category, *ArgumentError in Go.
	if _, err := io.ReadAll(r); !isArgumentError(err) {
		t.Fatalf("got %v, want *ArgumentError", err)
	}
}

// T-224: values an int32 would see as negative must be refused as too large too.
func TestSecretstreamOversizedDeclaredChunkLengthIsRejected(t *testing.T) {
	key, _ := GenerateSecretstreamKey()
	defer key.Close()
	for _, declared := range []uint32{8193, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF} {
		malicious := make([]byte, 1+32+1+4)
		malicious[0] = SecretstreamFormatVersion
		malicious[33] = byte(TagFinal)
		binary.LittleEndian.PutUint32(malicious[34:], declared)
		r, err := NewSecretStreamDecryptReader(bytes.NewReader(malicious), key, true)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadAll(r); err == nil || !strings.Contains(err.Error(), "too large") {
			t.Fatalf("declared %#x: got %v, want a chunk-too-large error", declared, err)
		}
	}
}

func TestSecretstreamTrailingDataAfterFinalIsRejected(t *testing.T) {
	key, _ := GenerateSecretstreamKey()
	defer key.Close()
	var buf bytes.Buffer
	w, err := NewSecretStreamEncryptWriter(&buf, key, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("msg")); err != nil {
		t.Fatal(err)
	}
	if err := w.Complete(); err != nil {
		t.Fatal(err)
	}
	buf.WriteString("unexpected trailing bytes")

	r, err := NewSecretStreamDecryptReader(bytes.NewReader(buf.Bytes()), key, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(r); !isCryptoError(err) {
		t.Fatalf("got %v, want *CryptoError", err)
	}
}

func TestSecretstreamNotCallingCompleteLeavesStreamUnfinalized(t *testing.T) {
	// D-118: Close() never emits a Final chunk - Go's defer has no exception-type parameter, same
	// reasoning as bindings/dotnet's Dispose/Complete split, so this holds unconditionally, not
	// just on an error path.
	key, _ := GenerateSecretstreamKey()
	defer key.Close()
	var buf bytes.Buffer
	w, err := NewSecretStreamEncryptWriter(&buf, key, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("chunk one")); err != nil {
		t.Fatal(err)
	}
	// deliberately no Complete() call
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	r, err := NewSecretStreamDecryptReader(bytes.NewReader(buf.Bytes()), key, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(r); !isCryptoError(err) {
		t.Fatalf("got %v, want *CryptoError", err)
	}
}

func TestSecretstreamWriteAfterCompleteIsRejected(t *testing.T) {
	key, _ := GenerateSecretstreamKey()
	defer key.Close()
	var buf bytes.Buffer
	w, err := NewSecretStreamEncryptWriter(&buf, key, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("data")); err != nil {
		t.Fatal(err)
	}
	if err := w.Complete(); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("more data")); !isArgumentError(err) {
		t.Fatalf("got %v, want *ArgumentError", err)
	}
}

// TestSecretstreamSharedStreamFileVectors (D-208) runs the same files every reader (uacrypt and all
// 8 bindings) is tested against.
func TestSecretstreamSharedStreamFileVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "crates", "dstu-core", "tests", "vectors", "secretstream-file", "v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		KeyHex string `json:"key_hex"`
		Cases  []struct {
			Name         string `json:"name"`
			Expect       string `json:"expect"`
			FileHex      string `json:"file_hex"`
			PlaintextHex string `json:"plaintext_hex"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	keyBytes, _ := hex.DecodeString(vectors.KeyHex)
	wanted := map[string]string{
		"unsupported_version": "unsupported stream format version",
		"bad_chunk_length":    "non-final chunk",
		"truncated":           "truncated",
		"auth":                "authentication failed",
		"trailing_data":       "trailing data",
		"oversized_chunk":     "chunk too large",
		"unknown_tag":         "unrecognized chunk tag",
	}
	for _, c := range vectors.Cases {
		t.Run(c.Name, func(t *testing.T) {
			if _, known := wanted[c.Expect]; !known && c.Expect != "ok" {
				t.Fatalf("unknown expect value %q", c.Expect)
			}
			key, err := SecretstreamKeyFromBytes(keyBytes)
			if err != nil {
				t.Fatal(err)
			}
			defer key.Close()
			file, _ := hex.DecodeString(c.FileHex)
			got, err := decryptShared(file, key)
			if c.Expect == "ok" {
				want, _ := hex.DecodeString(c.PlaintextHex)
				if err != nil || !bytes.Equal(got, want) {
					t.Fatalf("expected the plaintext, got err=%v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), wanted[c.Expect]) {
				t.Fatalf("expected an error containing %q, got %v", wanted[c.Expect], err)
			}
		})
	}
}

func decryptShared(file []byte, key *SecretstreamKey) ([]byte, error) {
	r, err := NewSecretStreamDecryptReader(bytes.NewReader(file), key, true)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}

func TestSecretstreamWriterWritesTheFormatVersionFirst(t *testing.T) {
	key, _ := GenerateSecretstreamKey()
	defer key.Close()
	var out bytes.Buffer
	w, err := NewSecretStreamEncryptWriter(&out, key, true)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if _, err := w.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := w.Complete(); err != nil {
		t.Fatal(err)
	}
	if out.Bytes()[0] != SecretstreamFormatVersion {
		t.Fatalf("first byte = %d, want %d", out.Bytes()[0], SecretstreamFormatVersion)
	}
}

func encryptWith(t *testing.T, key *SecretstreamKey, writes ...[]byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w, err := NewSecretStreamEncryptWriter(&out, key, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range writes {
		if _, err := w.Write(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Complete(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// TestSecretstreamOneLargeWriteEqualsManySmallWrites (T-276 shape): one large write and many
// small writes decrypt to the same plaintext.
func TestSecretstreamOneLargeWriteEqualsManySmallWrites(t *testing.T) {
	key, _ := GenerateSecretstreamKey()
	defer key.Close()
	message := make([]byte, 3*SecretstreamChunkBytes+1234)
	for i := range message {
		message[i] = byte(i * 7)
	}
	var pieces [][]byte
	for i := 0; i < len(message); i += 1000 {
		pieces = append(pieces, message[i:min(i+1000, len(message))])
	}
	for _, file := range [][]byte{encryptWith(t, key, message), encryptWith(t, key, pieces...)} {
		got, err := decryptShared(file, key)
		if err != nil || !bytes.Equal(got, message) {
			t.Fatalf("round trip failed: err=%v", err)
		}
	}
}

// TestSecretstreamTrailingDataNeverYieldsTheFinalChunk (T-284).
func TestSecretstreamTrailingDataNeverYieldsTheFinalChunk(t *testing.T) {
	key, _ := GenerateSecretstreamKey()
	defer key.Close()
	full := bytes.Repeat([]byte{0x41}, SecretstreamChunkBytes)
	file := append(encryptWith(t, key, full, []byte("last")), 'x')
	got, err := decryptShared(file, key)
	if err == nil || !strings.Contains(err.Error(), "trailing data") {
		t.Fatalf("expected a trailing-data error, got %v", err)
	}
	if !bytes.Equal(got, full) {
		t.Fatalf("got %d plaintext bytes, want only the first full chunk", len(got))
	}
}
