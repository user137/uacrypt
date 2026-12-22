package dstu

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
)

// T-213: FFI memory-leak smoke test.
//
// This binding uses cgo to call into dstu-core-capi's C ABI, so native memory freed by
// dstu_*_free is allocated outside Go's own runtime heap - confirmed by reasoning, not
// guessed: cgo allocations made on the C side are invisible to runtime.ReadMemStats, which
// only accounts for memory the Go allocator itself manages. That's the same underlying
// category as the Java/.NET bindings' own T-213 tests in this batch (a native handle behind
// a Close()/finalizer, no Go-heap signal to observe it by) - see those two tests' doc
// comments for the two Windows-local measurement attempts (GC.GetTotalMemory-style JVM/CLR
// heap counters, then in-process working-set sampling) that were tried and rejected there
// before landing on the same mechanism this test uses: /proc/self/status's VmRSS, Linux-only,
// skipped elsewhere. Not re-attempting either rejected mechanism here is a deliberate
// consequence of this project's three-attempts rule (already spent on the same underlying
// question twice this batch), not an oversight.
//
// Not verified on this project's own Windows dev machine, matching the existing documented
// precedent for uacrypt_with_peak_rss's own Linux/macOS paths in the CLI test suite (reviewed,
// not run, before their first real CI confirmation) and this same T-213 batch's Java/.NET tests.
func currentVmRssBytes(tb testing.TB) int64 {
	tb.Helper()
	f, err := os.Open("/proc/self/status")
	if err != nil {
		tb.Fatalf("open /proc/self/status: %v", err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			kb, err := strconv.ParseInt(fields[1], 10, 64)
			if err != nil {
				tb.Fatalf("parse VmRSS value %q: %v", fields[1], err)
			}
			return kb * 1024
		}
	}
	tb.Fatal("VmRSS line not found in /proc/self/status")
	return 0
}

func runSecretstreamAndBoxLoop(tb testing.TB, key *SecretstreamKey, boxSecret *BoxSecretKey, boxPublic *BoxPublicKey, n int) {
	tb.Helper()
	for i := 0; i < n; i++ {
		var buf bytes.Buffer
		w, err := NewSecretStreamEncryptWriter(&buf, key, true)
		if err != nil {
			tb.Fatal(err)
		}
		if _, err := w.Write([]byte("leak-check chunk")); err != nil {
			tb.Fatal(err)
		}
		if err := w.Complete(); err != nil {
			tb.Fatal(err)
		}
		if err := w.Close(); err != nil {
			tb.Fatal(err)
		}

		r, err := NewSecretStreamDecryptReader(&buf, key, true)
		if err != nil {
			tb.Fatal(err)
		}
		got, err := io.ReadAll(r)
		if err != nil {
			tb.Fatal(err)
		}
		if string(got) != "leak-check chunk" {
			tb.Fatalf("secretstream round-trip mismatch: got %q", got)
		}
		if err := r.Close(); err != nil {
			tb.Fatal(err)
		}

		sealed, err := boxPublic.Seal([]byte("leak-check message"))
		if err != nil {
			tb.Fatal(err)
		}
		opened, err := boxSecret.Open(sealed)
		if err != nil {
			tb.Fatal(err)
		}
		if string(opened) != "leak-check message" {
			tb.Fatalf("box round-trip mismatch: got %q", opened)
		}
	}
}

func TestSecretstreamAndBoxLoopDoesNotLeak(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("VmRSS-based leak check only runs on Linux - see file doc comment for why the Windows-local alternatives were rejected")
	}

	const warmup = 2000
	const n = 20000
	// Comfortable margin above normal churn but far below what N leaked handles would show at
	// this scale - same order of magnitude as this batch's Java/.NET thresholds.
	const maxAcceptableGrowthBytes = 8 * 1024 * 1024

	key, err := GenerateSecretstreamKey()
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()
	boxSecret, err := GenerateBoxSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	defer boxSecret.Close()
	boxPublic := boxSecret.PublicKey()
	defer boxPublic.Close()

	runSecretstreamAndBoxLoop(t, key, boxSecret, boxPublic, warmup)
	runtime.GC()
	before := currentVmRssBytes(t)

	runSecretstreamAndBoxLoop(t, key, boxSecret, boxPublic, n)

	runtime.GC()
	after := currentVmRssBytes(t)
	growth := after - before
	if growth >= maxAcceptableGrowthBytes {
		t.Fatalf("VmRSS grew by %d bytes over %d iterations (threshold %d) - possible native handle leak", growth, n, maxAcceptableGrowthBytes)
	}
}

// T-353: every Go type that owns a C handle, created and closed many times. The loop above holds
// its keys for the whole run and never makes a hasher, a signing key or a 384/512 box key.
func handleTypes(t *testing.T) map[string]struct {
	creations int
	cycle     func() io.Closer
} {
	t.Helper()
	must := func(c io.Closer, err error) io.Closer {
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	types := map[string]struct {
		creations int
		cycle     func() io.Closer
	}{}
	add := func(name string, creations int, cycle func() io.Closer) {
		types[name] = struct {
			creations int
			cycle     func() io.Closer
		}{creations, cycle}
	}
	streamKey := must(GenerateSecretstreamKey()).(*SecretstreamKey)
	t.Cleanup(func() { streamKey.Close() })
	pushed, err := NewSecretStreamPushState(streamKey)
	if err != nil {
		t.Fatal(err)
	}
	header := pushed.Header()
	pushed.Close()
	add("SecretStreamPushState", 40000, func() io.Closer { return must(NewSecretStreamPushState(streamKey)) })
	add("SecretStreamPullState", 40000, func() io.Closer { return must(NewSecretStreamPullState(streamKey, header)) })
	add("SecretStreamFileEncryptor", 40000, func() io.Closer { return must(NewSecretStreamFileEncryptor(streamKey)) })
	add("SecretStreamFileDecryptor", 10000, func() io.Closer { return NewSecretStreamFileDecryptor(streamKey) })
	add("Kupyna256Hasher", 40000, func() io.Closer { return NewKupyna256Hasher() })
	add("Kupyna384Hasher", 40000, func() io.Closer { return NewKupyna384Hasher() })
	add("Kupyna512Hasher", 40000, func() io.Closer { return NewKupyna512Hasher() })
	authKeyKey := must(GenerateAuthKey()).(*AuthKey)
	authKey := authKeyKey.Bytes()
	add("AuthKey", 40000, func() io.Closer { return must(AuthKeyFromBytes(authKey)) })
	kdfMasterKeyKey := must(GenerateKdfMasterKey()).(*KdfMasterKey)
	kdfMasterKey := kdfMasterKeyKey.Bytes()
	add("KdfMasterKey", 40000, func() io.Closer { return must(KdfMasterKeyFromBytes(kdfMasterKey)) })
	secretboxKeyKey := must(GenerateSecretboxKey()).(*SecretboxKey)
	secretboxKey := secretboxKeyKey.Bytes()
	add("SecretboxKey", 40000, func() io.Closer { return must(SecretboxKeyFromBytes(secretboxKey)) })
	secretstreamKeyKey := must(GenerateSecretstreamKey()).(*SecretstreamKey)
	secretstreamKey := secretstreamKeyKey.Bytes()
	add("SecretstreamKey", 40000, func() io.Closer { return must(SecretstreamKeyFromBytes(secretstreamKey)) })
	streamCipherKeyKey := must(GenerateStreamCipherKey()).(*StreamCipherKey)
	streamCipherKey := streamCipherKeyKey.Bytes()
	add("StreamCipherKey", 40000, func() io.Closer { return must(StreamCipherKeyFromBytes(streamCipherKey)) })
	signingKeyKey := must(GenerateSigningKey()).(*SigningKey)
	signingKey := signingKeyKey.Bytes()
	add("SigningKey", 40000, func() io.Closer { return must(SigningKeyFromBytes(signingKey)) })
	signingKey257Key := must(GenerateSigningKey257()).(*SigningKey257)
	signingKey257 := signingKey257Key.Bytes()
	add("SigningKey257", 40000, func() io.Closer { return must(SigningKey257FromBytes(signingKey257)) })
	signingKey431Key := must(GenerateSigningKey431()).(*SigningKey431)
	signingKey431 := signingKey431Key.Bytes()
	add("SigningKey431", 40000, func() io.Closer { return must(SigningKey431FromBytes(signingKey431)) })
	boxSecretKeyKey := must(GenerateBoxSecretKey()).(*BoxSecretKey)
	boxSecretKey := boxSecretKeyKey.Bytes()
	add("BoxSecretKey", 8000, func() io.Closer { return must(BoxSecretKeyFromBytes(boxSecretKey)) })
	box384SecretKeyKey := must(GenerateBox384SecretKey()).(*Box384SecretKey)
	box384SecretKey := box384SecretKeyKey.Bytes()
	add("Box384SecretKey", 5000, func() io.Closer { return must(Box384SecretKeyFromBytes(box384SecretKey)) })
	box512SecretKeyKey := must(GenerateBox512SecretKey()).(*Box512SecretKey)
	box512SecretKey := box512SecretKeyKey.Bytes()
	add("Box512SecretKey", 3500, func() io.Closer { return must(Box512SecretKeyFromBytes(box512SecretKey)) })
	verifyingKeyKey := signingKeyKey.VerifyingKey()
	verifyingKey := verifyingKeyKey.Bytes()
	verifyingKeyKey.Close()
	add("VerifyingKey", 40000, func() io.Closer { return must(VerifyingKeyFromBytes(verifyingKey)) })
	verifyingKey257Key := signingKey257Key.VerifyingKey()
	verifyingKey257 := verifyingKey257Key.Bytes()
	verifyingKey257Key.Close()
	add("VerifyingKey257", 40000, func() io.Closer { return must(VerifyingKey257FromBytes(verifyingKey257)) })
	verifyingKey431Key := signingKey431Key.VerifyingKey()
	verifyingKey431 := verifyingKey431Key.Bytes()
	verifyingKey431Key.Close()
	add("VerifyingKey431", 40000, func() io.Closer { return must(VerifyingKey431FromBytes(verifyingKey431)) })
	boxPublicKeyKey := boxSecretKeyKey.PublicKey()
	boxPublicKey := boxPublicKeyKey.Bytes()
	boxPublicKeyKey.Close()
	add("BoxPublicKey", 10000, func() io.Closer { return must(BoxPublicKeyFromBytes(boxPublicKey)) })
	box384PublicKeyKey := box384SecretKeyKey.PublicKey()
	box384PublicKey := box384PublicKeyKey.Bytes()
	box384PublicKeyKey.Close()
	add("Box384PublicKey", 7000, func() io.Closer { return must(Box384PublicKeyFromBytes(box384PublicKey)) })
	box512PublicKeyKey := box512SecretKeyKey.PublicKey()
	box512PublicKey := box512PublicKeyKey.Bytes()
	box512PublicKeyKey.Close()
	add("Box512PublicKey", 5500, func() io.Closer { return must(Box512PublicKeyFromBytes(box512PublicKey)) })
	for _, k := range []io.Closer{authKeyKey, kdfMasterKeyKey, secretboxKeyKey, secretstreamKeyKey, streamCipherKeyKey, signingKeyKey, signingKey257Key, signingKey431Key, boxSecretKeyKey, box384SecretKeyKey, box512SecretKeyKey} {
		k.Close()
	}
	return types
}

func TestEveryHandleTypeIsFreedByClose(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("VmRSS-based leak check only runs on Linux")
	}
	for name, h := range handleTypes(t) {
		t.Run(name, func(t *testing.T) {
			loop := func(n int) {
				for range n {
					if err := h.cycle().Close(); err != nil {
						t.Fatal(err)
					}
				}
				debug.FreeOSMemory()
			}
			loop(h.creations / 10)
			before := currentVmRssBytes(t)
			loop(h.creations)
			growth := currentVmRssBytes(t) - before
			t.Logf("VmRSS grew by %d bytes over %d creations", growth, h.creations)
			// The smallest handle, a 32-byte key, costs malloc 48 bytes.
			if limit := int64(h.creations)*16 + 256*1024; growth >= limit {
				t.Fatalf("VmRSS grew by %d bytes over %d creations (limit %d): Close does not free the handle", growth, h.creations, limit)
			}
		})
	}
}
