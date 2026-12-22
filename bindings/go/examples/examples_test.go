package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Every example runs (T-349).
func TestExamplesRun(t *testing.T) {
	for name, run := range map[string]func() error{
		"secretbox":         runSecretbox,
		"box":               runBox,
		"box384":            runBox384,
		"box512":            runBox512,
		"secretstream-file": runSecretstreamFile,
		"keys-and-files":    func() error { return runKeysAndFiles("") },
		"sign":              runSign,
		"sign257":           runSign257,
		"sign431":           runSign431,
		"password-hashing":  runPasswordHashing,
		"misc":              runMisc,
	} {
		t.Run(name, func(t *testing.T) {
			if err := run(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestUacryptAcceptsTheFilesOfKeysAndFiles(t *testing.T) {
	uacrypt := ""
	for _, name := range []string{"release/uacrypt.exe", "release/uacrypt", "debug/uacrypt.exe", "debug/uacrypt"} {
		path, err := filepath.Abs(filepath.Join("..", "..", "..", "target", filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(path); err == nil && uacrypt == "" {
			uacrypt = path
		}
	}
	if uacrypt == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("CI must build uacrypt first")
		}
		t.Skip("uacrypt binary not built (cargo build -p uacrypt)")
	}

	dir := t.TempDir()
	if err := runKeysAndFiles(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pw.txt"), []byte("correct horse battery staple\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		"decrypt --key symmetric.key --in report.enc --out report.1",
		"decrypt --passphrase-file pw.txt --in report.pass --out report.2",
		"box-open --key box-secret.key --in report.box --out report.3",
		"verify --key sign-public.key --in report.bin --sig report.sig",
	} {
		cmd := exec.Command(uacrypt, strings.Fields(line)...)
		cmd.Dir = dir
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v: %s", line, err, output)
		}
	}

	report, err := os.ReadFile(filepath.Join(dir, "report.bin"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"report.1", "report.2", "report.3", "report.from-pass", "report.from-box"} {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, report) {
			t.Errorf("%s differs from report.bin", name)
		}
	}
	if parts, _ := filepath.Glob(filepath.Join(dir, "*.part")); len(parts) != 0 {
		t.Errorf("left behind: %v", parts)
	}
	if info, err := os.Stat(filepath.Join(dir, "symmetric.key")); err != nil {
		t.Fatal(err)
	} else if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("key file mode is %v", info.Mode().Perm())
	}
}

func TestKeysAndFilesNeverReplacesAKey(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "symmetric.key")
	if err := os.WriteFile(keyFile, []byte("a key that is already here"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runKeysAndFiles(dir); err == nil {
		t.Error("the example replaced a key or ignored the refusal")
	}
	if got, err := os.ReadFile(keyFile); err != nil || string(got) != "a key that is already here" {
		t.Errorf("the key file changed: %q, %v", got, err)
	}
}
