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
	for _, name := range []string{"symmetric.key", "report.from-pass"} {
		if info, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		} else if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode is %v", name, info.Mode().Perm())
		}
	}
}

func TestKeysAndFilesNeverReplacesAFile(t *testing.T) {
	for _, name := range []string{"symmetric.key", "report.from-pass.part"} {
		dir := t.TempDir()
		file := filepath.Join(dir, name)
		if err := os.WriteFile(file, []byte("already here"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := runKeysAndFiles(dir); err == nil {
			t.Errorf("%s: the example ignored the file", name)
		}
		if got, err := os.ReadFile(file); err != nil || string(got) != "already here" {
			t.Errorf("%s changed: %q, %v", name, got, err)
		}
	}
}

// A folder of the target's name makes the rename fail; the plaintext must not stay in the .part file.
func TestSaveDecryptedLeavesNothingWhenTheRenameFails(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "report.from-pass", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := runKeysAndFiles(dir); err == nil {
		t.Error("the example replaced a folder")
	}
	if _, err := os.Stat(filepath.Join(dir, "report.from-pass.part")); !os.IsNotExist(err) {
		t.Errorf("the .part file stayed: %v", err)
	}
}
