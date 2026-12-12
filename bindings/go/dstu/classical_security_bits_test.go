package dstu

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// T-334(a): each curve-based module's classical security level equals the shared vector
// (crates/dstu-core/tests/vectors/classical_security_bits.json), and only the m=163 sign API
// carries a "Deprecated:" doc paragraph. Mirrors bindings/python/tests/test_classical_security_bits.py.

func TestClassicalSecurityBitsMatchTheSharedVector(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "crates", "dstu-core", "tests", "vectors", "classical_security_bits.json"))
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]int
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	got := map[string]int{
		"sign":    SignClassicalSecurityBits,
		"sign257": Sign257ClassicalSecurityBits,
		"sign431": Sign431ClassicalSecurityBits,
		"box":     BoxClassicalSecurityBits,
		"box384":  Box384ClassicalSecurityBits,
		"box512":  Box512ClassicalSecurityBits,
	}
	for key, value := range got {
		if want[key] != value {
			t.Errorf("%s: got %d, want %d", key, value, want[key])
		}
	}
	if SignClassicalSecurityBits >= 128 || Sign257ClassicalSecurityBits < 128 {
		t.Error("an application's >= 128 minimum must reject m=163 and accept m=257")
	}
	if Sign431ClassicalSecurityBits < 192 {
		t.Error("m=431 must meet a 192-bit minimum")
	}
}

// deprecatedDecls maps each top-level type/func name in file to whether its doc comment has a
// "Deprecated:" paragraph (the form go vet, gopls and pkg.go.dev recognize).
func deprecatedDecls(t *testing.T, file string) map[string]bool {
	parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, decl := range parsed.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil {
				out[d.Name.Name] = strings.Contains(d.Doc.Text(), "\nDeprecated: ")
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				if ts, ok := spec.(*ast.TypeSpec); ok {
					out[ts.Name.Name] = strings.Contains(d.Doc.Text(), "\nDeprecated: ")
				}
			}
		}
	}
	return out
}

func TestOnlyTheM163SignAPIIsDeprecated(t *testing.T) {
	for name, deprecated := range deprecatedDecls(t, "sign.go") {
		if !deprecated {
			t.Errorf("sign.go: %s lacks a Deprecated: paragraph", name)
		}
	}
	for _, file := range []string{"sign257.go", "sign431.go", "box.go", "box384.go", "box512.go"} {
		for name, deprecated := range deprecatedDecls(t, file) {
			if deprecated {
				t.Errorf("%s: %s is marked Deprecated", file, name)
			}
		}
	}
}
