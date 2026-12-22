package dstu

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// T-335/D-276: this binding against the shared API spec (crates/dstu-core/tests/vectors/api/):
// every operation and constant exists under its spec name, every old name still works but is
// Deprecated:, and every behavior case gives the spec's outcome and error category
// (docs/api-spec.md). Keys are objects here, so each operation a case uses is one entry of
// specOps, taking and returning raw bytes. Mirrors bindings/python/tests/test_api_spec.py.

func loadSpec(t *testing.T, name string, into any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "crates", "dstu-core", "tests", "vectors", "api", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatal(err)
	}
}

type specOperations struct {
	Operations []struct {
		ID    string            `json:"id"`
		Names map[string]string `json:"names"`
	} `json:"operations"`
	Constants []struct {
		Names map[string]string `json:"names"`
		Value int               `json:"value"`
	} `json:"constants"`
	DeprecatedAliases map[string][]struct {
		Old string `json:"old"`
		New string `json:"new"`
	} `json:"deprecated_aliases"`
}

// exportedDecls lists this package's exported top-level names and methods ("Type.Method"),
// with whether each one's doc comment has a "Deprecated:" paragraph.
func exportedDecls(t *testing.T) map[string]bool {
	t.Helper()
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, file)
	}
	out := map[string]bool{}
	deprecated := func(doc *ast.CommentGroup) bool { return strings.Contains(doc.Text(), "\nDeprecated: ") }
	for _, file := range files {
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				name := d.Name.Name
				if d.Recv != nil {
					recv := d.Recv.List[0].Type
					if star, ok := recv.(*ast.StarExpr); ok {
						recv = star.X
					}
					name = recv.(*ast.Ident).Name + "." + name
				}
				out[name] = deprecated(d.Doc)
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						out[s.Name.Name] = deprecated(d.Doc)
					case *ast.ValueSpec:
						for _, n := range s.Names {
							out[n.Name] = deprecated(s.Doc)
						}
					}
				}
			}
		}
	}
	return out
}

func TestEverySpecOperationExists(t *testing.T) {
	var spec specOperations
	loadSpec(t, "operations.json", &spec)
	decls := exportedDecls(t)
	for _, op := range spec.Operations {
		if _, ok := decls[op.Names["go"]]; !ok {
			t.Errorf("%s: no %s", op.ID, op.Names["go"])
		}
	}
	for _, alias := range spec.DeprecatedAliases["go"] {
		if deprecated, ok := decls[alias.Old]; !ok || !deprecated {
			t.Errorf("old name %s: exists=%v, Deprecated:=%v", alias.Old, ok, deprecated)
		}
		if _, ok := decls[alias.New]; !ok {
			t.Errorf("new name %s missing", alias.New)
		}
	}
}

func TestEverySpecConstantHasTheSpecValue(t *testing.T) {
	values := map[string]int{
		"AuthKeyBytes": AuthKeyBytes, "AuthTagBytes": AuthTagBytes,
		"BoxSecretKeyBytes": BoxSecretKeyBytes, "BoxPublicKeyBytes": BoxPublicKeyBytes,
		"BoxClassicalSecurityBits": BoxClassicalSecurityBits, "BoxOpenMinOverhead": BoxOpenMinOverhead,
		"BoxSealStreamPrefixBytes": BoxSealStreamPrefixBytes, "BoxOpenStreamPrefixBytes": BoxOpenStreamPrefixBytes,
		"Box384SecretKeyBytes": Box384SecretKeyBytes, "Box384PublicKeyBytes": Box384PublicKeyBytes,
		"Box384ClassicalSecurityBits": Box384ClassicalSecurityBits, "Box384OpenMinOverhead": Box384OpenMinOverhead,
		"Box384SealStreamPrefixBytes": Box384SealStreamPrefixBytes, "Box384OpenStreamPrefixBytes": Box384OpenStreamPrefixBytes,
		"Box512SecretKeyBytes": Box512SecretKeyBytes, "Box512PublicKeyBytes": Box512PublicKeyBytes,
		"Box512ClassicalSecurityBits": Box512ClassicalSecurityBits, "Box512OpenMinOverhead": Box512OpenMinOverhead,
		"Box512SealStreamPrefixBytes": Box512SealStreamPrefixBytes, "Box512OpenStreamPrefixBytes": Box512OpenStreamPrefixBytes,
		"GenericHash256Bytes": GenericHash256Bytes, "GenericHash384Bytes": GenericHash384Bytes,
		"GenericHash512Bytes": GenericHash512Bytes,
		"KdfKeyBytes":         KdfKeyBytes, "KdfContextBytes": KdfContextBytes, "KdfSubkeyBytes": KdfSubkeyBytes,
		"PwhashSaltBytes": PwhashSaltBytes, "PwhashKeyBytes": PwhashKeyBytes, "PwhashStrBytes": PwhashStrBytes,
		"PassphraseFileHeaderBytes": PassphraseFileHeaderBytes, "PassphraseFileSealStreamPrefixBytes": PassphraseFileSealStreamPrefixBytes,
		"SecretboxKeyBytes": SecretboxKeyBytes, "SecretboxOverhead": SecretboxOverhead,
		"SecretstreamKeyBytes": SecretstreamKeyBytes, "SecretstreamHeaderBytes": SecretstreamHeaderBytes,
		"SecretstreamTagBytes": SecretstreamTagBytes, "SecretstreamChunkBytes": SecretstreamChunkBytes,
		"SecretstreamFilePrefixBytes": SecretstreamFilePrefixBytes, "SecretstreamRecordOverheadBytes": SecretstreamRecordOverheadBytes,
		"SecretstreamMaxRecordBytes": SecretstreamMaxRecordBytes,
		"SignPrivateKeyBytes":        SignPrivateKeyBytes, "SignPublicKeyBytes": SignPublicKeyBytes,
		"SignSignatureBytes": SignSignatureBytes, "SignDigestBytes": SignDigestBytes,
		"SignClassicalSecurityBits": SignClassicalSecurityBits,
		"Sign257PrivateKeyBytes":    Sign257PrivateKeyBytes, "Sign257PublicKeyBytes": Sign257PublicKeyBytes,
		"Sign257SignatureBytes": Sign257SignatureBytes, "Sign257DigestBytes": Sign257DigestBytes,
		"Sign257ClassicalSecurityBits": Sign257ClassicalSecurityBits,
		"Sign431PrivateKeyBytes":       Sign431PrivateKeyBytes, "Sign431PublicKeyBytes": Sign431PublicKeyBytes,
		"Sign431SignatureBytes": Sign431SignatureBytes, "Sign431DigestBytes": Sign431DigestBytes,
		"Sign431ClassicalSecurityBits": Sign431ClassicalSecurityBits,
		"StreamKeyBytes":               StreamKeyBytes, "StreamOverhead": StreamOverhead,
	}
	var spec specOperations
	loadSpec(t, "operations.json", &spec)
	seen := map[string]bool{}
	for _, c := range spec.Constants {
		name := c.Names["go"]
		seen[name] = true
		got, ok := values[name]
		if !ok {
			t.Errorf("%s is not checked here", name)
		} else if got != c.Value {
			t.Errorf("%s = %d, spec says %d", name, got, c.Value)
		}
	}
	for name := range values {
		if !seen[name] {
			t.Errorf("%s is not in the spec", name)
		}
	}
}

func asBytes(t *testing.T, v any) []byte {
	t.Helper()
	switch b := v.(type) {
	case []byte:
		return b
	case string:
		return []byte(b)
	}
	t.Fatalf("not bytes: %#v", v)
	return nil
}

func asString(t *testing.T, v any) string {
	t.Helper()
	if s, ok := v.(string); ok {
		return s
	}
	return string(asBytes(t, v))
}

func asInt(t *testing.T, v any) int64 {
	t.Helper()
	n, ok := v.(int64)
	if !ok {
		t.Fatalf("not an int: %#v", v)
	}
	return n
}

type specOp func(t *testing.T, target any, a []any) (any, error)

// keyed builds the key from a's first argument, runs use on it, and closes it.
func keyed[K io.Closer](from func([]byte) (K, error), use func(K, []any) (any, error)) specOp {
	return func(t *testing.T, _ any, a []any) (any, error) {
		k, err := from(asBytes(t, a[0]))
		if err != nil {
			return nil, err
		}
		defer k.Close()
		return use(k, a[1:])
	}
}

func generated[K interface {
	io.Closer
	Bytes() []byte
}](gen func() (K, error)) specOp {
	return func(*testing.T, any, []any) (any, error) {
		k, err := gen()
		if err != nil {
			return nil, err
		}
		defer k.Close()
		return k.Bytes(), nil
	}
}

func specOps(t *testing.T) map[string]specOp {
	b := func(v any) []byte { return asBytes(t, v) }
	return map[string]specOp{
		"auth.keygen":  generated(GenerateAuthKey),
		"auth.compute": keyed(AuthKeyFromBytes, func(k *AuthKey, a []any) (any, error) { return k.Compute(b(a[0])), nil }),
		"auth.verify":  keyed(AuthKeyFromBytes, func(k *AuthKey, a []any) (any, error) { return nil, k.Verify(b(a[0]), b(a[1])) }),

		"box.keygen": generated(GenerateBoxSecretKey),
		"box.public_key": keyed(BoxSecretKeyFromBytes, func(k *BoxSecretKey, _ []any) (any, error) {
			p := k.PublicKey()
			defer p.Close()
			return p.Bytes(), nil
		}),
		"box.seal":      keyed(BoxPublicKeyFromBytes, func(k *BoxPublicKey, a []any) (any, error) { return k.Seal(b(a[0])) }),
		"box.open":      keyed(BoxSecretKeyFromBytes, func(k *BoxSecretKey, a []any) (any, error) { return k.Open(b(a[0])) }),
		"box384.keygen": generated(GenerateBox384SecretKey),
		"box384.public_key": keyed(Box384SecretKeyFromBytes, func(k *Box384SecretKey, _ []any) (any, error) {
			p := k.PublicKey()
			defer p.Close()
			return p.Bytes(), nil
		}),
		"box384.seal":   keyed(Box384PublicKeyFromBytes, func(k *Box384PublicKey, a []any) (any, error) { return k.Seal(b(a[0])) }),
		"box384.open":   keyed(Box384SecretKeyFromBytes, func(k *Box384SecretKey, a []any) (any, error) { return k.Open(b(a[0])) }),
		"box512.keygen": generated(GenerateBox512SecretKey),
		"box512.public_key": keyed(Box512SecretKeyFromBytes, func(k *Box512SecretKey, _ []any) (any, error) {
			p := k.PublicKey()
			defer p.Close()
			return p.Bytes(), nil
		}),
		"box512.seal": keyed(Box512PublicKeyFromBytes, func(k *Box512PublicKey, a []any) (any, error) { return k.Seal(b(a[0])) }),
		"box512.open": keyed(Box512SecretKeyFromBytes, func(k *Box512SecretKey, a []any) (any, error) { return k.Open(b(a[0])) }),

		"generichash.hash256": func(t *testing.T, _ any, a []any) (any, error) { return GenericHash256(b(a[0])), nil },
		"generichash.hash384": func(t *testing.T, _ any, a []any) (any, error) { return GenericHash384(b(a[0])), nil },
		"generichash.hash512": func(t *testing.T, _ any, a []any) (any, error) { return GenericHash512(b(a[0])), nil },
		"generichash.kupyna256_hasher.new": func(*testing.T, any, []any) (any, error) {
			return NewKupyna256Hasher(), nil
		},
		"generichash.kupyna256_hasher.update": func(t *testing.T, h any, a []any) (any, error) {
			return nil, h.(*Kupyna256Hasher).Update(b(a[0]))
		},
		"generichash.kupyna256_hasher.finalize": func(t *testing.T, h any, _ []any) (any, error) {
			return h.(*Kupyna256Hasher).Finalize()
		},
		"generichash.kupyna384_hasher.new": func(*testing.T, any, []any) (any, error) {
			return NewKupyna384Hasher(), nil
		},
		"generichash.kupyna384_hasher.update": func(t *testing.T, h any, a []any) (any, error) {
			return nil, h.(*Kupyna384Hasher).Update(b(a[0]))
		},
		"generichash.kupyna384_hasher.finalize": func(t *testing.T, h any, _ []any) (any, error) {
			return h.(*Kupyna384Hasher).Finalize()
		},
		"generichash.kupyna512_hasher.new": func(*testing.T, any, []any) (any, error) {
			return NewKupyna512Hasher(), nil
		},
		"generichash.kupyna512_hasher.update": func(t *testing.T, h any, a []any) (any, error) {
			return nil, h.(*Kupyna512Hasher).Update(b(a[0]))
		},
		"generichash.kupyna512_hasher.finalize": func(t *testing.T, h any, _ []any) (any, error) {
			return h.(*Kupyna512Hasher).Finalize()
		},

		"kdf.keygen": generated(GenerateKdfMasterKey),
		"kdf.derive_subkey": keyed(KdfMasterKeyFromBytes, func(k *KdfMasterKey, a []any) (any, error) {
			return k.DeriveSubkey(uint64(asInt(t, a[0])), b(a[1]))
		}),

		"key_line.encode": func(t *testing.T, _ any, a []any) (any, error) {
			return EncodeKeyLine(asString(t, a[0]), b(a[1]))
		},
		"key_line.decode": func(t *testing.T, _ any, a []any) (any, error) {
			return DecodeKeyLine(asString(t, a[0]), b(a[1]))
		},

		"pwhash.hash_password": func(t *testing.T, _ any, a []any) (any, error) {
			return HashPassword(b(a[0]), PwhashStrength(asInt(t, a[1])))
		},
		"pwhash.verify_password": func(t *testing.T, _ any, a []any) (any, error) {
			return VerifyPassword(b(a[0]), asString(t, a[1])), nil
		},
		"pwhash.derive_key": func(t *testing.T, _ any, a []any) (any, error) {
			return DeriveKey(b(a[0]), b(a[1]), PwhashStrength(asInt(t, a[2])))
		},

		"randombytes.buf": func(t *testing.T, _ any, a []any) (any, error) { return RandomBytes(int(asInt(t, a[0]))) },

		"secretbox.keygen": generated(GenerateSecretboxKey),
		"secretbox.seal":   keyed(SecretboxKeyFromBytes, func(k *SecretboxKey, a []any) (any, error) { return k.Seal(b(a[0])) }),
		"secretbox.open":   keyed(SecretboxKeyFromBytes, func(k *SecretboxKey, a []any) (any, error) { return k.Open(b(a[0])) }),

		"secretstream.keygen": generated(GenerateSecretstreamKey),
		"secretstream.push_state.new": keyed(SecretstreamKeyFromBytes, func(k *SecretstreamKey, _ []any) (any, error) {
			return NewSecretStreamPushState(k)
		}),
		"secretstream.pull_state.new": keyed(SecretstreamKeyFromBytes, func(k *SecretstreamKey, a []any) (any, error) {
			return NewSecretStreamPullState(k, b(a[0]))
		}),
		"secretstream.file_encryptor.new": keyed(SecretstreamKeyFromBytes, func(k *SecretstreamKey, _ []any) (any, error) {
			return NewSecretStreamFileEncryptor(k)
		}),
		"secretstream.file_decryptor.new": keyed(SecretstreamKeyFromBytes, func(k *SecretstreamKey, _ []any) (any, error) {
			return NewSecretStreamFileDecryptor(k), nil
		}),
		"secretstream.push_state.header": func(_ *testing.T, s any, _ []any) (any, error) {
			return s.(*SecretStreamPushState).Header(), nil
		},
		"secretstream.push_state.is_finalized": func(_ *testing.T, s any, _ []any) (any, error) {
			return s.(*SecretStreamPushState).IsFinalized(), nil
		},
		"secretstream.push_state.push": func(_ *testing.T, s any, a []any) (any, error) {
			ct, _, err := s.(*SecretStreamPushState).Push(a[0].(SecretstreamTag), b(a[1]))
			return ct, err
		},
		"secretstream.pull_state.is_finalized": func(_ *testing.T, s any, _ []any) (any, error) {
			return s.(*SecretStreamPullState).IsFinalized(), nil
		},
		"secretstream.file_encryptor.box_seal": keyed(BoxPublicKeyFromBytes, func(k *BoxPublicKey, _ []any) (any, error) {
			return NewSecretStreamFileEncryptorBoxSeal(k)
		}),
		"secretstream.file_decryptor.box_open": keyed(BoxSecretKeyFromBytes, func(k *BoxSecretKey, a []any) (any, error) {
			return NewSecretStreamFileDecryptorBoxOpen(k, b(a[0]))
		}),
		"secretstream.file_encryptor.box384_seal": keyed(Box384PublicKeyFromBytes, func(k *Box384PublicKey, _ []any) (any, error) {
			return NewSecretStreamFileEncryptorBox384Seal(k)
		}),
		"secretstream.file_decryptor.box384_open": keyed(Box384SecretKeyFromBytes, func(k *Box384SecretKey, a []any) (any, error) {
			return NewSecretStreamFileDecryptorBox384Open(k, b(a[0]))
		}),
		"secretstream.file_encryptor.box512_seal": keyed(Box512PublicKeyFromBytes, func(k *Box512PublicKey, _ []any) (any, error) {
			return NewSecretStreamFileEncryptorBox512Seal(k)
		}),
		"secretstream.file_decryptor.box512_open": keyed(Box512SecretKeyFromBytes, func(k *Box512SecretKey, a []any) (any, error) {
			return NewSecretStreamFileDecryptorBox512Open(k, b(a[0]))
		}),
		"secretstream.pull_state.pull": func(_ *testing.T, s any, a []any) (any, error) {
			pt, _, err := s.(*SecretStreamPullState).Pull(a[0].(SecretstreamTag), b(a[1]), b(a[2]))
			return pt, err
		},
		"secretstream.file_encryptor.seal_chunk": func(_ *testing.T, e any, a []any) (any, error) {
			return e.(*SecretStreamFileEncryptor).SealChunk(b(a[0]))
		},
		"secretstream.file_encryptor.seal_final": func(_ *testing.T, e any, a []any) (any, error) {
			return e.(*SecretStreamFileEncryptor).SealFinal(b(a[0]))
		},
		"secretstream.file_decryptor.feed": func(_ *testing.T, d any, a []any) (any, error) {
			return d.(*SecretStreamFileDecryptor).Feed(b(a[0]))
		},
		"secretstream.file_decryptor.finish": func(_ *testing.T, d any, _ []any) (any, error) {
			return d.(*SecretStreamFileDecryptor).Finish()
		},
		"secretstream.file_encryptor.passphrase_seal": func(_ *testing.T, _ any, a []any) (any, error) {
			return NewSecretStreamFileEncryptorPassphraseSeal(b(a[0]))
		},
		"secretstream.file_decryptor.passphrase_open": func(_ *testing.T, _ any, a []any) (any, error) {
			return NewSecretStreamFileDecryptorPassphraseOpen(b(a[0]), b(a[1]))
		},

		"self_test": func(*testing.T, any, []any) (any, error) { return nil, SelfTest() },

		"sign.keygen": generated(GenerateSigningKey),
		"sign.verifying_key": keyed(SigningKeyFromBytes, func(k *SigningKey, _ []any) (any, error) {
			v := k.VerifyingKey()
			defer v.Close()
			return v.Bytes(), nil
		}),
		"sign.sign":        keyed(SigningKeyFromBytes, func(k *SigningKey, a []any) (any, error) { return k.Sign(b(a[0])), nil }),
		"sign.sign_digest": keyed(SigningKeyFromBytes, func(k *SigningKey, a []any) (any, error) { return k.SignDigest(b(a[0])) }),
		"sign.verify": keyed(VerifyingKeyFromBytes, func(k *VerifyingKey, a []any) (any, error) {
			return k.Verify(b(a[0]), b(a[1]))
		}),
		"sign.verify_digest": keyed(VerifyingKeyFromBytes, func(k *VerifyingKey, a []any) (any, error) {
			return k.VerifyDigest(b(a[0]), b(a[1]))
		}),
		"sign257.keygen": generated(GenerateSigningKey257),
		"sign257.verifying_key": keyed(SigningKey257FromBytes, func(k *SigningKey257, _ []any) (any, error) {
			v := k.VerifyingKey()
			defer v.Close()
			return v.Bytes(), nil
		}),
		"sign257.sign":        keyed(SigningKey257FromBytes, func(k *SigningKey257, a []any) (any, error) { return k.Sign(b(a[0])), nil }),
		"sign257.sign_digest": keyed(SigningKey257FromBytes, func(k *SigningKey257, a []any) (any, error) { return k.SignDigest(b(a[0])) }),
		"sign257.verify": keyed(VerifyingKey257FromBytes, func(k *VerifyingKey257, a []any) (any, error) {
			return k.Verify(b(a[0]), b(a[1]))
		}),
		"sign257.verify_digest": keyed(VerifyingKey257FromBytes, func(k *VerifyingKey257, a []any) (any, error) {
			return k.VerifyDigest(b(a[0]), b(a[1]))
		}),
		"sign431.keygen": generated(GenerateSigningKey431),
		"sign431.verifying_key": keyed(SigningKey431FromBytes, func(k *SigningKey431, _ []any) (any, error) {
			v := k.VerifyingKey()
			defer v.Close()
			return v.Bytes(), nil
		}),
		"sign431.sign":        keyed(SigningKey431FromBytes, func(k *SigningKey431, a []any) (any, error) { return k.Sign(b(a[0])), nil }),
		"sign431.sign_digest": keyed(SigningKey431FromBytes, func(k *SigningKey431, a []any) (any, error) { return k.SignDigest(b(a[0])) }),
		"sign431.verify": keyed(VerifyingKey431FromBytes, func(k *VerifyingKey431, a []any) (any, error) {
			return k.Verify(b(a[0]), b(a[1]))
		}),
		"sign431.verify_digest": keyed(VerifyingKey431FromBytes, func(k *VerifyingKey431, a []any) (any, error) {
			return k.VerifyDigest(b(a[0]), b(a[1]))
		}),

		"stream.keygen":  generated(GenerateStreamCipherKey),
		"stream.encrypt": keyed(StreamCipherKeyFromBytes, func(k *StreamCipherKey, a []any) (any, error) { return k.Encrypt(b(a[0])) }),
		"stream.decrypt": keyed(StreamCipherKeyFromBytes, func(k *StreamCipherKey, a []any) (any, error) { return k.Decrypt(b(a[0])) }),
	}
}

type behaviorStep struct {
	Op     string                       `json:"op"`
	Args   []map[string]json.RawMessage `json:"args"`
	Save   string                       `json:"save"`
	On     string                       `json:"on"`
	Expect map[string]json.RawMessage   `json:"expect"`
}

func specArg(t *testing.T, spec map[string]json.RawMessage, saved map[string]any) any {
	t.Helper()
	str := func(key string) string {
		var s string
		if err := json.Unmarshal(spec[key], &s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	hexBytes := func(key string) []byte {
		out, err := hex.DecodeString(str(key))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	switch {
	case spec["hex"] != nil && spec["append"] == nil:
		return hexBytes("hex")
	case spec["fill"] != nil:
		var fill [2]int
		if err := json.Unmarshal(spec["fill"], &fill); err != nil {
			t.Fatal(err)
		}
		out := make([]byte, fill[1])
		for i := range out {
			out[i] = byte(fill[0])
		}
		return out
	case spec["ref"] != nil:
		return saved[str("ref")]
	case spec["flip"] != nil:
		out := append([]byte(nil), asBytes(t, saved[str("flip")])...)
		var at int
		if err := json.Unmarshal(spec["at"], &at); err != nil {
			t.Fatal(err)
		}
		if at < 0 {
			at += len(out)
		}
		out[at] ^= 1
		return out
	case spec["append"] != nil:
		return append(append([]byte(nil), asBytes(t, saved[str("append")])...), hexBytes("hex")...)
	case spec["int"] != nil:
		var n int64
		if err := json.Unmarshal(spec["int"], &n); err != nil {
			t.Fatal(err)
		}
		return n
	case spec["text"] != nil:
		return str("text")
	case spec["utf8"] != nil:
		return []byte(str("utf8"))
	case spec["tag"] != nil:
		return map[string]SecretstreamTag{"message": TagMessage, "push": TagPush, "rekey": TagRekey, "final": TagFinal}[str("tag")]
	}
	t.Fatalf("unknown argument %v", spec)
	return nil
}

func TestEveryBehaviorCaseGivesTheSpecOutcome(t *testing.T) {
	var spec struct {
		Cases []struct {
			Name  string         `json:"name"`
			Steps []behaviorStep `json:"steps"`
		} `json:"cases"`
	}
	loadSpec(t, "behavior.json", &spec)
	for _, c := range spec.Cases {
		t.Run(c.Name, func(t *testing.T) {
			ops := specOps(t)
			saved := map[string]any{}
			defer func() {
				for _, v := range saved {
					if closer, ok := v.(io.Closer); ok {
						if err := closer.Close(); err != nil {
							t.Error(err)
						}
					}
				}
			}()
			for _, step := range c.Steps {
				op, ok := ops[step.Op]
				if !ok {
					t.Fatalf("no entry for %s", step.Op)
				}
				args := make([]any, len(step.Args))
				for i, a := range step.Args {
					args[i] = specArg(t, a, saved)
				}
				var target any
				if step.On != "" {
					target = saved[step.On]
				}
				got, err := op(t, target, args)
				if raw, ok := step.Expect["error"]; ok {
					var category string
					if jerr := json.Unmarshal(raw, &category); jerr != nil {
						t.Fatal(jerr)
					}
					var argErr *ArgumentError
					var cryptoErr *CryptoError
					switch category {
					case "argument", "state":
						if !errors.As(err, &argErr) {
							t.Fatalf("%s: want *ArgumentError, got %v", step.Op, err)
						}
					case "crypto":
						if !errors.As(err, &cryptoErr) {
							t.Fatalf("%s: want *CryptoError, got %v", step.Op, err)
						}
					default:
						t.Fatalf("unknown category %s", category)
					}
					continue
				}
				if err != nil {
					t.Fatalf("%s: %v", step.Op, err)
				}
				for kind, raw := range step.Expect {
					switch kind {
					case "ok":
					case "returns":
						var want bool
						if jerr := json.Unmarshal(raw, &want); jerr != nil {
							t.Fatal(jerr)
						}
						if got.(bool) != want {
							t.Fatalf("%s returned %v, want %v", step.Op, got, want)
						}
					case "equals", "not_equals":
						var wantSpec map[string]json.RawMessage
						if jerr := json.Unmarshal(raw, &wantSpec); jerr != nil {
							t.Fatal(jerr)
						}
						same := string(asBytes(t, specArg(t, wantSpec, saved))) == string(asBytes(t, got))
						if same != (kind == "equals") {
							t.Fatalf("%s: %s failed", step.Op, kind)
						}
					case "length":
						var want int
						if jerr := json.Unmarshal(raw, &want); jerr != nil {
							t.Fatal(jerr)
						}
						if len(asBytes(t, got)) != want {
							t.Fatalf("%s: length %d, want %d", step.Op, len(asBytes(t, got)), want)
						}
					default:
						t.Fatalf("unknown expectation %s", kind)
					}
				}
				if step.Save != "" {
					saved[step.Save] = got
				}
			}
		})
	}
}
