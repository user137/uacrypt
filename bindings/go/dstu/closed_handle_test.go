package dstu

import (
	"bytes"
	"errors"
	"testing"
)

// A closed key must refuse every use. The C functions refuse a NULL key too, but with a status that
// is an internal error here, so each method checks first and says that the handle is closed.
func TestEveryUseOfAClosedHandleIsRefused(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	d32, sealed := make([]byte, 32), make([]byte, 400)
	ctx := make([]byte, KdfContextBytes)
	uses := map[string]func() error{}

	auth, err := GenerateAuthKey()
	must(err)
	must(auth.Close())
	uses["AuthKey.Bytes"] = func() error { auth.Bytes(); return nil }
	uses["AuthKey.Compute"] = func() error { auth.Compute(d32); return nil }
	uses["AuthKey.Verify"] = func() error { return auth.Verify(d32, make([]byte, AuthTagBytes)) }

	kdf, err := GenerateKdfMasterKey()
	must(err)
	must(kdf.Close())
	uses["KdfMasterKey.Bytes"] = func() error { kdf.Bytes(); return nil }
	uses["KdfMasterKey.DeriveSubkey"] = func() error { _, err := kdf.DeriveSubkey(1, ctx); return err }

	sb, err := GenerateSecretboxKey()
	must(err)
	must(sb.Close())
	uses["SecretboxKey.Bytes"] = func() error { sb.Bytes(); return nil }
	uses["SecretboxKey.Seal"] = func() error { _, err := sb.Seal(d32); return err }
	uses["SecretboxKey.Open"] = func() error { _, err := sb.Open(sealed); return err }

	sc, err := GenerateStreamCipherKey()
	must(err)
	must(sc.Close())
	uses["StreamCipherKey.Bytes"] = func() error { sc.Bytes(); return nil }
	uses["StreamCipherKey.Encrypt"] = func() error { _, err := sc.Encrypt(d32); return err }
	uses["StreamCipherKey.Decrypt"] = func() error { _, err := sc.Decrypt(sealed); return err }

	ss, err := GenerateSecretstreamKey()
	must(err)
	must(ss.Close())
	uses["SecretstreamKey.Bytes"] = func() error { ss.Bytes(); return nil }
	uses["NewSecretStreamFileEncryptor"] = func() error { _, err := NewSecretStreamFileEncryptor(ss); return err }
	uses["NewSecretStreamFileDecryptor"] = func() error { NewSecretStreamFileDecryptor(ss); return nil }
	uses["NewSecretStreamPushState"] = func() error { _, err := NewSecretStreamPushState(ss); return err }
	uses["NewSecretStreamPullState"] = func() error {
		_, err := NewSecretStreamPullState(ss, make([]byte, SecretstreamHeaderBytes))
		return err
	}
	uses["NewSecretStreamEncryptWriter"] = func() error {
		_, err := NewSecretStreamEncryptWriter(&bytes.Buffer{}, ss, true)
		return err
	}

	bs, err := GenerateBoxSecretKey()
	must(err)
	bp := bs.PublicKey()
	must(bs.Close())
	must(bp.Close())
	uses["BoxSecretKey.Bytes"] = func() error { bs.Bytes(); return nil }
	uses["BoxSecretKey.PublicKey"] = func() error { bs.PublicKey(); return nil }
	uses["BoxSecretKey.Open"] = func() error { _, err := bs.Open(sealed); return err }
	uses["BoxPublicKey.Bytes"] = func() error { bp.Bytes(); return nil }
	uses["BoxPublicKey.Seal"] = func() error { _, err := bp.Seal(d32); return err }
	uses["NewBoxEncryptWriter"] = func() error {
		_, err := NewBoxEncryptWriter(&bytes.Buffer{}, bp, true)
		return err
	}
	uses["FileDecryptorBoxOpen"] = func() error {
		_, err := NewSecretStreamFileDecryptorBoxOpen(bs, make([]byte, BoxSealStreamPrefixBytes))
		return err
	}

	bs384, err := GenerateBox384SecretKey()
	must(err)
	bp384 := bs384.PublicKey()
	must(bs384.Close())
	must(bp384.Close())
	uses["Box384SecretKey.Bytes"] = func() error { bs384.Bytes(); return nil }
	uses["Box384SecretKey.PublicKey"] = func() error { bs384.PublicKey(); return nil }
	uses["Box384SecretKey.Open"] = func() error { _, err := bs384.Open(sealed); return err }
	uses["Box384PublicKey.Bytes"] = func() error { bp384.Bytes(); return nil }
	uses["Box384PublicKey.Seal"] = func() error { _, err := bp384.Seal(d32); return err }
	uses["NewBox384EncryptWriter"] = func() error {
		_, err := NewBox384EncryptWriter(&bytes.Buffer{}, bp384, true)
		return err
	}
	uses["FileDecryptorBox384Open"] = func() error {
		_, err := NewSecretStreamFileDecryptorBox384Open(bs384, make([]byte, Box384SealStreamPrefixBytes))
		return err
	}

	bs512, err := GenerateBox512SecretKey()
	must(err)
	bp512 := bs512.PublicKey()
	must(bs512.Close())
	must(bp512.Close())
	uses["Box512SecretKey.Bytes"] = func() error { bs512.Bytes(); return nil }
	uses["Box512SecretKey.PublicKey"] = func() error { bs512.PublicKey(); return nil }
	uses["Box512SecretKey.Open"] = func() error { _, err := bs512.Open(sealed); return err }
	uses["Box512PublicKey.Bytes"] = func() error { bp512.Bytes(); return nil }
	uses["Box512PublicKey.Seal"] = func() error { _, err := bp512.Seal(d32); return err }
	uses["NewBox512EncryptWriter"] = func() error {
		_, err := NewBox512EncryptWriter(&bytes.Buffer{}, bp512, true)
		return err
	}
	uses["FileDecryptorBox512Open"] = func() error {
		_, err := NewSecretStreamFileDecryptorBox512Open(bs512, make([]byte, Box512SealStreamPrefixBytes))
		return err
	}

	sk, err := GenerateSigningKey()
	must(err)
	vk := sk.VerifyingKey()
	must(sk.Close())
	must(vk.Close())
	dig, sig := make([]byte, SignDigestBytes), make([]byte, SignSignatureBytes)
	uses["SigningKey.Bytes"] = func() error { sk.Bytes(); return nil }
	uses["SigningKey.VerifyingKey"] = func() error { sk.VerifyingKey(); return nil }
	uses["SigningKey.Sign"] = func() error { _, err := sk.Sign(d32); return err }
	uses["SigningKey.SignDigest"] = func() error { _, err := sk.SignDigest(dig); return err }
	uses["VerifyingKey.Bytes"] = func() error { vk.Bytes(); return nil }
	uses["VerifyingKey.Verify"] = func() error { _, err := vk.Verify(d32, sig); return err }
	uses["VerifyingKey.VerifyDigest"] = func() error { _, err := vk.VerifyDigest(dig, sig); return err }

	sk257, err := GenerateSigningKey257()
	must(err)
	vk257 := sk257.VerifyingKey()
	must(sk257.Close())
	must(vk257.Close())
	dig257, sig257 := make([]byte, Sign257DigestBytes), make([]byte, Sign257SignatureBytes)
	uses["SigningKey257.Bytes"] = func() error { sk257.Bytes(); return nil }
	uses["SigningKey257.VerifyingKey"] = func() error { sk257.VerifyingKey(); return nil }
	uses["SigningKey257.Sign"] = func() error { _, err := sk257.Sign(d32); return err }
	uses["SigningKey257.SignDigest"] = func() error { _, err := sk257.SignDigest(dig257); return err }
	uses["VerifyingKey257.Bytes"] = func() error { vk257.Bytes(); return nil }
	uses["VerifyingKey257.Verify"] = func() error { _, err := vk257.Verify(d32, sig257); return err }
	uses["VerifyingKey257.VerifyDigest"] = func() error { _, err := vk257.VerifyDigest(dig257, sig257); return err }

	sk431, err := GenerateSigningKey431()
	must(err)
	vk431 := sk431.VerifyingKey()
	must(sk431.Close())
	must(vk431.Close())
	dig431, sig431 := make([]byte, Sign431DigestBytes), make([]byte, Sign431SignatureBytes)
	uses["SigningKey431.Bytes"] = func() error { sk431.Bytes(); return nil }
	uses["SigningKey431.VerifyingKey"] = func() error { sk431.VerifyingKey(); return nil }
	uses["SigningKey431.Sign"] = func() error { _, err := sk431.Sign(d32); return err }
	uses["SigningKey431.SignDigest"] = func() error { _, err := sk431.SignDigest(dig431); return err }
	uses["VerifyingKey431.Bytes"] = func() error { vk431.Bytes(); return nil }
	uses["VerifyingKey431.Verify"] = func() error { _, err := vk431.Verify(d32, sig431); return err }
	uses["VerifyingKey431.VerifyDigest"] = func() error { _, err := vk431.VerifyDigest(dig431, sig431); return err }

	h256 := NewKupyna256Hasher()
	must(h256.Close())
	uses["Kupyna256Hasher.Update"] = func() error { return h256.Update(d32) }
	uses["Kupyna256Hasher.Finalize"] = func() error { _, err := h256.Finalize(); return err }

	h384 := NewKupyna384Hasher()
	must(h384.Close())
	uses["Kupyna384Hasher.Update"] = func() error { return h384.Update(d32) }
	uses["Kupyna384Hasher.Finalize"] = func() error { _, err := h384.Finalize(); return err }

	h512 := NewKupyna512Hasher()
	must(h512.Close())
	uses["Kupyna512Hasher.Update"] = func() error { return h512.Update(d32) }
	uses["Kupyna512Hasher.Finalize"] = func() error { _, err := h512.Finalize(); return err }

	live, err := GenerateSecretstreamKey()
	must(err)
	defer live.Close()
	push, err := NewSecretStreamPushState(live)
	must(err)
	pull, err := NewSecretStreamPullState(live, push.Header())
	must(err)
	must(push.Close())
	must(pull.Close())
	uses["SecretStreamPushState.IsFinalized"] = func() error { push.IsFinalized(); return nil }
	uses["SecretStreamPushState.Push"] = func() error { _, _, err := push.Push(TagMessage, d32); return err }
	uses["SecretStreamPullState.IsFinalized"] = func() error { pull.IsFinalized(); return nil }
	uses["SecretStreamPullState.Pull"] = func() error {
		_, _, err := pull.Pull(TagMessage, d32, make([]byte, SecretstreamTagBytes))
		return err
	}
	fenc, err := NewSecretStreamFileEncryptor(live)
	must(err)
	must(fenc.Close())
	uses["SecretStreamFileEncryptor.SealFinal"] = func() error { _, err := fenc.SealFinal(d32); return err }
	fdec := NewSecretStreamFileDecryptor(live)
	must(fdec.Close())
	uses["SecretStreamFileDecryptor.Feed"] = func() error { _, err := fdec.Feed(d32); return err }
	uses["SecretStreamFileDecryptor.Finish"] = func() error { _, err := fdec.Finish(); return err }

	for name, use := range uses {
		t.Run(name, func(t *testing.T) {
			err := func() (err error) {
				defer func() {
					if r := recover(); r != nil {
						e, ok := r.(error)
						if !ok {
							t.Fatalf("panicked with %v, not an error", r)
						}
						err = e
					}
				}()
				return use()
			}()
			var want *ArgumentError
			if !errors.As(err, &want) {
				t.Fatalf("got %v (%T), want an *ArgumentError", err, err)
			}
		})
	}
}

func TestSecretStreamWriterRefusesWriteAfterClose(t *testing.T) {
	key, err := GenerateSecretstreamKey()
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()
	w, err := NewSecretStreamEncryptWriter(&bytes.Buffer{}, key, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	var want *ArgumentError
	if n, err := w.Write([]byte("lost")); n != 0 || !errors.As(err, &want) {
		t.Fatalf("Write after Close: n=%d err=%v, want 0 and an *ArgumentError", n, err)
	}
}
