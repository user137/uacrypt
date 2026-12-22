package dstu

// #include "dstu_core.h"
import "C"

// SigningKey is a DSTU 4145 signing key (crypto_sign). Signing is deterministic
// (Kupyna-KMAC-derived nonce) - no RNG dependency beyond key generation.
//
// No runtime.SetFinalizer backstop - see AuthKey's own doc comment for why: Close() is the only
// way to free.
//
// Deprecated: DSTU 4145 m=163 gives about 80-bit security; use the m=257 SigningKey257 for new keys.
type SigningKey struct {
	ptr *C.DstuSigningKey
}

// GenerateSigningKey generates a fresh signing key from the OS CSPRNG.
//
// Deprecated: DSTU 4145 m=163 gives about 80-bit security; use the m=257 GenerateSigningKey257 for new keys.
func GenerateSigningKey() (*SigningKey, error) {
	var out *C.DstuSigningKey
	if err := statusError(C.dstu_sign_key_generate(&out)); err != nil {
		return nil, err
	}
	return &SigningKey{ptr: out}, nil
}

// SigningKeyFromBytes builds a signing key from a big-endian SignPrivateKeyBytes-byte scalar d.
// Returns a *ArgumentError if d is zero or >= the curve order.
//
// Deprecated: DSTU 4145 m=163 gives about 80-bit security; use the m=257 SigningKey257FromBytes for new keys.
func SigningKeyFromBytes(d []byte) (*SigningKey, error) {
	if len(d) != SignPrivateKeyBytes {
		return nil, &ArgumentError{"d must be exactly SignPrivateKeyBytes bytes"}
	}
	dPtr, _ := cBytes(d)
	var out *C.DstuSigningKey
	if err := statusError(C.dstu_sign_key_from_bytes(dPtr, &out)); err != nil {
		return nil, err
	}
	return &SigningKey{ptr: out}, nil
}

// Bytes copies out this key's big-endian SignPrivateKeyBytes-byte scalar encoding. The caller is
// responsible for wiping the returned slice once done (see Memzero) - this copies secret material
// into a Go-owned buffer the wrapped native key's own zeroize-on-drop cannot reach.
func (k *SigningKey) Bytes() []byte {
	mustBeOpen(k.ptr != nil, "SigningKey")
	out := make([]byte, SignPrivateKeyBytes)
	outPtr, _ := cBytes(out)
	mustSucceed(C.dstu_sign_key_bytes(k.ptr, outPtr))
	return out
}

// VerifyingKey derives the public verifying key for this signing key.
func (k *SigningKey) VerifyingKey() *VerifyingKey {
	mustBeOpen(k.ptr != nil, "SigningKey")
	return &VerifyingKey{ptr: C.dstu_sign_verifying_key(k.ptr)}
}

// Sign signs message, hashing it with Kupyna-256 internally.
// An empty message is refused with an argument error.
func (k *SigningKey) Sign(message []byte) ([]byte, error) {
	if k.ptr == nil {
		return nil, errClosed("SigningKey")
	}
	if len(message) == 0 {
		return nil, &ArgumentError{"the message is empty: DSTU 4145 signs only a non-empty message"}
	}
	sig := make([]byte, SignSignatureBytes)
	msgPtr, msgLen := cBytes(message)
	sigPtr, _ := cBytes(sig)
	if err := statusError(C.dstu_sign(k.ptr, msgPtr, msgLen, sigPtr)); err != nil {
		return nil, err
	}
	return sig, nil
}

// SignDigest signs an already-computed SignDigestBytes-byte Kupyna-256 digest directly - for a
// message hashed incrementally rather than held whole in memory.
// Never pass the digest of an empty message: DSTU 4145 excludes it, and a digest
// does not show it (D-287).
func (k *SigningKey) SignDigest(digest []byte) ([]byte, error) {
	if k.ptr == nil {
		return nil, errClosed("SigningKey")
	}
	if len(digest) != SignDigestBytes {
		return nil, &ArgumentError{"digest must be exactly SignDigestBytes bytes"}
	}
	sig := make([]byte, SignSignatureBytes)
	digestPtr, _ := cBytes(digest)
	sigPtr, _ := cBytes(sig)
	if err := statusError(C.dstu_sign_digest(k.ptr, digestPtr, sigPtr)); err != nil {
		return nil, err
	}
	return sig, nil
}

// Close releases the underlying native key. Safe to call more than once.
func (k *SigningKey) Close() error {
	if k.ptr != nil {
		C.dstu_sign_key_free(k.ptr)
		k.ptr = nil
	}
	return nil
}

// VerifyingKey is a DSTU 4145 public verifying key.
//
// No runtime.SetFinalizer backstop - see AuthKey's own doc comment for why: Close() is the only
// way to free.
//
// Deprecated: DSTU 4145 m=163 gives about 80-bit security; use the m=257 VerifyingKey257 for new keys.
type VerifyingKey struct {
	ptr *C.DstuVerifyingKey
}

// VerifyingKeyFromBytes builds a verifying key from SignPublicKeyBytes bytes of plain x || y
// encoding - no validation that the point is on the curve, matching the wrapped native function's
// own convention.
//
// Deprecated: DSTU 4145 m=163 gives about 80-bit security; use the m=257 VerifyingKey257FromBytes for new keys.
func VerifyingKeyFromBytes(b []byte) (*VerifyingKey, error) {
	if len(b) != SignPublicKeyBytes {
		return nil, &ArgumentError{"b must be exactly SignPublicKeyBytes bytes"}
	}
	ptr, _ := cBytes(b)
	return &VerifyingKey{ptr: C.dstu_verifying_key_from_bytes(ptr)}, nil
}

// Bytes copies out this key's plain x || y SignPublicKeyBytes-byte encoding (not the DSTU 4145
// standard's own compressed point encoding).
func (k *VerifyingKey) Bytes() []byte {
	mustBeOpen(k.ptr != nil, "VerifyingKey")
	out := make([]byte, SignPublicKeyBytes)
	outPtr, _ := cBytes(out)
	mustSucceed(C.dstu_verifying_key_to_bytes(k.ptr, outPtr))
	return out
}

// Verify verifies sig over message.
// An empty message never verifies.
func (k *VerifyingKey) Verify(message, sig []byte) (bool, error) {
	if k.ptr == nil {
		return false, errClosed("VerifyingKey")
	}
	if len(sig) != SignSignatureBytes {
		return false, &ArgumentError{"sig must be exactly SignSignatureBytes bytes"}
	}
	msgPtr, msgLen := cBytes(message)
	sigPtr, _ := cBytes(sig)
	return bool(C.dstu_verify(k.ptr, msgPtr, msgLen, sigPtr)), nil
}

// VerifyDigest verifies sig over an already-computed SignDigestBytes-byte digest directly.
// A digest does not show that the message was empty, which DSTU 4145 excludes: check
// that first (D-287).
func (k *VerifyingKey) VerifyDigest(digest, sig []byte) (bool, error) {
	if k.ptr == nil {
		return false, errClosed("VerifyingKey")
	}
	if len(digest) != SignDigestBytes {
		return false, &ArgumentError{"digest must be exactly SignDigestBytes bytes"}
	}
	if len(sig) != SignSignatureBytes {
		return false, &ArgumentError{"sig must be exactly SignSignatureBytes bytes"}
	}
	digestPtr, _ := cBytes(digest)
	sigPtr, _ := cBytes(sig)
	return bool(C.dstu_verify_digest(k.ptr, digestPtr, sigPtr)), nil
}

// Close releases the underlying native key. Safe to call more than once.
func (k *VerifyingKey) Close() error {
	if k.ptr != nil {
		C.dstu_verifying_key_free(k.ptr)
		k.ptr = nil
	}
	return nil
}
