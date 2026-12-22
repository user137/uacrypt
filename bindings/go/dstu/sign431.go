package dstu

// #include "dstu_core.h"
import "C"

// SigningKey431 is a DSTU 4145 m=431 signing key (crypto_sign431, T-338) - about 192-bit
// security; tools built for Diia's m=257 signatures do not verify it. Same shape as
// SigningKey257, a distinct type - not interchangeable with it. Signing is deterministic (Kupyna-KMAC-derived nonce) -
// no RNG dependency beyond key generation.
//
// No runtime.SetFinalizer backstop - see AuthKey's own doc comment for why: Close() is the only
// way to free.
type SigningKey431 struct {
	ptr *C.DstuSigningKey431
}

// GenerateSigningKey431 generates a fresh signing key from the OS CSPRNG.
func GenerateSigningKey431() (*SigningKey431, error) {
	var out *C.DstuSigningKey431
	if err := statusError(C.dstu_sign431_key_generate(&out)); err != nil {
		return nil, err
	}
	return &SigningKey431{ptr: out}, nil
}

// SigningKey431FromBytes builds a signing key from a big-endian Sign431PrivateKeyBytes-byte
// scalar d. Returns a *ArgumentError if d is zero or >= the curve order.
func SigningKey431FromBytes(d []byte) (*SigningKey431, error) {
	if len(d) != Sign431PrivateKeyBytes {
		return nil, &ArgumentError{"d must be exactly Sign431PrivateKeyBytes bytes"}
	}
	dPtr, _ := cBytes(d)
	var out *C.DstuSigningKey431
	if err := statusError(C.dstu_sign431_key_from_bytes(dPtr, &out)); err != nil {
		return nil, err
	}
	return &SigningKey431{ptr: out}, nil
}

// Bytes copies out this key's big-endian Sign431PrivateKeyBytes-byte scalar encoding. The caller
// is responsible for wiping the returned slice once done (see Memzero) - this copies secret
// material into a Go-owned buffer the wrapped native key's own zeroize-on-drop cannot reach.
func (k *SigningKey431) Bytes() []byte {
	mustBeOpen(k.ptr != nil, "SigningKey431")
	out := make([]byte, Sign431PrivateKeyBytes)
	outPtr, _ := cBytes(out)
	mustSucceed(C.dstu_sign431_key_bytes(k.ptr, outPtr))
	return out
}

// VerifyingKey derives the public verifying key for this signing key.
func (k *SigningKey431) VerifyingKey() *VerifyingKey431 {
	mustBeOpen(k.ptr != nil, "SigningKey431")
	return &VerifyingKey431{ptr: C.dstu_sign431_verifying_key(k.ptr)}
}

// Sign signs message, hashing it with Kupyna-384 internally.
// An empty message is refused with an argument error.
func (k *SigningKey431) Sign(message []byte) ([]byte, error) {
	if k.ptr == nil {
		return nil, errClosed("SigningKey431")
	}
	if len(message) == 0 {
		return nil, &ArgumentError{"the message is empty: DSTU 4145 signs only a non-empty message"}
	}
	sig := make([]byte, Sign431SignatureBytes)
	msgPtr, msgLen := cBytes(message)
	sigPtr, _ := cBytes(sig)
	if err := statusError(C.dstu_sign431(k.ptr, msgPtr, msgLen, sigPtr)); err != nil {
		return nil, err
	}
	return sig, nil
}

// SignDigest signs an already-computed Sign431DigestBytes-byte Kupyna-384 digest directly - for a
// message hashed incrementally rather than held whole in memory.
// Never pass the digest of an empty message: DSTU 4145 excludes it, and a digest
// does not show it (D-287).
func (k *SigningKey431) SignDigest(digest []byte) ([]byte, error) {
	if k.ptr == nil {
		return nil, errClosed("SigningKey431")
	}
	if len(digest) != Sign431DigestBytes {
		return nil, &ArgumentError{"digest must be exactly Sign431DigestBytes bytes"}
	}
	sig := make([]byte, Sign431SignatureBytes)
	digestPtr, _ := cBytes(digest)
	sigPtr, _ := cBytes(sig)
	if err := statusError(C.dstu_sign431_digest(k.ptr, digestPtr, sigPtr)); err != nil {
		return nil, err
	}
	return sig, nil
}

// Close releases the underlying native key. Safe to call more than once.
func (k *SigningKey431) Close() error {
	if k.ptr != nil {
		C.dstu_sign431_key_free(k.ptr)
		k.ptr = nil
	}
	return nil
}

// VerifyingKey431 is a DSTU 4145 m=431 public verifying key. No curve-tag byte at this layer - the
// tag/dispatch mechanism lives at the uacrypt serialization layer only (D-118), the same
// convention the underlying C ABI's own module doc documents.
//
// No runtime.SetFinalizer backstop - see AuthKey's own doc comment for why: Close() is the only
// way to free.
type VerifyingKey431 struct {
	ptr *C.DstuVerifyingKey431
}

// VerifyingKey431FromBytes builds a verifying key from Sign431PublicKeyBytes bytes of plain
// x || y encoding - no validation that the point is on the curve, matching the wrapped native
// function's own convention.
func VerifyingKey431FromBytes(b []byte) (*VerifyingKey431, error) {
	if len(b) != Sign431PublicKeyBytes {
		return nil, &ArgumentError{"b must be exactly Sign431PublicKeyBytes bytes"}
	}
	ptr, _ := cBytes(b)
	return &VerifyingKey431{ptr: C.dstu_verifying_key431_from_bytes(ptr)}, nil
}

// Bytes copies out this key's plain x || y Sign431PublicKeyBytes-byte encoding (not the DSTU 4145
// standard's own compressed point encoding).
func (k *VerifyingKey431) Bytes() []byte {
	mustBeOpen(k.ptr != nil, "VerifyingKey431")
	out := make([]byte, Sign431PublicKeyBytes)
	outPtr, _ := cBytes(out)
	mustSucceed(C.dstu_verifying_key431_to_bytes(k.ptr, outPtr))
	return out
}

// Verify verifies sig over message.
// An empty message never verifies.
func (k *VerifyingKey431) Verify(message, sig []byte) (bool, error) {
	if k.ptr == nil {
		return false, errClosed("VerifyingKey431")
	}
	if len(sig) != Sign431SignatureBytes {
		return false, &ArgumentError{"sig must be exactly Sign431SignatureBytes bytes"}
	}
	msgPtr, msgLen := cBytes(message)
	sigPtr, _ := cBytes(sig)
	return bool(C.dstu_verify431(k.ptr, msgPtr, msgLen, sigPtr)), nil
}

// VerifyDigest verifies sig over an already-computed Sign431DigestBytes-byte digest directly.
// A digest does not show that the message was empty, which DSTU 4145 excludes: check
// that first (D-287).
func (k *VerifyingKey431) VerifyDigest(digest, sig []byte) (bool, error) {
	if k.ptr == nil {
		return false, errClosed("VerifyingKey431")
	}
	if len(digest) != Sign431DigestBytes {
		return false, &ArgumentError{"digest must be exactly Sign431DigestBytes bytes"}
	}
	if len(sig) != Sign431SignatureBytes {
		return false, &ArgumentError{"sig must be exactly Sign431SignatureBytes bytes"}
	}
	digestPtr, _ := cBytes(digest)
	sigPtr, _ := cBytes(sig)
	return bool(C.dstu_verify431_digest(k.ptr, digestPtr, sigPtr)), nil
}

// Close releases the underlying native key. Safe to call more than once.
func (k *VerifyingKey431) Close() error {
	if k.ptr != nil {
		C.dstu_verifying_key431_free(k.ptr)
		k.ptr = nil
	}
	return nil
}
