#ifndef DSTU_CPP_SIGN431_HPP
#define DSTU_CPP_SIGN431_HPP

#include "bytes.hpp"
#include "constants.hpp"
#include "dstu_core.h"
#include "status.hpp"

#include <memory>
#include <vector>

namespace dstu {

class VerifyingKey431;

/// A DSTU 4145 m=431 signing key (crypto_sign431, T-338) - about 192-bit security; tools built for
/// Diia's m=257 signatures do not verify it. Same shape as SigningKey257, a distinct type - not
/// interchangeable with it. Signing is deterministic (Kupyna-KMAC-derived nonce) - no RNG
/// dependency beyond key generation. Move-only, same handle-ownership shape as AuthKey.
class SigningKey431 {
 public:
  /// Generates a fresh signing key from the OS CSPRNG.
  static SigningKey431 Generate() {
    DstuSigningKey431 *out = nullptr;
    CheckStatus(dstu_sign431_key_generate(&out));
    return SigningKey431(out);
  }

  /// Builds a signing key from a big-endian kSign431PrivateKeyBytes-byte scalar d. Throws
  /// ArgumentError if d is zero or >= the curve order.
  static SigningKey431 FromBytes(ByteView d) {
    if (d.size() != kSign431PrivateKeyBytes) {
      throw ArgumentError("d must be exactly kSign431PrivateKeyBytes bytes");
    }
    DstuSigningKey431 *out = nullptr;
    CheckStatus(dstu_sign431_key_from_bytes(d.data(), &out));
    return SigningKey431(out);
  }

  SigningKey431(const SigningKey431 &) = delete;
  SigningKey431 &operator=(const SigningKey431 &) = delete;
  SigningKey431(SigningKey431 &&) noexcept = default;
  SigningKey431 &operator=(SigningKey431 &&) noexcept = default;
  ~SigningKey431() = default;

  /// Copies out this key's big-endian kSign431PrivateKeyBytes-byte scalar encoding. The caller is
  /// responsible for wiping the returned vector once done (see Memzero) - this copies secret
  /// material into a caller-owned buffer the wrapped native key's own zeroize-on-drop cannot
  /// reach.
  std::vector<std::uint8_t> Bytes() const {
    std::vector<std::uint8_t> out(kSign431PrivateKeyBytes);
    CheckStatus(dstu_sign431_key_bytes(Live(ptr_), out.data()));
    return out;
  }

  /// Derives the public verifying key for this signing key.
  VerifyingKey431 VerifyingKey() const;

  /// Signs message, hashing it with Kupyna-384 internally.
  /// An empty message is refused with an argument error.
  std::vector<std::uint8_t> Sign(ByteView message) const {
    if (message.size() == 0) {
      throw ArgumentError("the message is empty: DSTU 4145 signs only a non-empty message");
    }
    std::vector<std::uint8_t> sig(kSign431SignatureBytes);
    CheckStatus(dstu_sign431(Live(ptr_), message.data(), message.size(), sig.data()));
    return sig;
  }

  /// Signs an already-computed kSign431DigestBytes-byte Kupyna-384 digest directly - for a
  /// message hashed incrementally rather than held whole in memory.
  /// Never pass the digest of an empty message: DSTU 4145 excludes it, and a digest
  /// does not show it (D-287).
  std::vector<std::uint8_t> SignDigest(ByteView digest) const {
    if (digest.size() != kSign431DigestBytes) {
      throw ArgumentError("digest must be exactly kSign431DigestBytes bytes");
    }
    std::vector<std::uint8_t> sig(kSign431SignatureBytes);
    CheckStatus(dstu_sign431_digest(Live(ptr_), digest.data(), sig.data()));
    return sig;
  }

  DstuSigningKey431 *native_handle() const { return Live(ptr_); }

 private:
  explicit SigningKey431(DstuSigningKey431 *ptr) : ptr_(ptr, &dstu_sign431_key_free) {}

  std::unique_ptr<DstuSigningKey431, void (*)(DstuSigningKey431 *)> ptr_;
};

/// A DSTU 4145 m=431 public verifying key. No curve-tag byte at this layer - the tag/dispatch
/// mechanism lives at the uacrypt serialization layer only (D-118), the same convention the
/// underlying C ABI's own module doc documents. Move-only, same handle-ownership shape as AuthKey.
class VerifyingKey431 {
 public:
  /// Builds a verifying key from kSign431PublicKeyBytes bytes of plain x || y encoding - no
  /// validation that the point is on the curve, matching the wrapped native function's own
  /// convention.
  static VerifyingKey431 FromBytes(ByteView b) {
    if (b.size() != kSign431PublicKeyBytes) {
      throw ArgumentError("b must be exactly kSign431PublicKeyBytes bytes");
    }
    return VerifyingKey431(dstu_verifying_key431_from_bytes(b.data()));
  }

  VerifyingKey431(const VerifyingKey431 &) = delete;
  VerifyingKey431 &operator=(const VerifyingKey431 &) = delete;
  VerifyingKey431(VerifyingKey431 &&) noexcept = default;
  VerifyingKey431 &operator=(VerifyingKey431 &&) noexcept = default;
  ~VerifyingKey431() = default;

  /// Copies out this key's plain x || y kSign431PublicKeyBytes-byte encoding (not the DSTU 4145
  /// standard's own compressed point encoding).
  std::vector<std::uint8_t> Bytes() const {
    std::vector<std::uint8_t> out(kSign431PublicKeyBytes);
    CheckStatus(dstu_verifying_key431_to_bytes(Live(ptr_), out.data()));
    return out;
  }

  /// Verifies sig over message.
  /// An empty message never verifies.
  bool Verify(ByteView message, ByteView sig) const {
    if (sig.size() != kSign431SignatureBytes) {
      throw ArgumentError("sig must be exactly kSign431SignatureBytes bytes");
    }
    return dstu_verify431(Live(ptr_), message.data(), message.size(), sig.data());
  }

  /// Verifies sig over an already-computed kSign431DigestBytes-byte digest directly.
  /// A digest does not show that the message was empty, which DSTU 4145 excludes: check
  /// that first (D-287).
  bool VerifyDigest(ByteView digest, ByteView sig) const {
    if (digest.size() != kSign431DigestBytes) {
      throw ArgumentError("digest must be exactly kSign431DigestBytes bytes");
    }
    if (sig.size() != kSign431SignatureBytes) {
      throw ArgumentError("sig must be exactly kSign431SignatureBytes bytes");
    }
    return dstu_verify431_digest(Live(ptr_), digest.data(), sig.data());
  }

  friend class SigningKey431;

 private:
  explicit VerifyingKey431(DstuVerifyingKey431 *ptr) : ptr_(ptr, &dstu_verifying_key431_free) {}

  std::unique_ptr<DstuVerifyingKey431, void (*)(DstuVerifyingKey431 *)> ptr_;
};

inline VerifyingKey431 SigningKey431::VerifyingKey() const {
  return ::dstu::VerifyingKey431(dstu_sign431_verifying_key(Live(ptr_)));
}

}  // namespace dstu

#endif  // DSTU_CPP_SIGN431_HPP
