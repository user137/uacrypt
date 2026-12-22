#ifndef DSTU_CPP_STATUS_HPP
#define DSTU_CPP_STATUS_HPP

#include "dstu_core.h"

#include <stdexcept>
#include <string>

namespace dstu {

/// Base of every exception this binding throws. Never thrown directly - always one of the two
/// subclasses below (mirrors bindings/dotnet's DstuException/ArgumentException split and
/// bindings/go's CryptoError/ArgumentError split, cross-language-style-guide.md principle 4).
class DstuException : public std::runtime_error {
 public:
  explicit DstuException(const std::string &message) : std::runtime_error(message) {}
};

/// A genuine crypto-operation/data-integrity failure: wrong key, tampered
/// ciphertext/tag/nonce/header, an incomplete secretstream (no Final chunk seen), or pwhash's
/// internal Argon2 failure.
class CryptoError : public DstuException {
 public:
  explicit CryptoError(const std::string &message) : DstuException(message) {}
};

/// A caller-input mistake this wrapper can check before ever calling into native code (wrong
/// key/tag/context length, a null span where one is required).
class ArgumentError : public DstuException {
 public:
  explicit ArgumentError(const std::string &message) : DstuException(message) {}
};

/// Can only happen if this wrapper itself computed a buffer size or handle wrong - not a public
/// failure mode a caller is expected to handle.
class InternalError : public DstuException {
 public:
  explicit InternalError(DstuStatus status)
      : DstuException("internal error in the DstuCore C++ binding (status " +
                       std::to_string(static_cast<int>(status)) + ") - please report this") {}
};

/// The handle inside `ptr`, or ArgumentError if the object was moved from. The C functions do
/// nothing on a NULL handle, so a method that went on would return its own zeroed buffer as if it
/// were a key, a subkey or a signature.
template <typename Ptr>
typename Ptr::pointer Live(const Ptr &ptr) {
  if (!ptr) {
    throw ArgumentError("this object has been moved from");
  }
  return ptr.get();
}

/// Maps a raw DstuStatus to the typed exception a caller should actually see, throwing it. A
/// no-op for DSTU_OK.
inline void CheckStatus(DstuStatus status) {
  switch (status) {
    case DSTU_OK:
      return;
    case DSTU_ERR_RANDOM:
      throw CryptoError("OS CSPRNG failure while generating random data");
    case DSTU_ERR_TAG_MISMATCH:
      throw CryptoError("authentication failed: wrong key, or tampered ciphertext/tag/nonce/header");
    case DSTU_ERR_TRUNCATED:
      throw CryptoError("input is shorter than the minimum valid length for this construction");
    case DSTU_ERR_UNKNOWN_TAG:
      throw CryptoError("secretstream chunk has an invalid tag byte - the stream is corrupted or truncated");
    case DSTU_ERR_FINALIZED:
      // A misuse of the state, not bad data: the spec's state category, which C++ reports as an
      // ArgumentError (docs/api-spec.md, T-335).
      throw ArgumentError("this secretstream state or stream-file codec is finished: it already emitted or consumed its Final chunk, or failed earlier");
    case DSTU_ERR_SELFTEST_FAILED:
      throw CryptoError("dstu_selftest: a known-answer self-check failed against the compiled build");
    case DSTU_ERR_HASH_ERROR:
      throw CryptoError("crypto_pwhash: internal Argon2/PHC-encoding failure");
    case DSTU_ERR_INVALID_KEY:
      throw ArgumentError("invalid key material (e.g. a DSTU 4145 scalar that is zero or >= the curve order)");
    case DSTU_ERR_UNSUPPORTED_VERSION:
      throw CryptoError("sealed blob has an unsupported format version - written by an older or newer release");
    case DSTU_ERR_CHUNK_TOO_LARGE:
      throw CryptoError("secretstream chunk too large - the input is corrupted");
    case DSTU_ERR_BAD_CHUNK_LENGTH:
      throw CryptoError("non-final chunk of the wrong length - the input is corrupted");
    case DSTU_ERR_TRAILING_DATA:
      throw CryptoError("trailing data after the secretstream's Final chunk");
    case DSTU_ERR_UNSUPPORTED_PARAMS:
      throw CryptoError("passphrase file names Argon2 parameters this build does not accept");
    case DSTU_ERR_OUT_OF_MEMORY:
      throw CryptoError("not enough memory for Argon2");
    case DSTU_ERR_BAD_KEY_LINE:
      throw CryptoError("not a key line, or a damaged one");
    case DSTU_ERR_WRONG_KEY_KIND:
      throw CryptoError("the line holds a key of another kind");
    case DSTU_ERR_INVALID_ARGUMENT:
      throw ArgumentError("an enum argument is outside its valid range (e.g. an unknown pwhash strength or key kind)");
    default:  // DSTU_ERR_BUFFER_TOO_SMALL, DSTU_ERR_NULL_POINTER, DSTU_ERR_INVALID_LENGTH, DSTU_ERR_PANIC
      throw InternalError(status);
  }
}

}  // namespace dstu

#endif  // DSTU_CPP_STATUS_HPP
