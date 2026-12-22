#ifndef DSTU_CPP_CONSTANTS_HPP
#define DSTU_CPP_CONSTANTS_HPP

#include "dstu_core.h"

#include <cstddef>
#include <cstdint>

/// Fixed byte lengths mirroring the DSTU_* macros in dstu_core.h.
namespace dstu {

inline constexpr std::size_t kBoxSecretKeyBytes = DSTU_BOX_SECRETKEY_BYTES;
inline constexpr std::size_t kBoxPublicKeyBytes = DSTU_BOX_PUBLICKEY_BYTES;
/// The shortest sealed message (format v3, T-265): BoxSecretKey::Open's plaintext is at most
/// sealed.size() minus this. BoxPublicKey::Seal's exact size comes from dstu_box_sealed_len.
inline constexpr std::size_t kBoxOpenMinOverhead = DSTU_BOX_OPEN_MIN_OVERHEAD;
inline constexpr std::size_t kBox384SecretKeyBytes = DSTU_BOX384_SECRETKEY_BYTES;
inline constexpr std::size_t kBox384PublicKeyBytes = DSTU_BOX384_PUBLICKEY_BYTES;
/// The l(p)=384 sibling of kBoxOpenMinOverhead.
inline constexpr std::size_t kBox384OpenMinOverhead = DSTU_BOX384_OPEN_MIN_OVERHEAD;
inline constexpr std::size_t kBox512SecretKeyBytes = DSTU_BOX512_SECRETKEY_BYTES;
inline constexpr std::size_t kBox512PublicKeyBytes = DSTU_BOX512_PUBLICKEY_BYTES;
/// The l(p)=512 sibling of kBoxOpenMinOverhead.
inline constexpr std::size_t kBox512OpenMinOverhead = DSTU_BOX512_OPEN_MIN_OVERHEAD;
inline constexpr std::size_t kAuthKeyBytes = DSTU_AUTH_KEY_BYTES;
inline constexpr std::size_t kAuthTagBytes = DSTU_AUTH_TAG_BYTES;
inline constexpr std::size_t kGenericHash256Bytes = DSTU_GENERICHASH_256_BYTES;
inline constexpr std::size_t kGenericHash384Bytes = DSTU_GENERICHASH_384_BYTES;
inline constexpr std::size_t kGenericHash512Bytes = DSTU_GENERICHASH_512_BYTES;
inline constexpr std::size_t kKdfKeyBytes = DSTU_KDF_KEY_BYTES;
inline constexpr std::size_t kKdfContextBytes = DSTU_KDF_CONTEXT_BYTES;
inline constexpr std::size_t kKdfSubkeyBytes = DSTU_KDF_SUBKEY_BYTES;
/// Fixed buffer size for a PHC string produced by HashPassword.
inline constexpr std::size_t kPwhashStrBytes = DSTU_PWHASH_STRBYTES;
/// DeriveKey's salt and key lengths.
inline constexpr std::size_t kPwhashSaltBytes = DSTU_PWHASH_SALTBYTES;
inline constexpr std::size_t kPwhashKeyBytes = DSTU_PWHASH_KEYBYTES;
inline constexpr std::size_t kSecretboxKeyBytes = DSTU_SECRETBOX_KEY_BYTES;
/// 32-byte nonce + 16-byte tag added by SecretboxKey::Seal.
inline constexpr std::size_t kSecretboxOverhead = DSTU_SECRETBOX_OVERHEAD;
inline constexpr std::size_t kSecretstreamKeyBytes = DSTU_SECRETSTREAM_KEY_BYTES;
inline constexpr std::size_t kSecretstreamHeaderBytes = DSTU_SECRETSTREAM_HEADER_BYTES;
inline constexpr std::size_t kSecretstreamTagBytes = DSTU_SECRETSTREAM_TAG_BYTES;
/// The plaintext chunk size of the stream-file format (D-208).
inline constexpr std::size_t kSecretstreamChunkBytes = DSTU_SECRETSTREAM_CHUNK_BYTES;
inline constexpr std::size_t kSecretstreamFilePrefixBytes = DSTU_SECRETSTREAM_FILE_PREFIX_BYTES;
/// What each stream-file record adds to its chunk: tag byte, length and auth tag.
inline constexpr std::size_t kSecretstreamRecordOverheadBytes = DSTU_SECRETSTREAM_RECORD_OVERHEAD_BYTES;
inline constexpr std::size_t kSecretstreamMaxRecordBytes = DSTU_SECRETSTREAM_MAX_RECORD_BYTES;
/// The bytes in front of a box stream file (D-239) and the passphrase-file header (D-240).
inline constexpr std::size_t kBoxSealStreamPrefixBytes = DSTU_BOX_SEAL_STREAM_PREFIX_BYTES;
inline constexpr std::size_t kBoxOpenStreamPrefixBytes = DSTU_BOX_OPEN_STREAM_PREFIX_BYTES;
inline constexpr std::size_t kBox384SealStreamPrefixBytes = DSTU_BOX384_SEAL_STREAM_PREFIX_BYTES;
inline constexpr std::size_t kBox384OpenStreamPrefixBytes = DSTU_BOX384_OPEN_STREAM_PREFIX_BYTES;
inline constexpr std::size_t kBox512SealStreamPrefixBytes = DSTU_BOX512_SEAL_STREAM_PREFIX_BYTES;
inline constexpr std::size_t kBox512OpenStreamPrefixBytes = DSTU_BOX512_OPEN_STREAM_PREFIX_BYTES;
inline constexpr std::size_t kPassphraseFileHeaderBytes = DSTU_PASSPHRASE_FILE_HEADER_BYTES;
inline constexpr std::size_t kPassphraseFileSealStreamPrefixBytes = DSTU_PASSPHRASE_FILE_SEAL_STREAM_PREFIX_BYTES;
inline constexpr std::size_t kSignPrivateKeyBytes = DSTU_SIGN_PRIVATE_KEY_BYTES;
inline constexpr std::size_t kSignPublicKeyBytes = DSTU_SIGN_PUBLIC_KEY_BYTES;
inline constexpr std::size_t kSignSignatureBytes = DSTU_SIGN_SIGNATURE_BYTES;
inline constexpr std::size_t kSignDigestBytes = DSTU_SIGN_DIGEST_BYTES;
inline constexpr std::size_t kSign257PrivateKeyBytes = DSTU_SIGN257_PRIVATE_KEY_BYTES;
inline constexpr std::size_t kSign257PublicKeyBytes = DSTU_SIGN257_PUBLIC_KEY_BYTES;
inline constexpr std::size_t kSign257SignatureBytes = DSTU_SIGN257_SIGNATURE_BYTES;
inline constexpr std::size_t kSign257DigestBytes = DSTU_SIGN257_DIGEST_BYTES;
inline constexpr std::size_t kSign431PrivateKeyBytes = DSTU_SIGN431_PRIVATE_KEY_BYTES;
inline constexpr std::size_t kSign431PublicKeyBytes = DSTU_SIGN431_PUBLIC_KEY_BYTES;
inline constexpr std::size_t kSign431SignatureBytes = DSTU_SIGN431_SIGNATURE_BYTES;
inline constexpr std::size_t kSign431DigestBytes = DSTU_SIGN431_DIGEST_BYTES;
inline constexpr std::size_t kStreamKeyBytes = DSTU_STREAM_KEY_BYTES;
/// 32-byte IV added by StreamCipherKey::Encrypt - no tag, unauthenticated.
inline constexpr std::size_t kStreamOverhead = DSTU_STREAM_OVERHEAD;

/// Argon2id cost preset - mirrors DstuPwhashStrength in dstu_core.h and libsodium's own named
/// OPSLIMIT/MEMLIMIT_* constants.
enum class PwhashStrength : std::uint8_t {
  kInteractive = DSTU_PWHASH_INTERACTIVE,
  kModerate = DSTU_PWHASH_MODERATE,
  kSensitive = DSTU_PWHASH_SENSITIVE,
};

/// A chunk's role in a secretstream - mirrors DstuTag in dstu_core.h.
enum class SecretstreamTag : std::uint8_t {
  kMessage = DSTU_TAG_MESSAGE,
  kPush = DSTU_TAG_PUSH,
  kRekey = DSTU_TAG_REKEY,
  kFinal = DSTU_TAG_FINAL,
};


/// Classical (pre-quantum, generic-attack) security level of each curve-based module, in bits
/// (T-334) - compare against an application's own minimum.
inline constexpr long kSignClassicalSecurityBits = DSTU_SIGN_CLASSICAL_SECURITY_BITS;
inline constexpr long kSign257ClassicalSecurityBits = DSTU_SIGN257_CLASSICAL_SECURITY_BITS;
inline constexpr long kSign431ClassicalSecurityBits = DSTU_SIGN431_CLASSICAL_SECURITY_BITS;
inline constexpr long kBoxClassicalSecurityBits = DSTU_BOX_CLASSICAL_SECURITY_BITS;
inline constexpr long kBox384ClassicalSecurityBits = DSTU_BOX384_CLASSICAL_SECURITY_BITS;
inline constexpr long kBox512ClassicalSecurityBits = DSTU_BOX512_CLASSICAL_SECURITY_BITS;

}  // namespace dstu

#endif  // DSTU_CPP_CONSTANTS_HPP
