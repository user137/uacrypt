#ifndef DSTU_CPP_SECRETSTREAM_HPP
#define DSTU_CPP_SECRETSTREAM_HPP

#include "box.hpp"
#include "box384.hpp"
#include "box512.hpp"
#include "bytes.hpp"
#include "constants.hpp"
#include "dstu_core.h"
#include "status.hpp"

#include <algorithm>
#include <cstdint>
#include <istream>
#include <memory>
#include <ostream>
#include <string>
#include <utility>
#include <vector>

namespace dstu {

/// The first byte of every stream file - matches dstu-core's crypto_secretstream::FORMAT_VERSION
/// (D-208); the shared vectors pin it.
inline constexpr std::uint8_t kSecretstreamFormatVersion = 2;

/// A genuinely chunked/streaming AEAD master key (crypto_secretstream). Move-only, same
/// handle-ownership shape as AuthKey.
class SecretstreamKey {
 public:
  /// Generates a fresh key from the OS CSPRNG.
  static SecretstreamKey Generate() {
    DstuSecretstreamKey *out = nullptr;
    CheckStatus(dstu_secretstream_key_generate(&out));
    return SecretstreamKey(out);
  }

  /// Builds a key from exactly kSecretstreamKeyBytes bytes.
  static SecretstreamKey FromBytes(ByteView key) {
    if (key.size() != kSecretstreamKeyBytes) {
      throw ArgumentError("key must be exactly kSecretstreamKeyBytes bytes");
    }
    return SecretstreamKey(dstu_secretstream_key_from_bytes(key.data()));
  }

  SecretstreamKey(const SecretstreamKey &) = delete;
  SecretstreamKey &operator=(const SecretstreamKey &) = delete;
  SecretstreamKey(SecretstreamKey &&) noexcept = default;
  SecretstreamKey &operator=(SecretstreamKey &&) noexcept = default;
  ~SecretstreamKey() = default;

  /// Copies out this key's raw kSecretstreamKeyBytes-byte encoding.
  std::vector<std::uint8_t> Bytes() const {
    std::vector<std::uint8_t> out(kSecretstreamKeyBytes);
    CheckStatus(dstu_secretstream_key_bytes(Live(ptr_), out.data()));
    return out;
  }

  DstuSecretstreamKey *native_handle() const { return Live(ptr_); }

 private:
  explicit SecretstreamKey(DstuSecretstreamKey *ptr) : ptr_(ptr, &dstu_secretstream_key_free) {}

  std::unique_ptr<DstuSecretstreamKey, void (*)(DstuSecretstreamKey *)> ptr_;
};

/// One encrypted chunk of a SecretStreamPushState: what the caller transmits, with its tag.
struct SecretStreamChunk {
  std::vector<std::uint8_t> ciphertext;
  std::vector<std::uint8_t> authTag;
};

/// The encrypting half of a crypto_secretstream session - a direct wrapper of the core's
/// PushState, public since T-335 as in every other binding. See SecretStreamEncryptor for the
/// std::ostream writer built on the stream-file format. Move-only; a moved-from state throws
/// ArgumentError.
class SecretStreamPushState {
 public:
  /// Starts a new stream under key with a fresh random header.
  explicit SecretStreamPushState(const SecretstreamKey &key) : header_(kSecretstreamHeaderBytes) {
    DstuPushState *out = nullptr;
    CheckStatus(dstu_secretstream_push_init(key.native_handle(), &out, header_.data()));
    ptr_.reset(out);
  }

  /// This stream's header - it must travel with the chunks; a SecretStreamPullState needs it to
  /// decrypt them.
  const std::vector<std::uint8_t> &Header() const { return header_; }

  /// Whether a SecretstreamTag::kFinal chunk has been pushed.
  bool IsFinalized() const { return dstu_secretstream_push_is_finalized(Live(ptr_)); }

  /// Encrypts plaintext as one chunk. Throws ArgumentError after a kFinal chunk.
  SecretStreamChunk Push(SecretstreamTag tag, ByteView plaintext) {
    if (!ptr_) {
      throw ArgumentError("this SecretStreamPushState has been moved from");
    }
    SecretStreamChunk chunk{std::vector<std::uint8_t>(plaintext.size()),
                            std::vector<std::uint8_t>(kSecretstreamTagBytes)};
    CheckStatus(dstu_secretstream_push(ptr_.get(), static_cast<std::uint32_t>(tag), plaintext.data(),
                                       plaintext.size(), chunk.ciphertext.data(), chunk.ciphertext.size(),
                                       chunk.authTag.data()));
    return chunk;
  }

 private:
  std::unique_ptr<DstuPushState, void (*)(DstuPushState *)> ptr_{nullptr, &dstu_secretstream_push_free};
  std::vector<std::uint8_t> header_;
};

/// One decrypted chunk of a SecretStreamPullState, with the tag it was pushed under.
struct SecretStreamPulled {
  std::vector<std::uint8_t> plaintext;
  SecretstreamTag tag = SecretstreamTag::kMessage;
};

/// The decrypting half of a crypto_secretstream session - a direct wrapper of the core's
/// PullState, public since T-335 as in every other binding. Move-only; a moved-from state throws
/// ArgumentError.
class SecretStreamPullState {
 public:
  /// Resumes the stream header (from SecretStreamPushState::Header) started under key.
  SecretStreamPullState(const SecretstreamKey &key, ByteView header)
      : ptr_(nullptr, &dstu_secretstream_pull_free) {
    if (header.size() != kSecretstreamHeaderBytes) {
      throw ArgumentError("header must be exactly kSecretstreamHeaderBytes bytes");
    }
    ptr_.reset(dstu_secretstream_pull_init(key.native_handle(), header.data()));
  }

  /// Whether a SecretstreamTag::kFinal chunk has been pulled.
  bool IsFinalized() const { return dstu_secretstream_pull_is_finalized(Live(ptr_)); }

  /// Verifies and decrypts one chunk. Throws CryptoError on a wrong key or a tampered chunk,
  /// ArgumentError after the kFinal chunk.
  SecretStreamPulled Pull(SecretstreamTag tag, ByteView ciphertext, ByteView authTag) {
    if (!ptr_) {
      throw ArgumentError("this SecretStreamPullState has been moved from");
    }
    if (authTag.size() != kSecretstreamTagBytes) {
      throw ArgumentError("authTag must be exactly kSecretstreamTagBytes bytes");
    }
    SecretStreamPulled pulled{std::vector<std::uint8_t>(ciphertext.size()), SecretstreamTag::kMessage};
    DstuTag tagOut = DSTU_TAG_MESSAGE;
    CheckStatus(dstu_secretstream_pull(ptr_.get(), static_cast<std::uint8_t>(tag), ciphertext.data(),
                                       ciphertext.size(), authTag.data(), pulled.plaintext.data(),
                                       pulled.plaintext.size(), &tagOut));
    pulled.tag = static_cast<SecretstreamTag>(tagOut);
    return pulled;
  }

 private:
  std::unique_ptr<DstuPullState, void (*)(DstuPullState *)> ptr_;
};

class SecretStreamEncryptor;
class SecretStreamDecryptor;

/// dstu-core's stream-file codec, encrypting side (T-284, D-208): the framing behind
/// SecretStreamEncryptor, for a caller that does its own I/O. Write Prefix() first, then one
/// SealChunk record per full kSecretstreamChunkBytes-byte chunk, then exactly one SealFinal
/// record. Public since T-335, as in every other binding. Move-only; a moved-from encryptor
/// throws ArgumentError.
class SecretStreamFileEncryptor {
 public:
  /// Starts a stream file under key.
  explicit SecretStreamFileEncryptor(const SecretstreamKey &key)
      : ptr_(nullptr, &dstu_secretstream_file_encryptor_free), prefix_(kSecretstreamFilePrefixBytes) {
    DstuFileEncryptor *enc = nullptr;
    CheckStatus(dstu_secretstream_file_encryptor_new(key.native_handle(), prefix_.data(), &enc));
    ptr_.reset(enc);
  }

  /// A stream file sealed to recipient (format v3, T-265/T-269): the bytes BoxPublicKey::Seal
  /// returns, record by record.
  static SecretStreamFileEncryptor BoxSeal(const BoxPublicKey &recipient) {
    std::vector<std::uint8_t> prefix(kBoxSealStreamPrefixBytes);
    DstuFileEncryptor *enc = nullptr;
    CheckStatus(dstu_box_seal_stream(recipient.native_handle(), prefix.data(), &enc));
    return SecretStreamFileEncryptor(enc, std::move(prefix));
  }

  /// crypto_box384 counterpart of BoxSeal.
  static SecretStreamFileEncryptor Box384Seal(const Box384PublicKey &recipient) {
    std::vector<std::uint8_t> prefix(kBox384SealStreamPrefixBytes);
    DstuFileEncryptor *enc = nullptr;
    CheckStatus(dstu_box384_seal_stream(recipient.native_handle(), prefix.data(), &enc));
    return SecretStreamFileEncryptor(enc, std::move(prefix));
  }

  /// crypto_box512 counterpart of BoxSeal.
  static SecretStreamFileEncryptor Box512Seal(const Box512PublicKey &recipient) {
    std::vector<std::uint8_t> prefix(kBox512SealStreamPrefixBytes);
    DstuFileEncryptor *enc = nullptr;
    CheckStatus(dstu_box512_seal_stream(recipient.native_handle(), prefix.data(), &enc));
    return SecretStreamFileEncryptor(enc, std::move(prefix));
  }

  /// A passphrase file (D-219/D-240) - the bytes `uacrypt encrypt --passphrase` writes. Runs
  /// Argon2id (256 MiB, t=3, about a second) on the calling thread. Throws ArgumentError for an
  /// empty passphrase.
  static SecretStreamFileEncryptor PassphraseSeal(ByteView passphrase) {
    if (passphrase.size() == 0) {
      throw ArgumentError("the passphrase is empty");
    }
    std::vector<std::uint8_t> prefix(kPassphraseFileSealStreamPrefixBytes);
    DstuFileEncryptor *enc = nullptr;
    CheckStatus(dstu_passphrase_file_seal_stream(passphrase.data(), passphrase.size(), prefix.data(), &enc));
    return SecretStreamFileEncryptor(enc, std::move(prefix));
  }

  /// The bytes to write before the first record.
  const std::vector<std::uint8_t> &Prefix() const { return prefix_; }

  /// Seals one full kSecretstreamChunkBytes-byte chunk as a non-final record.
  std::vector<std::uint8_t> SealChunk(ByteView chunk) {
    std::vector<std::uint8_t> record(kSecretstreamMaxRecordBytes);
    SealChunkInto(chunk, record);
    return record;
  }

  /// Seals last (at most kSecretstreamChunkBytes bytes) as the Final record.
  std::vector<std::uint8_t> SealFinal(ByteView last) {
    std::vector<std::uint8_t> record(kSecretstreamMaxRecordBytes);
    record.resize(SealFinalInto(last, record));
    return record;
  }

 private:
  friend class SecretStreamEncryptor;

  SecretStreamFileEncryptor(DstuFileEncryptor *enc, std::vector<std::uint8_t> prefix)
      : ptr_(enc, &dstu_secretstream_file_encryptor_free), prefix_(std::move(prefix)) {}

  void CheckLive() const {
    if (!ptr_) {
      throw ArgumentError("this SecretStreamFileEncryptor has been moved from");
    }
  }

  /// Seals chunk into record, which holds kSecretstreamMaxRecordBytes bytes, all of them written.
  void SealChunkInto(ByteView chunk, MutableByteView record) {
    CheckLive();
    if (chunk.size() != kSecretstreamChunkBytes) {
      throw ArgumentError("a non-final chunk must be exactly kSecretstreamChunkBytes bytes");
    }
    CheckStatus(dstu_secretstream_file_encryptor_seal_chunk(ptr_.get(), chunk.data(), chunk.size(), record.data(),
                                                             record.size()));
  }

  /// Seals last into record (kSecretstreamMaxRecordBytes bytes); returns the record's length.
  std::size_t SealFinalInto(ByteView last, MutableByteView record) {
    CheckLive();
    if (last.size() > kSecretstreamChunkBytes) {
      throw ArgumentError("the last chunk must be at most kSecretstreamChunkBytes bytes");
    }
    std::size_t recordLen = 0;
    CheckStatus(dstu_secretstream_file_encryptor_seal_final(ptr_.get(), last.data(), last.size(), record.data(),
                                                             record.size(), &recordLen));
    return recordLen;
  }

  std::unique_ptr<DstuFileEncryptor, void (*)(DstuFileEncryptor *)> ptr_;
  std::vector<std::uint8_t> prefix_;
};

/// dstu-core's stream-file codec, decrypting side (T-284, D-208): the checks behind
/// SecretStreamDecryptor, for a caller that does its own I/O. Repeatedly read exactly NextLen()
/// bytes and Feed them; at end of input call Finish(), which returns the Final chunk's plaintext
/// or throws CryptoError if the stream is truncated. Public since T-335, as in every other
/// binding. Move-only; a moved-from decryptor throws ArgumentError.
class SecretStreamFileDecryptor {
 public:
  /// Opens a stream file under key; feed it from its first byte.
  explicit SecretStreamFileDecryptor(const SecretstreamKey &key)
      : SecretStreamFileDecryptor(dstu_secretstream_file_decryptor_new(key.native_handle())) {}

  /// Opens a crypto_box stream: prefix is its first kBoxOpenStreamPrefixBytes bytes; feed the
  /// rest.
  static SecretStreamFileDecryptor BoxOpen(const BoxSecretKey &secret, ByteView prefix) {
    CheckLength(prefix, kBoxOpenStreamPrefixBytes, "prefix must be exactly kBoxOpenStreamPrefixBytes bytes");
    DstuFileDecryptor *dec = nullptr;
    CheckStatus(dstu_box_open_stream(secret.native_handle(), prefix.data(), &dec));
    return SecretStreamFileDecryptor(dec);
  }

  /// crypto_box384 counterpart of BoxOpen.
  static SecretStreamFileDecryptor Box384Open(const Box384SecretKey &secret, ByteView prefix) {
    CheckLength(prefix, kBox384OpenStreamPrefixBytes, "prefix must be exactly kBox384OpenStreamPrefixBytes bytes");
    DstuFileDecryptor *dec = nullptr;
    CheckStatus(dstu_box384_open_stream(secret.native_handle(), prefix.data(), &dec));
    return SecretStreamFileDecryptor(dec);
  }

  /// crypto_box512 counterpart of BoxOpen.
  static SecretStreamFileDecryptor Box512Open(const Box512SecretKey &secret, ByteView prefix) {
    CheckLength(prefix, kBox512OpenStreamPrefixBytes, "prefix must be exactly kBox512OpenStreamPrefixBytes bytes");
    DstuFileDecryptor *dec = nullptr;
    CheckStatus(dstu_box512_open_stream(secret.native_handle(), prefix.data(), &dec));
    return SecretStreamFileDecryptor(dec);
  }

  /// Opens a passphrase file: header is its first kPassphraseFileHeaderBytes bytes, checked
  /// before Argon2 runs (on the calling thread); feed the rest. A wrong passphrase throws
  /// CryptoError at the first record; an empty one ArgumentError.
  static SecretStreamFileDecryptor PassphraseOpen(ByteView header, ByteView passphrase) {
    CheckLength(header, kPassphraseFileHeaderBytes, "header must be exactly kPassphraseFileHeaderBytes bytes");
    if (passphrase.size() == 0) {
      throw ArgumentError("the passphrase is empty");
    }
    DstuFileDecryptor *dec = nullptr;
    CheckStatus(dstu_passphrase_file_open_stream(header.data(), passphrase.data(), passphrase.size(), &dec));
    return SecretStreamFileDecryptor(dec);
  }

  /// How many bytes the next Feed takes (0 once moved from).
  std::size_t NextLen() const { return ptr_ ? dstu_secretstream_file_decryptor_next_len(ptr_.get()) : 0; }

  /// Consumes exactly NextLen() bytes; returns the plaintext of a verified non-final record, else
  /// an empty vector.
  std::vector<std::uint8_t> Feed(ByteView data) {
    std::vector<std::uint8_t> plaintext(kSecretstreamChunkBytes);
    plaintext.resize(FeedInto(data, plaintext));
    return plaintext;
  }

  /// End of input: the Final chunk's plaintext; throws CryptoError if the stream is truncated.
  std::vector<std::uint8_t> Finish() {
    std::vector<std::uint8_t> plaintext(kSecretstreamChunkBytes);
    plaintext.resize(FinishInto(plaintext));
    return plaintext;
  }

 private:
  friend class SecretStreamDecryptor;

  explicit SecretStreamFileDecryptor(DstuFileDecryptor *dec) : ptr_(dec, &dstu_secretstream_file_decryptor_free) {}

  static void CheckLength(ByteView bytes, std::size_t length, const char *message) {
    if (bytes.size() != length) {
      throw ArgumentError(message);
    }
  }

  void CheckLive() const {
    if (!ptr_) {
      throw ArgumentError("this SecretStreamFileDecryptor has been moved from");
    }
  }

  /// Feed into plaintext (a chunk's size); returns how many bytes it released.
  std::size_t FeedInto(ByteView data, MutableByteView plaintext) {
    CheckLive();
    std::size_t len = 0;
    const DstuStatus status = dstu_secretstream_file_decryptor_feed(ptr_.get(), data.data(), data.size(),
                                                                    plaintext.data(), plaintext.size(), &len);
    if (status == DSTU_ERR_INVALID_LENGTH) {
      // plaintext is always a chunk's size here, so only data can be the wrong length.
      throw ArgumentError("data must be exactly NextLen() bytes");
    }
    ThrowIfError(status);
    return len;
  }

  /// Finish into plaintext; returns the length.
  std::size_t FinishInto(MutableByteView plaintext) {
    CheckLive();
    std::size_t len = 0;
    ThrowIfError(dstu_secretstream_file_decryptor_finish(ptr_.get(), plaintext.data(), plaintext.size(), &len));
    return len;
  }

  /// Reports the codec's own message for a format or authentication error.
  void ThrowIfError(DstuStatus status) const {
    if (status == DSTU_OK) {
      return;
    }
    // The codec keeps its first error's message, so a later call on the finished codec is
    // reported by its own status, not that message (T-335's state category).
    if (status == DSTU_ERR_FINALIZED) {
      CheckStatus(status);
    }
    if (const char *message = dstu_secretstream_file_decryptor_last_error(ptr_.get())) {
      throw CryptoError(message);
    }
    CheckStatus(status);
  }

  std::unique_ptr<DstuFileDecryptor, void (*)(DstuFileDecryptor *)> ptr_;
};

/// Encrypts writes into uacrypt encrypt's own wire format: a version byte and a
/// kSecretstreamHeaderBytes-byte header, then tag(1) || len_u32_le(4) || ciphertext ||
/// authTag(kSecretstreamTagBytes) records. Every record but the Final one carries exactly
/// kSecretstreamChunkBytes bytes (part of the format since D-208). The framing is dstu-core's
/// stream-file codec (T-284) through the C ABI; this class only buffers and writes, to a
/// caller-owned std::ostream& (never opened or closed here - the idiomatic C++ shape for "any byte
/// sink", D-158 point 2).
///
/// Deliberately does not flush a Final chunk from the destructor - unlike a typical RAII type's
/// "cleanup does everything" convention. Call Finish() explicitly once all plaintext has been
/// written; a destructor cannot reliably distinguish normal scope exit from exception unwinding
/// without std::uncaught_exceptions() bookkeeping (D-158 point 1), so an encryptor destroyed
/// without Finish() is deliberately left without a Final chunk - a reader fails closed on it
/// instead of accepting a truncated stream as complete (D-65, same D-118 property every other
/// binding's own secretstream wrapper proves).
class SecretStreamEncryptor {
 public:
  /// Starts a new stream under key, writing the version byte and header to out immediately.
  SecretStreamEncryptor(std::ostream &out, const SecretstreamKey &key)
      : SecretStreamEncryptor(out, SecretStreamFileEncryptor(key)) {}

  /// crypto_box sealed to recipient as a stream (format v3, T-265/T-269): the same bytes
  /// BoxPublicKey::Seal returns, written chunk by chunk. Finish() rules as for a key stream.
  static SecretStreamEncryptor ForBox(std::ostream &out, const BoxPublicKey &recipient) {
    return SecretStreamEncryptor(out, SecretStreamFileEncryptor::BoxSeal(recipient));
  }

  /// crypto_box384 counterpart of ForBox.
  static SecretStreamEncryptor ForBox384(std::ostream &out, const Box384PublicKey &recipient) {
    return SecretStreamEncryptor(out, SecretStreamFileEncryptor::Box384Seal(recipient));
  }

  /// crypto_box512 counterpart of ForBox.
  static SecretStreamEncryptor ForBox512(std::ostream &out, const Box512PublicKey &recipient) {
    return SecretStreamEncryptor(out, SecretStreamFileEncryptor::Box512Seal(recipient));
  }

  /// A passphrase file (D-219/D-240) - the bytes `uacrypt encrypt --passphrase` writes. Runs
  /// Argon2id (256 MiB, t=3, about a second) on the calling thread before writing anything.
  /// Throws ArgumentError for an empty passphrase.
  static SecretStreamEncryptor ForPassphrase(std::ostream &out, ByteView passphrase) {
    return SecretStreamEncryptor(out, SecretStreamFileEncryptor::PassphraseSeal(passphrase));
  }

  // Not movable, unlike this file's other RAII types: a defaulted move would move buffer_ but
  // copy bufferLen_ by value, leaving the moved-from object's buffer_.size() - bufferLen_
  // invariant broken (buffer_ now empty, bufferLen_ unchanged) - a real underflow in Write() if
  // that moved-from object is ever used again. Deleting is a smaller, safer surface than writing a
  // correct custom move that also resets bufferLen_.
  SecretStreamEncryptor(const SecretStreamEncryptor &) = delete;
  SecretStreamEncryptor &operator=(const SecretStreamEncryptor &) = delete;
  SecretStreamEncryptor(SecretStreamEncryptor &&) = delete;
  SecretStreamEncryptor &operator=(SecretStreamEncryptor &&) = delete;
  ~SecretStreamEncryptor() = default;

  /// Buffers data, sealing every full kSecretstreamChunkBytes chunk that is certain not to be the
  /// last one; the last (even a full one) waits for Finish(). Full chunks are sealed straight
  /// from data.
  void Write(ByteView data) {
    if (completed_) {
      throw ArgumentError("this encryptor has already been Finish()ed");
    }
    const std::uint8_t *p = data.data();
    std::size_t remaining = data.size();
    if (bufferLen_ + remaining <= kSecretstreamChunkBytes) {
      std::copy_n(p, remaining, buffer_.begin() + static_cast<std::ptrdiff_t>(bufferLen_));
      bufferLen_ += remaining;
      return;
    }
    if (bufferLen_ > 0) {
      const std::size_t taken = kSecretstreamChunkBytes - bufferLen_;
      std::copy_n(p, taken, buffer_.begin() + static_cast<std::ptrdiff_t>(bufferLen_));
      p += taken;
      remaining -= taken;
      SealChunk(buffer_.data());
      bufferLen_ = 0;
    }
    while (remaining > kSecretstreamChunkBytes) {
      SealChunk(p);
      p += kSecretstreamChunkBytes;
      remaining -= kSecretstreamChunkBytes;
    }
    std::copy_n(p, remaining, buffer_.begin());
    bufferLen_ = remaining;
  }

  /// Writes all buffered plaintext as the Final record and marks this encryptor complete. Must be
  /// called once, on the success path - see the class doc comment for why the destructor itself
  /// never does this.
  void Finish() {
    if (completed_) {
      return;
    }
    const std::size_t recordLen = enc_.SealFinalInto(ByteView(buffer_.data(), bufferLen_), record_);
    WriteToStream(record_.data(), recordLen);
    bufferLen_ = 0;
    completed_ = true;
  }

 private:
  SecretStreamEncryptor(std::ostream &out, SecretStreamFileEncryptor enc) : out_(&out), enc_(std::move(enc)) {
    buffer_.resize(kSecretstreamChunkBytes);
    record_.resize(kSecretstreamMaxRecordBytes);
    const auto &prefix = enc_.Prefix();
    WriteToStream(prefix.data(), prefix.size());
  }

  void SealChunk(const std::uint8_t *chunk) {
    enc_.SealChunkInto(ByteView(chunk, kSecretstreamChunkBytes), record_);
    WriteToStream(record_.data(), record_.size());
  }

  void WriteToStream(const void *data, std::size_t len) {
    if (len == 0) {
      return;
    }
    out_->write(reinterpret_cast<const char *>(data), static_cast<std::streamsize>(len));
    if (!*out_) {
      throw CryptoError("secretstream: write to the output stream failed");
    }
  }

  std::ostream *out_;
  SecretStreamFileEncryptor enc_;
  std::vector<std::uint8_t> buffer_;
  std::size_t bufferLen_ = 0;
  std::vector<std::uint8_t> record_;
  bool completed_ = false;
};

/// Decrypts a read side produced by SecretStreamEncryptor or uacrypt encrypt, from a
/// caller-owned std::istream& (never opened or closed by this wrapper). Every check - the
/// untrusted length field, the 8 KiB rule, truncation, trailing bytes after the Final chunk - is
/// dstu-core's stream-file codec (T-284); this class only reads, and reports the codec's own
/// message. The Final chunk is returned only once the input is known to end right after it, so a
/// stream with trailing data never yields its last chunk.
class SecretStreamDecryptor {
 public:
  /// Reads the version byte and the kSecretstreamHeaderBytes-byte header from in immediately.
  SecretStreamDecryptor(std::istream &in, const SecretstreamKey &key)
      : SecretStreamDecryptor(in, SecretStreamFileDecryptor(key)) {}

  /// Reads a crypto_box stream (or a BoxPublicKey::Seal blob) with bounded memory.
  static SecretStreamDecryptor ForBox(std::istream &in, const BoxSecretKey &secret) {
    const auto prefix = ReadPrefix(in, kBoxOpenStreamPrefixBytes, "sealed message");
    return SecretStreamDecryptor(in, SecretStreamFileDecryptor::BoxOpen(secret, prefix));
  }

  /// crypto_box384 counterpart of ForBox.
  static SecretStreamDecryptor ForBox384(std::istream &in, const Box384SecretKey &secret) {
    const auto prefix = ReadPrefix(in, kBox384OpenStreamPrefixBytes, "sealed message");
    return SecretStreamDecryptor(in, SecretStreamFileDecryptor::Box384Open(secret, prefix));
  }

  /// crypto_box512 counterpart of ForBox.
  static SecretStreamDecryptor ForBox512(std::istream &in, const Box512SecretKey &secret) {
    const auto prefix = ReadPrefix(in, kBox512OpenStreamPrefixBytes, "sealed message");
    return SecretStreamDecryptor(in, SecretStreamFileDecryptor::Box512Open(secret, prefix));
  }

  /// Reads a passphrase file. The header is checked before Argon2 runs (on the calling thread);
  /// a wrong passphrase throws CryptoError at the first record. Throws ArgumentError for an empty
  /// passphrase.
  static SecretStreamDecryptor ForPassphrase(std::istream &in, ByteView passphrase) {
    if (passphrase.size() == 0) {
      throw ArgumentError("the passphrase is empty");
    }
    const auto header = ReadPrefix(in, kPassphraseFileHeaderBytes, "passphrase file header");
    return SecretStreamDecryptor(in, SecretStreamFileDecryptor::PassphraseOpen(header, passphrase));
  }

  // Not movable - same reasoning as SecretStreamEncryptor: a defaulted move would move
  // plaintext_ but copy pendingPos_/pendingLen_ by value, leaving a moved-from object's
  // invariants broken if it were ever used again after the move.
  SecretStreamDecryptor(const SecretStreamDecryptor &) = delete;
  SecretStreamDecryptor &operator=(const SecretStreamDecryptor &) = delete;
  SecretStreamDecryptor(SecretStreamDecryptor &&) = delete;
  SecretStreamDecryptor &operator=(SecretStreamDecryptor &&) = delete;
  ~SecretStreamDecryptor() = default;

  /// Decrypts and copies up to n bytes of plaintext into out, feeding records from the input
  /// stream as needed. Returns the number of bytes written - 0 means a Final chunk was verified
  /// and no trailing data follows (clean end of stream). Throws CryptoError if the stream ends
  /// before a Final chunk is seen, on any authentication failure, or on trailing data after
  /// Final.
  std::size_t Read(std::uint8_t *out, std::size_t n) {
    while (pendingPos_ == pendingLen_) {
      if (done_) {
        return 0;
      }
      pendingLen_ = Step();
      pendingPos_ = 0;
    }
    const std::size_t take = std::min(n, pendingLen_ - pendingPos_);
    std::copy_n(plaintext_.begin() + static_cast<std::ptrdiff_t>(pendingPos_), take, out);
    pendingPos_ += take;
    return take;
  }

  /// Convenience: decrypts and returns every remaining plaintext byte.
  std::vector<std::uint8_t> ReadAll() {
    std::vector<std::uint8_t> result;
    std::vector<std::uint8_t> buf(kSecretstreamChunkBytes);
    std::size_t n = 0;
    while ((n = Read(buf.data(), buf.size())) > 0) {
      result.insert(result.end(), buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(n));
    }
    return result;
  }

 private:
  SecretStreamDecryptor(std::istream &in, SecretStreamFileDecryptor dec) : in_(&in), dec_(std::move(dec)) {
    plaintext_.resize(kSecretstreamChunkBytes);
    Step();
    Step();
  }

  /// The bytes in front of the stream file; a shorter input cannot be opened at all.
  static std::vector<std::uint8_t> ReadPrefix(std::istream &in, std::size_t size, const char *what) {
    std::vector<std::uint8_t> prefix(size);
    in.read(reinterpret_cast<char *>(prefix.data()), static_cast<std::streamsize>(size));
    ThrowIfReadFailed(in);
    if (static_cast<std::size_t>(in.gcount()) < size) {
      throw CryptoError(std::string("input too short to contain a ") + what);
    }
    return prefix;
  }

  /// End of input sets only eofbit/failbit; badbit is a read error, whose cause would otherwise be
  /// reported as truncation.
  static void ThrowIfReadFailed(const std::istream &in) {
    if (in.bad()) {
      throw CryptoError("secretstream: read from the input stream failed");
    }
  }

  /// Feeds the codec one next_len read; returns how many plaintext bytes that released into
  /// plaintext_ (at end of input, the Final chunk's).
  std::size_t Step() {
    const std::size_t want = dec_.NextLen();
    std::vector<std::uint8_t> data(want);
    std::size_t got = 0;
    if (want > 0) {
      in_->read(reinterpret_cast<char *>(data.data()), static_cast<std::streamsize>(want));
      ThrowIfReadFailed(*in_);
      got = static_cast<std::size_t>(in_->gcount());
    }
    if (got < want) {
      const auto last = dec_.FinishInto(plaintext_);
      done_ = true;
      return last;
    }
    return dec_.FeedInto(data, plaintext_);
  }

  std::istream *in_;
  SecretStreamFileDecryptor dec_;
  std::vector<std::uint8_t> plaintext_;
  std::size_t pendingPos_ = 0;
  std::size_t pendingLen_ = 0;
  bool done_ = false;
};

}  // namespace dstu

#endif  // DSTU_CPP_SECRETSTREAM_HPP
