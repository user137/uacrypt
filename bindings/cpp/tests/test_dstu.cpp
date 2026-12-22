// C++ test suite for bindings/cpp (docs/bindings-strategy.md T-53, step 6). Covers D-64/D-65's
// three categories per primitive: (1) correctness against a real official vector or a documented
// round trip, (2) rejection of tampered/wrong input wherever a tag/signature exists, (3) misuse
// (wrong lengths, double-finalize, degenerate input). Mirrors
// crates/dstu-core-capi/c-tests/test_capi.c's own structure and hand-rolled CHECK macro (D-158
// point 4: no third-party test framework, C++ has no stdlib JSON either, so the official vector
// is hand-transcribed the same way the C harness already does it).

#include "dstu/dstu.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <atomic>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>
#include <type_traits>
#include <iterator>

#ifdef __GLIBC__
#include <malloc.h>
#endif

namespace {

int failures = 0;

#define CHECK(cond, msg)                                                                     \
  do {                                                                                        \
    if (!(cond)) {                                                                            \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, (msg));                    \
      failures++;                                                                             \
    }                                                                                          \
  } while (0)

template <typename Exc, typename Fn>
bool Throws(Fn &&fn) {
  try {
    fn();
  } catch (const Exc &) {
    return true;
  } catch (...) {
    return false;
  }
  return false;
}

std::vector<std::uint8_t> ToBytes(const std::string &s) {
  return std::vector<std::uint8_t>(s.begin(), s.end());
}

// The empty check is there for GCC: without it, -Warray-bounds cannot see that a sealed blob is
// never empty and flags `back()` (T-336). An empty input stays untampered and the caller's next
// CHECK fails, so the check cannot hide a bug.
std::vector<std::uint8_t> FlipLastByte(std::vector<std::uint8_t> bytes) {
  if (!bytes.empty()) {
    bytes.back() ^= 1;
  }
  return bytes;
}

void TestSelfTest() {
  CHECK(!Throws<dstu::CryptoError>([] { dstu::SelfTest(); }), "selftest should pass on a correct build");
}

void TestRandombytesAndMemzero() {
  auto buf = dstu::RandomBytes(32);
  bool allZero = true;
  for (auto b : buf) {
    if (b != 0) {
      allZero = false;
    }
  }
  CHECK(!allZero, "RandomBytes should not leave the buffer all-zero (astronomically unlikely)");

  auto empty = dstu::RandomBytes(0);
  CHECK(empty.empty(), "RandomBytes(0) should be a no-op success returning an empty vector");

  std::vector<std::uint8_t> secret(16, 0xAA);
  dstu::Memzero(secret);
  bool allZero2 = true;
  for (auto b : secret) {
    if (b != 0) {
      allZero2 = false;
    }
  }
  CHECK(allZero2, "Memzero should wipe the buffer");
}

void TestAuth() {
  auto key = dstu::AuthKey::Generate();
  const std::string message = "a message both parties want to confirm is unmodified";
  auto tag = key.Compute(ToBytes(message));

  CHECK(!Throws<dstu::CryptoError>([&] { key.Verify(ToBytes(message), tag); }), "Verify should accept its own tag");

  const std::string other = "a different message";
  CHECK(Throws<dstu::CryptoError>([&] { key.Verify(ToBytes(other), tag); }), "Verify should reject a tampered message");

  auto badTag = tag;
  badTag[0] ^= 1;
  CHECK(Throws<dstu::CryptoError>([&] { key.Verify(ToBytes(message), badTag); }), "Verify should reject a tampered tag");

  CHECK(Throws<dstu::ArgumentError>([&] { key.Verify(ToBytes(message), std::vector<std::uint8_t>{1, 2, 3}); }),
        "Verify should reject a wrong-length tag before ever calling native code");

  std::vector<std::uint8_t> rawKey(dstu::kAuthKeyBytes, 0x42);
  auto fromBytes = dstu::AuthKey::FromBytes(rawKey);
  CHECK(fromBytes.Bytes() == rawKey, "AuthKey::Bytes should round-trip FromBytes");

  CHECK(Throws<dstu::ArgumentError>([] { dstu::AuthKey::FromBytes(std::vector<std::uint8_t>{1, 2, 3}); }),
        "FromBytes should reject a wrong-length key");
}

void TestKdf() {
  auto key = dstu::KdfMasterKey::Generate();
  std::vector<std::uint8_t> ctx = ToBytes("encrypt_");
  auto sub0 = key.DeriveSubkey(0, ctx);
  auto sub1 = key.DeriveSubkey(1, ctx);
  auto sub0Again = key.DeriveSubkey(0, ctx);

  CHECK(sub0 != sub1, "different subkeyId should derive distinct subkeys");
  CHECK(sub0 == sub0Again, "the same subkeyId/context should be deterministic");
  CHECK(Throws<dstu::ArgumentError>([&] { key.DeriveSubkey(0, std::vector<std::uint8_t>{1}); }),
        "DeriveSubkey should reject a wrong-length context");
}

// Official DSTU 7564:2014 Kupyna-256 test vector (docs/papers/Kupyna.pdf, Appendix B.2 - Oliynykov
// et al.; also crates/dstu-core/tests/vectors/kupyna/kupyna-256.json and
// crates/dstu-core-capi/c-tests/test_capi.c's own copy). Single-byte message 0xFF.
void TestGenerichashOfficialVector() {
  const std::vector<std::uint8_t> message = {0xFF};
  const std::vector<std::uint8_t> expected = {0xEA, 0x76, 0x77, 0xCA, 0x45, 0x26, 0x55, 0x56, 0x80, 0x44,
                                               0x1C, 0x11, 0x79, 0x82, 0xEA, 0x14, 0x05, 0x9E, 0xA6, 0xD0,
                                               0xD7, 0x12, 0x4D, 0x6E, 0xCD, 0xB3, 0xDE, 0xEC, 0x49, 0xE8,
                                               0x90, 0xF4};
  auto actual = dstu::GenericHash256(message);
  CHECK(actual == expected, "GenericHash256(0xFF) should match the official DSTU 7564:2014 Kupyna-256 vector");
}

void TestGenerichash() {
  const std::string message = "hello world";
  auto whole = dstu::GenericHash256(ToBytes(message));

  dstu::Kupyna256Hasher hasher;
  hasher.Update(ToBytes("hello "));
  hasher.Update(ToBytes("world"));
  auto streamed = hasher.Finalize();
  CHECK(whole == streamed, "one-shot and streaming should agree");
  CHECK(Throws<dstu::ArgumentError>([&] { hasher.Finalize(); }), "a second Finalize() should throw, not misbehave");

  auto whole384 = dstu::GenericHash384(ToBytes(message));
  dstu::Kupyna384Hasher hasher384;
  hasher384.Update(ToBytes(message));
  auto streamed384 = hasher384.Finalize();
  CHECK(whole384 == streamed384, "384 one-shot and streaming should agree");
  CHECK(Throws<dstu::ArgumentError>([&] { hasher384.Finalize(); }),
        "a second Finalize() on the 384 hasher should throw too, not just the 256 one");

  auto whole512 = dstu::GenericHash512(ToBytes(message));
  dstu::Kupyna512Hasher hasher512;
  hasher512.Update(ToBytes(message));
  auto streamed512 = hasher512.Finalize();
  CHECK(whole512 == streamed512, "512 one-shot and streaming should agree");
  CHECK(Throws<dstu::ArgumentError>([&] { hasher512.Finalize(); }),
        "a second Finalize() on the 512 hasher should throw too, not just the 256 one");
}

void TestSecretbox() {
  auto key = dstu::SecretboxKey::Generate();
  const std::string plaintext = "a message worth protecting";
  auto sealed = key.Seal(ToBytes(plaintext));
  CHECK(sealed.size() == plaintext.size() + dstu::kSecretboxOverhead,
        "sealed size should equal plaintext size + overhead exactly");

  auto opened = key.Open(sealed);
  CHECK(opened == ToBytes(plaintext), "opened plaintext should match the original");

  auto tampered = FlipLastByte(sealed);
  CHECK(Throws<dstu::CryptoError>([&] { key.Open(tampered); }), "Open should reject a tampered ciphertext");

  CHECK(Throws<dstu::CryptoError>([&] { key.Open(std::vector<std::uint8_t>{1, 2, 3}); }),
        "Open should reject input shorter than the nonce+tag overhead");

  // T-232/D-202: byte 0 is the format version - DSTU_ERR_UNSUPPORTED_VERSION must map to
  // CryptoError, not the InternalError default.
  auto otherVersion = sealed;
  otherVersion[0] = 3;
  CHECK(Throws<dstu::CryptoError>([&] { key.Open(otherVersion); }),
        "Open should report an unsupported format version as a CryptoError");
}

void TestBox() {
  auto secretKey = dstu::BoxSecretKey::Generate();
  auto publicKey = secretKey.PublicKey();
  const std::string message = "a message for the public key's holder only";
  auto sealed = publicKey.Seal(ToBytes(message));
  CHECK(sealed.size() == message.size() + dstu::kBoxOpenMinOverhead,
        "a message under 8 KiB should seal to its size + DSTU_BOX_OPEN_MIN_OVERHEAD exactly");

  auto opened = secretKey.Open(sealed);
  CHECK(opened == ToBytes(message), "opened plaintext should match the original message");

  auto tampered = FlipLastByte(sealed);
  CHECK(Throws<dstu::CryptoError>([&] { secretKey.Open(tampered); }), "Open should reject a tampered ciphertext");

  auto otherSecretKey = dstu::BoxSecretKey::Generate();
  CHECK(Throws<dstu::CryptoError>([&] { otherSecretKey.Open(sealed); }),
        "Open should reject the correct sealed message under the wrong secret key");

  CHECK(Throws<dstu::CryptoError>([&] { secretKey.Open(std::vector<std::uint8_t>{1, 2, 3}); }),
        "Open should reject input shorter than DSTU_BOX_OPEN_MIN_OVERHEAD");

  // T-265: a multi-record message opens to exactly its own bytes, no trailing padding.
  std::vector<std::uint8_t> large(20000);
  for (std::size_t i = 0; i < large.size(); i++) {
    large[i] = static_cast<std::uint8_t>(i % 251);
  }
  CHECK(secretKey.Open(publicKey.Seal(large)) == large, "a multi-record message should round-trip exactly");

  CHECK(Throws<dstu::ArgumentError>([&] { dstu::BoxSecretKey::FromBytes(std::vector<std::uint8_t>(32, 0)); }),
        "BoxSecretKey::FromBytes should reject a zero scalar");
  CHECK(Throws<dstu::ArgumentError>([&] { dstu::BoxPublicKey::FromBytes(std::vector<std::uint8_t>(32, 0)); }),
        "BoxPublicKey::FromBytes should reject x = 0");
}

void TestBox512() {
  auto secretKey = dstu::Box512SecretKey::Generate();
  auto publicKey = secretKey.PublicKey();
  const std::string message = "a message for the public key's holder only";
  auto sealed = publicKey.Seal(ToBytes(message));
  CHECK(sealed.size() == message.size() + dstu::kBox512OpenMinOverhead,
        "a message under 8 KiB should seal to its size + DSTU_BOX512_OPEN_MIN_OVERHEAD exactly");

  auto opened = secretKey.Open(sealed);
  CHECK(opened == ToBytes(message), "opened plaintext should match the original message");

  auto tampered = FlipLastByte(sealed);
  CHECK(Throws<dstu::CryptoError>([&] { secretKey.Open(tampered); }), "Open should reject a tampered ciphertext");

  auto otherSecretKey = dstu::Box512SecretKey::Generate();
  CHECK(Throws<dstu::CryptoError>([&] { otherSecretKey.Open(sealed); }),
        "Open should reject the correct sealed message under the wrong secret key");

  CHECK(Throws<dstu::CryptoError>([&] { secretKey.Open(std::vector<std::uint8_t>{1, 2, 3}); }),
        "Open should reject input shorter than DSTU_BOX512_OPEN_MIN_OVERHEAD");

  // T-265: a multi-record message opens to exactly its own bytes, no trailing padding.
  std::vector<std::uint8_t> large(20000);
  for (std::size_t i = 0; i < large.size(); i++) {
    large[i] = static_cast<std::uint8_t>(i % 251);
  }
  CHECK(secretKey.Open(publicKey.Seal(large)) == large, "a multi-record message should round-trip exactly");

  CHECK(Throws<dstu::ArgumentError>([&] { dstu::Box512SecretKey::FromBytes(std::vector<std::uint8_t>(64, 0)); }),
        "Box512SecretKey::FromBytes should reject a zero scalar");
  CHECK(Throws<dstu::ArgumentError>([&] { dstu::Box512PublicKey::FromBytes(std::vector<std::uint8_t>(64, 0)); }),
        "Box512PublicKey::FromBytes should reject x = 0");
}

void TestBox384() {
  auto secretKey = dstu::Box384SecretKey::Generate();
  auto publicKey = secretKey.PublicKey();
  const std::string message = "a message for the public key's holder only";
  auto sealed = publicKey.Seal(ToBytes(message));
  CHECK(sealed.size() == message.size() + dstu::kBox384OpenMinOverhead,
        "a message under 8 KiB should seal to its size + DSTU_BOX384_OPEN_MIN_OVERHEAD exactly");

  auto opened = secretKey.Open(sealed);
  CHECK(opened == ToBytes(message), "opened plaintext should match the original message");

  auto tampered = FlipLastByte(sealed);
  CHECK(Throws<dstu::CryptoError>([&] { secretKey.Open(tampered); }), "Open should reject a tampered ciphertext");

  auto otherSecretKey = dstu::Box384SecretKey::Generate();
  CHECK(Throws<dstu::CryptoError>([&] { otherSecretKey.Open(sealed); }),
        "Open should reject the correct sealed message under the wrong secret key");

  CHECK(Throws<dstu::CryptoError>([&] { secretKey.Open(std::vector<std::uint8_t>{1, 2, 3}); }),
        "Open should reject input shorter than DSTU_BOX384_OPEN_MIN_OVERHEAD");

  // T-265: a multi-record message opens to exactly its own bytes, no trailing padding.
  std::vector<std::uint8_t> large(20000);
  for (std::size_t i = 0; i < large.size(); i++) {
    large[i] = static_cast<std::uint8_t>(i % 251);
  }
  CHECK(secretKey.Open(publicKey.Seal(large)) == large, "a multi-record message should round-trip exactly");

  CHECK(Throws<dstu::ArgumentError>([&] { dstu::Box384SecretKey::FromBytes(std::vector<std::uint8_t>(48, 0)); }),
        "Box384SecretKey::FromBytes should reject a zero scalar");
  CHECK(Throws<dstu::ArgumentError>([&] { dstu::Box384PublicKey::FromBytes(std::vector<std::uint8_t>(48, 0)); }),
        "Box384PublicKey::FromBytes should reject x = 0");
}

void TestSecretstream() {
  auto key = dstu::SecretstreamKey::Generate();
  const std::string plaintext = "a whole file, conceptually split into chunks, larger than one buffer";

  std::ostringstream sink;
  {
    dstu::SecretStreamEncryptor enc(sink, key);
    enc.Write(ToBytes(plaintext));
    enc.Finish();
  }
  std::string wire = sink.str();

  std::istringstream source(wire);
  dstu::SecretStreamDecryptor dec(source, key);
  auto decrypted = dec.ReadAll();
  CHECK(decrypted == ToBytes(plaintext), "decrypted plaintext should match the original");

  // misuse: Write after Finish
  std::ostringstream sink2;
  dstu::SecretStreamEncryptor enc2(sink2, key);
  enc2.Finish();
  CHECK(Throws<dstu::ArgumentError>([&] { enc2.Write(ToBytes("x")); }), "Write after Finish should throw");

  // property: destroying an encryptor without Finish() leaves no Final chunk - a reader must fail
  // closed on it (D-118's own pitfall, D-158 point 1).
  std::ostringstream sink3;
  {
    dstu::SecretStreamEncryptor enc3(sink3, key);
    enc3.Write(ToBytes("never finished"));
  }
  std::istringstream source3(sink3.str());
  dstu::SecretStreamDecryptor dec3(source3, key);
  CHECK(Throws<dstu::CryptoError>([&] { dec3.ReadAll(); }),
        "a stream whose encryptor was destroyed without Finish() should fail closed, not decode as complete");

  // rejection: tampered ciphertext byte right after the header
  std::string tamperedWire = wire;
  tamperedWire[1 + dstu::kSecretstreamHeaderBytes + 5] ^= 1;  // version, header, tag+length
  std::istringstream tamperedSource(tamperedWire);
  dstu::SecretStreamDecryptor tamperedDec(tamperedSource, key);
  CHECK(Throws<dstu::CryptoError>([&] { tamperedDec.ReadAll(); }), "decryption should reject a tampered chunk");

  // misuse: trailing data after the Final chunk
  std::string trailingWire = wire + "x";
  std::istringstream trailingSource(trailingWire);
  dstu::SecretStreamDecryptor trailingDec(trailingSource, key);
  CHECK(Throws<dstu::CryptoError>([&] { trailingDec.ReadAll(); }), "decryption should reject trailing data after Final");

  // misuse: truncated stream (no Final chunk ever seen)
  std::string truncatedWire = wire.substr(0, 1 + dstu::kSecretstreamHeaderBytes + 3);
  std::istringstream truncatedSource(truncatedWire);
  dstu::SecretStreamDecryptor truncatedDec(truncatedSource, key);
  CHECK(Throws<dstu::CryptoError>([&] { truncatedDec.ReadAll(); }), "decryption should reject a truncated stream");
  CHECK(Throws<dstu::ArgumentError>([&] { truncatedDec.ReadAll(); }), "a second read after the error should be a state error");
}

// T-220: oversized declared chunk-length field. All 7 other bindings in this batch already have
// this test; C++ was the one gap. A garbage header is fine here - dstu_secretstream_pull_init
// derives a subkey from whatever bytes it's given and doesn't validate them, so the malicious
// chunk-length field is what the decoder actually reads and rejects first (mirrors the Java
// binding's SecretStreamTest.oversizedDeclaredChunkLengthIsRejected).
// Happy paths of the chunk session and the stream-file codec, public since T-335; the failure
// categories are the shared behavior cases (test_api_spec.cpp).
void TestSecretstreamPushPullRoundTrip() {
  auto key = dstu::SecretstreamKey::Generate();
  dstu::SecretStreamPushState push(key);
  const auto first = push.Push(dstu::SecretstreamTag::kMessage, ToBytes("first"));
  const auto second = push.Push(dstu::SecretstreamTag::kFinal, ToBytes("second"));
  CHECK(push.IsFinalized(), "push state should be finalized after its Final chunk");

  dstu::SecretStreamPullState pull(key, push.Header());
  const auto got1 = pull.Pull(dstu::SecretstreamTag::kMessage, first.ciphertext, first.authTag);
  CHECK(!pull.IsFinalized(), "pull state should not be finalized before the Final chunk");
  const auto got2 = pull.Pull(dstu::SecretstreamTag::kFinal, second.ciphertext, second.authTag);
  CHECK(got1.plaintext == ToBytes("first") && got1.tag == dstu::SecretstreamTag::kMessage, "first chunk");
  CHECK(got2.plaintext == ToBytes("second") && got2.tag == dstu::SecretstreamTag::kFinal, "second chunk");
  CHECK(pull.IsFinalized(), "pull state should be finalized after the Final chunk");
}

std::vector<std::uint8_t> FeedAll(dstu::SecretStreamFileDecryptor &dec, const std::vector<std::uint8_t> &file) {
  std::vector<std::uint8_t> out;
  std::size_t pos = 0;
  while (dec.NextLen() > 0 && pos + dec.NextLen() <= file.size()) {
    const std::size_t take = dec.NextLen();
    const auto pt = dec.Feed(dstu::ByteView(file.data() + pos, take));
    out.insert(out.end(), pt.begin(), pt.end());
    pos += take;
  }
  return out;
}

void TestSecretstreamCodecWritesTheStreamFileFormat() {
  std::vector<std::uint8_t> message(dstu::kSecretstreamChunkBytes + 100);
  for (std::size_t i = 0; i < message.size(); i++) {
    message[i] = static_cast<std::uint8_t>(i * 7);
  }
  auto key = dstu::SecretstreamKey::Generate();
  dstu::SecretStreamFileEncryptor enc(key);
  std::vector<std::uint8_t> file = enc.Prefix();
  const auto chunk = enc.SealChunk(dstu::ByteView(message.data(), dstu::kSecretstreamChunkBytes));
  file.insert(file.end(), chunk.begin(), chunk.end());
  const auto last = enc.SealFinal(
      dstu::ByteView(message.data() + dstu::kSecretstreamChunkBytes, message.size() - dstu::kSecretstreamChunkBytes));
  file.insert(file.end(), last.begin(), last.end());

  dstu::SecretStreamFileDecryptor dec(key);
  auto plaintext = FeedAll(dec, file);
  const auto tail = dec.Finish();
  plaintext.insert(plaintext.end(), tail.begin(), tail.end());
  CHECK(plaintext == message, "codec round trip should return the message");

  // The stream class reads what the public codec wrote: the codec is the real file format.
  std::istringstream source(std::string(file.begin(), file.end()));
  dstu::SecretStreamDecryptor reader(source, key);
  CHECK(reader.ReadAll() == message, "the stream class should read the codec's output");
}

void TestSecretstreamCodecFeedAfterFinish() {
  auto key = dstu::SecretstreamKey::Generate();
  dstu::SecretStreamFileEncryptor enc(key);
  std::vector<std::uint8_t> file = enc.Prefix();
  const auto last = enc.SealFinal(ToBytes("x"));
  file.insert(file.end(), last.begin(), last.end());
  dstu::SecretStreamFileDecryptor dec(key);
  FeedAll(dec, file);
  CHECK(dec.Finish() == ToBytes("x"), "Finish should return the Final chunk");
  std::string message;
  try {
    dec.Feed(ToBytes("y"));
  } catch (const dstu::ArgumentError &e) {
    message = e.what();
  }
  // C++ reports the state category as an ArgumentError; the message tells it from a length error.
  CHECK(message.find("Final") != std::string::npos, "Feed after Finish should be the state error");
}

// T-224: values an int32_t would see as negative must be refused too.
void TestSecretstreamOversizedDeclaredChunkLength() {
  auto key = dstu::SecretstreamKey::Generate();

  for (const std::uint32_t declared : {8193U, 0x7FFFFFFFU, 0x80000000U, 0xFFFFFFFFU}) {
    std::string malicious(1, static_cast<char>(dstu::kSecretstreamFormatVersion));
    malicious.append(dstu::kSecretstreamHeaderBytes, '\0');  // header - unread past this
    malicious.push_back(static_cast<char>(dstu::SecretstreamTag::kFinal));
    for (int shift = 0; shift < 32; shift += 8) {
      malicious.push_back(static_cast<char>((declared >> shift) & 0xFFU));  // little-endian
    }

    std::istringstream source(malicious);
    dstu::SecretStreamDecryptor dec(source, key);
    CHECK(Throws<dstu::CryptoError>([&] { dec.ReadAll(); }),
          "decryption should reject a declared chunk length exceeding kSecretstreamChunkBytes");
  }
}

// D-208: the shared stream-file vectors every reader (uacrypt and all 8 bindings) is tested
// against. No stdlib JSON (see the file header): the generator writes one case per line, so a
// per-line field lookup is enough.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
std::string JsonField(const std::string &text, const std::string &key) {
  const std::string pattern = "\"" + key + "\": \"";
  const std::size_t start = text.find(pattern);
  if (start == std::string::npos) {
    return std::string();
  }
  const std::size_t from = start + pattern.size();
  return text.substr(from, text.find('"', from) - from);
}

std::vector<std::uint8_t> FromHex(const std::string &hex) {
  std::vector<std::uint8_t> out;
  for (std::size_t i = 0; i + 1 < hex.size(); i += 2) {
    out.push_back(static_cast<std::uint8_t>(std::stoi(hex.substr(i, 2), nullptr, 16)));
  }
  return out;
}

std::string EncryptPieces(const dstu::SecretstreamKey &key, const std::vector<std::vector<std::uint8_t>> &pieces) {
  std::ostringstream sink;
  dstu::SecretStreamEncryptor enc(sink, key);
  for (const auto &piece : pieces) {
    enc.Write(piece);
  }
  enc.Finish();
  return sink.str();
}

// T-276 shape: one large write and many small writes decrypt to the same plaintext; T-284: a
// stream with trailing data never yields its Final chunk.
void TestSecretstreamWritesAndTrailingFinal() {
  auto key = dstu::SecretstreamKey::Generate();
  std::vector<std::uint8_t> message(3 * dstu::kSecretstreamChunkBytes + 1234);
  for (std::size_t i = 0; i < message.size(); i++) {
    message[i] = static_cast<std::uint8_t>(i * 7);
  }
  std::vector<std::vector<std::uint8_t>> small;
  for (std::size_t i = 0; i < message.size(); i += 1000) {
    const std::size_t end = std::min(message.size(), i + 1000);
    small.emplace_back(message.begin() + static_cast<std::ptrdiff_t>(i),
                       message.begin() + static_cast<std::ptrdiff_t>(end));
  }
  for (const std::string &wire : {EncryptPieces(key, {message}), EncryptPieces(key, small)}) {
    std::istringstream source(wire);
    dstu::SecretStreamDecryptor dec(source, key);
    CHECK(dec.ReadAll() == message, "one large write and many small writes should decrypt the same");
  }

  const std::vector<std::uint8_t> full(dstu::kSecretstreamChunkBytes, 0x41);
  std::istringstream trailing(EncryptPieces(key, {full, ToBytes("last")}) + "x");
  dstu::SecretStreamDecryptor dec(trailing, key);
  std::vector<std::uint8_t> seen(dstu::kSecretstreamChunkBytes);
  std::size_t got = 0;
  std::string message_text;
  try {
    std::size_t n = 0;
    while ((n = dec.Read(seen.data() + got, seen.size() - got)) > 0) {
      got += n;
      if (got == seen.size()) {
        seen.resize(seen.size() + dstu::kSecretstreamChunkBytes);
      }
    }
  } catch (const dstu::CryptoError &e) {
    message_text = e.what();
  }
  CHECK(message_text.find("trailing data") != std::string::npos, "trailing data should be rejected");
  CHECK(got == dstu::kSecretstreamChunkBytes, "the Final chunk of a stream with trailing data should not be yielded");
}

// Serves the first `limit` bytes of `data`, then fails the read - std::istream turns the throw
// into badbit, which a plain end of input never sets.
class FailingBuf : public std::streambuf {
 public:
  FailingBuf(std::string data, std::size_t limit) : data_(std::move(data)) {
    setg(data_.data(), data_.data(), data_.data() + std::min(limit, data_.size()));
  }

 protected:
  int_type underflow() override { throw std::runtime_error("simulated read failure"); }

 private:
  std::string data_;
};

// T-314: a read error is reported as an I/O failure, not as truncation.
void TestSecretstreamReadError() {
  auto key = dstu::SecretstreamKey::Generate();
  const std::string wire = EncryptPieces(key, {std::vector<std::uint8_t>(3 * dstu::kSecretstreamChunkBytes, 0x41)});
  const auto readError = [](auto &&open) {
    try {
      open();
    } catch (const dstu::CryptoError &e) {
      return std::string(e.what()).find("read from the input stream failed") != std::string::npos;
    }
    return false;
  };
  for (const std::size_t limit : {std::size_t{0}, std::size_t{10}, wire.size() / 2}) {
    CHECK(readError([&] {
            FailingBuf buf(wire, limit);
            std::istream in(&buf);
            dstu::SecretStreamDecryptor dec(in, key);
            dec.ReadAll();
          }),
          "a failing input stream should be reported as a read error");
  }
  const auto boxSecret = dstu::BoxSecretKey::Generate();
  CHECK(readError([&] {
          FailingBuf buf(wire, 0);
          std::istream in(&buf);
          dstu::SecretStreamDecryptor::ForBox(in, boxSecret);
        }),
        "a failing input stream should be reported as a read error by the prefix read");
}

void TestSecretstreamSharedVectors() {
  std::ifstream file(DSTU_SECRETSTREAM_VECTORS);
  CHECK(file.good(), "the shared stream-file vectors should be readable");
  std::stringstream all;
  all << file.rdbuf();
  const std::string text = all.str();
  auto key = dstu::SecretstreamKey::FromBytes(FromHex(JsonField(text, "key_hex")));

  int cases = 0;
  std::istringstream lines(text);
  for (std::string line; std::getline(lines, line);) {
    if (line.find("{\"name\"") == std::string::npos) {
      continue;
    }
    cases++;
    const std::string name = JsonField(line, "name");
    const std::string expect = JsonField(line, "expect");
    const std::vector<std::uint8_t> wire = FromHex(JsonField(line, "file_hex"));
    std::string message;
    std::vector<std::uint8_t> plaintext;
    try {
      std::istringstream source(std::string(wire.begin(), wire.end()));
      dstu::SecretStreamDecryptor dec(source, key);
      plaintext = dec.ReadAll();
    } catch (const dstu::CryptoError &e) {
      message = e.what();
    }
    if (expect == "ok") {
      CHECK(message.empty() && plaintext == FromHex(JsonField(line, "plaintext_hex")), name.c_str());
      continue;
    }
    std::string wanted;
    if (expect == "unsupported_version") {
      wanted = "unsupported stream format version";
    } else if (expect == "bad_chunk_length") {
      wanted = "non-final chunk";
    } else if (expect == "truncated") {
      wanted = "truncated";
    } else if (expect == "trailing_data") {
      wanted = "trailing data";
    } else if (expect == "oversized_chunk") {
      wanted = "chunk too large";
    } else if (expect == "unknown_tag") {
      wanted = "unrecognized chunk tag";
    } else {
      CHECK(expect == "auth", ("unknown expect value " + expect).c_str());
    }
    CHECK(!message.empty() && message.find(wanted) != std::string::npos, name.c_str());
  }
  CHECK(cases == 15, "the shared vector file should hold 15 cases");

  std::ostringstream sink;
  dstu::SecretStreamEncryptor enc(sink, key);
  enc.Write(ToBytes("x"));
  enc.Finish();
  CHECK(static_cast<std::uint8_t>(sink.str()[0]) == dstu::kSecretstreamFormatVersion,
        "the encryptor should write the format version first");
}

// T-213: FFI memory-leak smoke test. Unlike the other seven bindings in this batch, this one has
// no GC/refcounting at all - every wrapper here (SecretstreamKey, BoxSecretKey, BoxPublicKey,
// SecretStreamEncryptor/Decryptor) holds its native handle in a std::unique_ptr with a custom
// deleter (dstu_*_free), so RAII already guarantees deterministic release at scope exit for
// correctly-written code; this loop can't demonstrate anything close to what the Java/.NET/Go
// tests in this same batch demonstrate (a GC/managed-heap counter provably blind to an off-heap
// handle). Kept anyway as a living regression backstop - the value here is a future refactor that
// accidentally moves a handle out of RAII (a raw pointer escape, a std::move bug, a destructor that
// forgets to run) has some test noticing, not a claim that this loop is a meaningful discriminator
// today. Linux-only VmRSS reading (matches the mechanism this batch's Java/.NET/Go tests already
// settled on for the languages where it *is* the only reliable local signal - consistent story
// across the batch rather than a one-off for this file). Not run on this project's own Windows dev
// machine's build of this test binary (MinGW here, no /proc anyway) - CI's Linux leg is the real
// exercise of this path, same documented-precedent posture as uacrypt_with_peak_rss.
#ifdef __linux__
std::int64_t CurrentVmRssBytes() {
  std::ifstream status("/proc/self/status");
  std::string line;
  while (std::getline(status, line)) {
    if (line.rfind("VmRSS:", 0) == 0) {
      std::istringstream iss(line.substr(6));
      std::int64_t kb = 0;
      iss >> kb;
      return kb * 1024;
    }
  }
  throw std::runtime_error("VmRSS line not found in /proc/self/status");
}

void RunSecretstreamAndBoxLoop(const dstu::SecretstreamKey &key, const dstu::BoxSecretKey &boxSecret,
                                const dstu::BoxPublicKey &boxPublic, int n) {
  for (int i = 0; i < n; i++) {
    std::ostringstream sink;
    {
      dstu::SecretStreamEncryptor enc(sink, key);
      enc.Write(ToBytes(std::string("leak-check chunk")));
      enc.Finish();
    }
    std::istringstream source(sink.str());
    dstu::SecretStreamDecryptor dec(source, key);
    auto decrypted = dec.ReadAll();
    CHECK(decrypted == ToBytes(std::string("leak-check chunk")), "secretstream round trip should match in leak loop");

    auto sealed = boxPublic.Seal(ToBytes(std::string("leak-check message")));
    auto opened = boxSecret.Open(sealed);
    CHECK(opened == ToBytes(std::string("leak-check message")), "box round trip should match in leak loop");
  }
}

void TestMemoryLeak() {
  const int warmup = 2000;
  const int n = 20000;
  // Comfortable margin above normal churn but far below what N leaked handles would show at this
  // scale - same order of magnitude as this batch's Java/.NET/Go thresholds.
  const std::int64_t maxAcceptableGrowthBytes = 8LL * 1024 * 1024;

  auto key = dstu::SecretstreamKey::Generate();
  auto boxSecret = dstu::BoxSecretKey::Generate();
  auto boxPublic = boxSecret.PublicKey();

  RunSecretstreamAndBoxLoop(key, boxSecret, boxPublic, warmup);
  std::int64_t before = CurrentVmRssBytes();

  RunSecretstreamAndBoxLoop(key, boxSecret, boxPublic, n);

  std::int64_t after = CurrentVmRssBytes();
  std::int64_t growth = after - before;
  CHECK(growth < maxAcceptableGrowthBytes, "VmRSS growth over the leak-check loop should stay below threshold");
}
#else
void TestMemoryLeak() {
  // VmRSS-based leak check only runs on Linux - see the #ifdef __linux__ block above for why the
  // GC/managed-heap-counter alternatives this batch tried for Java/.NET were rejected as blind,
  // and process-RSS-via-repeated-sampling was rejected as too noisy on Windows specifically.
}
#endif

// T-353: every C++ type that owns a C handle. glibc's own count of bytes in use makes this exact:
// this program allocates on one thread, so one handle left behind per creation cannot hide.
#if defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 33))
template <typename Make>
void CheckFreed(const char *name, Make make) {
  make();
  const std::size_t before = mallinfo2().uordblks;
  for (int i = 0; i < 50; i++) {
    make();
  }
  const std::size_t after = mallinfo2().uordblks;
  if (after > before) {
    std::fprintf(stderr, "%s: %zu bytes still allocated after 50 lifetimes\n", name, after - before);
  }
  CHECK(after <= before, "a destroyed object should leave no allocation behind");
}

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations" // m=163 still owns a handle
void TestEveryHandleIsFreed() {
  const auto streamKey = dstu::SecretstreamKey::Generate();
  const auto header = dstu::SecretStreamPushState(streamKey).Header();
  CheckFreed("SecretStreamPushState", [&] { dstu::SecretStreamPushState s(streamKey); });
  CheckFreed("SecretStreamPullState", [&] { dstu::SecretStreamPullState s(streamKey, header); });
  CheckFreed("SecretStreamFileEncryptor", [&] { dstu::SecretStreamFileEncryptor s(streamKey); });
  CheckFreed("SecretStreamFileDecryptor", [&] { dstu::SecretStreamFileDecryptor s(streamKey); });
  CheckFreed("Kupyna256Hasher", [] { dstu::Kupyna256Hasher h; });
  CheckFreed("Kupyna384Hasher", [] { dstu::Kupyna384Hasher h; });
  CheckFreed("Kupyna512Hasher", [] { dstu::Kupyna512Hasher h; });
  const auto authKey = dstu::AuthKey::Generate().Bytes();
  CheckFreed("AuthKey", [&] { auto k = dstu::AuthKey::FromBytes(authKey); });
  const auto kdfMasterKey = dstu::KdfMasterKey::Generate().Bytes();
  CheckFreed("KdfMasterKey", [&] { auto k = dstu::KdfMasterKey::FromBytes(kdfMasterKey); });
  const auto secretboxKey = dstu::SecretboxKey::Generate().Bytes();
  CheckFreed("SecretboxKey", [&] { auto k = dstu::SecretboxKey::FromBytes(secretboxKey); });
  const auto secretstreamKey = dstu::SecretstreamKey::Generate().Bytes();
  CheckFreed("SecretstreamKey", [&] { auto k = dstu::SecretstreamKey::FromBytes(secretstreamKey); });
  const auto streamCipherKey = dstu::StreamCipherKey::Generate().Bytes();
  CheckFreed("StreamCipherKey", [&] { auto k = dstu::StreamCipherKey::FromBytes(streamCipherKey); });
  const auto signingKey = dstu::SigningKey::Generate().Bytes();
  CheckFreed("SigningKey", [&] { auto k = dstu::SigningKey::FromBytes(signingKey); });
  const auto signingKey257 = dstu::SigningKey257::Generate().Bytes();
  CheckFreed("SigningKey257", [&] { auto k = dstu::SigningKey257::FromBytes(signingKey257); });
  const auto signingKey431 = dstu::SigningKey431::Generate().Bytes();
  CheckFreed("SigningKey431", [&] { auto k = dstu::SigningKey431::FromBytes(signingKey431); });
  const auto boxSecretKey = dstu::BoxSecretKey::Generate().Bytes();
  CheckFreed("BoxSecretKey", [&] { auto k = dstu::BoxSecretKey::FromBytes(boxSecretKey); });
  const auto box384SecretKey = dstu::Box384SecretKey::Generate().Bytes();
  CheckFreed("Box384SecretKey", [&] { auto k = dstu::Box384SecretKey::FromBytes(box384SecretKey); });
  const auto box512SecretKey = dstu::Box512SecretKey::Generate().Bytes();
  CheckFreed("Box512SecretKey", [&] { auto k = dstu::Box512SecretKey::FromBytes(box512SecretKey); });
  const auto verifyingKey = dstu::SigningKey::Generate().VerifyingKey().Bytes();
  CheckFreed("VerifyingKey", [&] { auto k = dstu::VerifyingKey::FromBytes(verifyingKey); });
  const auto verifyingKey257 = dstu::SigningKey257::Generate().VerifyingKey().Bytes();
  CheckFreed("VerifyingKey257", [&] { auto k = dstu::VerifyingKey257::FromBytes(verifyingKey257); });
  const auto verifyingKey431 = dstu::SigningKey431::Generate().VerifyingKey().Bytes();
  CheckFreed("VerifyingKey431", [&] { auto k = dstu::VerifyingKey431::FromBytes(verifyingKey431); });
  const auto boxPublicKey = dstu::BoxSecretKey::Generate().PublicKey().Bytes();
  CheckFreed("BoxPublicKey", [&] { auto k = dstu::BoxPublicKey::FromBytes(boxPublicKey); });
  const auto box384PublicKey = dstu::Box384SecretKey::Generate().PublicKey().Bytes();
  CheckFreed("Box384PublicKey", [&] { auto k = dstu::Box384PublicKey::FromBytes(box384PublicKey); });
  const auto box512PublicKey = dstu::Box512SecretKey::Generate().PublicKey().Bytes();
  CheckFreed("Box512PublicKey", [&] { auto k = dstu::Box512PublicKey::FromBytes(box512PublicKey); });
}
#pragma GCC diagnostic pop
#else
void TestEveryHandleIsFreed() {}
#endif

#ifdef DSTU_UACRYPT_EXE
// std::system() shells out via `cmd.exe /c <command>` on Windows, which has a documented quirk:
// when the command string's first character is a `"`, cmd.exe strips the outer first/last quote
// pair before parsing rather than treating it as delimiting the executable path - wrapping the
// whole command in one more pair of quotes is the standard workaround. No-op on POSIX (sh has no
// such quirk).
// Every `cmd` this is called with is built from a compile-time binary path (DSTU_UACRYPT_EXE) and
// this test's own temp-directory file paths, never external/untrusted input - the real compiled
// uacrypt.exe is the thing under test here (D-64/D-65 category 1's cross-binary interop check),
// and there's no portable process-spawning alternative in the standard library that would avoid
// this shell-out.
int RunCommand(const std::string &cmd) {
#ifdef _WIN32
  // NOLINTNEXTLINE(bugprone-command-processor)
  return std::system(("\"" + cmd + "\"").c_str());
#else
  // NOLINTNEXTLINE(bugprone-command-processor)
  return std::system(cmd.c_str());
#endif
}

// Real bidirectional uacrypt interop (D-64/D-65 category 1, cross-language-style-guide.md's
// "shared vector/binary" reuse) - encrypts with this wrapper, decrypts with the real uacrypt.exe,
// and vice versa.
void TestUacryptInterop() {
  namespace fs = std::filesystem;
  fs::path dir = fs::temp_directory_path() / "dstu_cpp_uacrypt_interop";
  // Reused across runs, and uacrypt never replaces an existing output without --force: start empty.
  std::error_code stale;
  fs::remove_all(dir, stale);
  fs::create_directories(dir);
  fs::path keyPath = dir / "key.txt";
  fs::path plainPath = dir / "plain.bin";
  fs::path cppEncPath = dir / "cpp.enc";
  fs::path cliEncPath = dir / "cli.enc";
  fs::path cliDecPath = dir / "cli.dec";

  auto key = dstu::SecretstreamKey::Generate();
  const auto keyLine = dstu::EncodeKeyLine("symmetric", key.Bytes());
  {
    std::ofstream f(keyPath, std::ios::binary);
    f.write(reinterpret_cast<const char *>(keyLine.data()), static_cast<std::streamsize>(keyLine.size()));
  }
  const std::string plaintext = "real uacrypt.exe interop, both directions";
  {
    std::ofstream f(plainPath, std::ios::binary);
    f.write(plaintext.data(), static_cast<std::streamsize>(plaintext.size()));
  }

  // C++ encrypts, real uacrypt.exe decrypts.
  {
    std::ofstream out(cppEncPath, std::ios::binary);
    dstu::SecretStreamEncryptor enc(out, key);
    enc.Write(ToBytes(plaintext));
    enc.Finish();
  }
  std::string cmd1 = "\"" DSTU_UACRYPT_EXE "\" decrypt --key \"" + keyPath.string() + "\" --in \"" +
                      cppEncPath.string() + "\" --out \"" + cliDecPath.string() + "\"";
  CHECK(RunCommand(cmd1) == 0, "uacrypt.exe decrypt should accept output encrypted by this C++ wrapper");
  {
    std::ifstream f(cliDecPath, std::ios::binary);
    std::string got((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    CHECK(got == plaintext, "uacrypt.exe's decrypted output should match the original plaintext");
  }

  // real uacrypt.exe encrypts, C++ decrypts.
  std::string cmd2 = "\"" DSTU_UACRYPT_EXE "\" encrypt --key \"" + keyPath.string() + "\" --in \"" +
                      plainPath.string() + "\" --out \"" + cliEncPath.string() + "\"";
  CHECK(RunCommand(cmd2) == 0, "uacrypt.exe encrypt should succeed");
  {
    std::ifstream in(cliEncPath, std::ios::binary);
    dstu::SecretStreamDecryptor dec(in, key);
    auto got = dec.ReadAll();
    CHECK(got == ToBytes(plaintext), "this C++ wrapper should decrypt uacrypt.exe's own output");
  }

  std::error_code ec;
  fs::remove_all(dir, ec);
}
#endif  // DSTU_UACRYPT_EXE

// Tests the deprecated m=163 API on purpose (T-334).
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996)
#else
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
void TestSign() {
  auto key = dstu::SigningKey::Generate();
  auto verifying = key.VerifyingKey();

  const std::string message = "a message whose origin and integrity matter";
  auto sig = key.Sign(ToBytes(message));
  CHECK(verifying.Verify(ToBytes(message), sig), "Verify should accept its own signature");

  const std::string other = "a different message";
  CHECK(!verifying.Verify(ToBytes(other), sig), "Verify should reject a different message");

  auto otherKey = dstu::SigningKey::Generate();
  auto otherVerifying = otherKey.VerifyingKey();
  CHECK(!otherVerifying.Verify(ToBytes(message), sig), "Verify should reject a signature from a different key");

  std::vector<std::uint8_t> zero(dstu::kSignPrivateKeyBytes, 0);
  CHECK(Throws<dstu::ArgumentError>([&] { dstu::SigningKey::FromBytes(zero); }),
        "FromBytes should reject an all-zero scalar");

  auto pubBytes = verifying.Bytes();
  auto roundTripped = dstu::VerifyingKey::FromBytes(pubBytes);
  CHECK(roundTripped.Bytes() == pubBytes, "VerifyingKey::Bytes should round-trip FromBytes");

  // SignDigest/VerifyDigest: signing is deterministic, so signing the message directly and
  // signing its pre-computed Kupyna-256 digest must produce the identical signature - this pins
  // the digest path against the whole-message path in one assertion, not just "it runs."
  auto digest = dstu::GenericHash256(ToBytes(message));
  auto digestSig = key.SignDigest(digest);
  CHECK(digestSig == sig, "SignDigest(GenericHash256(msg)) should equal Sign(msg) exactly - both are deterministic");
  CHECK(verifying.VerifyDigest(digest, digestSig), "VerifyDigest should accept its own digest signature");

  // Tamper the *last* byte, not the first: dstu4145::hash_to_field only consumes a digest's low
  // 21 bytes (see its own doc comment) - flipping a byte outside that window would be a no-op
  // test that always "passes" without exercising rejection at all (found by actually running
  // this, not assumed - CLAUDE.md's own "check what a vector actually exercises" rule).
  auto tamperedDigest = digest;
  tamperedDigest.at(tamperedDigest.size() - 1) ^= 1;
  CHECK(!verifying.VerifyDigest(tamperedDigest, digestSig), "VerifyDigest should reject a tampered digest");

  CHECK(Throws<dstu::ArgumentError>([&] { key.SignDigest(std::vector<std::uint8_t>{1, 2, 3}); }),
        "SignDigest should reject a wrong-length digest");
  CHECK(Throws<dstu::ArgumentError>([&] { verifying.VerifyDigest(std::vector<std::uint8_t>{1, 2, 3}, sig); }),
        "VerifyDigest should reject a wrong-length digest");
}
#if defined(_MSC_VER)
#pragma warning(pop)
#else
#pragma GCC diagnostic pop
#endif

void TestSign257() {
  auto key = dstu::SigningKey257::Generate();
  auto verifying = key.VerifyingKey();

  const std::string message = "a message whose origin and integrity matter";
  auto sig = key.Sign(ToBytes(message));
  CHECK(verifying.Verify(ToBytes(message), sig), "Verify should accept its own signature");

  const std::string other = "a different message";
  CHECK(!verifying.Verify(ToBytes(other), sig), "Verify should reject a different message");

  auto otherKey = dstu::SigningKey257::Generate();
  auto otherVerifying = otherKey.VerifyingKey();
  CHECK(!otherVerifying.Verify(ToBytes(message), sig), "Verify should reject a signature from a different key");

  std::vector<std::uint8_t> zero(dstu::kSign257PrivateKeyBytes, 0);
  CHECK(Throws<dstu::ArgumentError>([&] { dstu::SigningKey257::FromBytes(zero); }),
        "FromBytes should reject an all-zero scalar");

  auto pubBytes = verifying.Bytes();
  auto roundTripped = dstu::VerifyingKey257::FromBytes(pubBytes);
  CHECK(roundTripped.Bytes() == pubBytes, "VerifyingKey257::Bytes should round-trip FromBytes");

  auto digest = dstu::GenericHash256(ToBytes(message));
  auto digestSig = key.SignDigest(digest);
  CHECK(digestSig == sig, "SignDigest(GenericHash256(msg)) should equal Sign(msg) exactly - both are deterministic");
  CHECK(verifying.VerifyDigest(digest, digestSig), "VerifyDigest should accept its own digest signature");

  auto tamperedDigest = digest;
  tamperedDigest.at(tamperedDigest.size() - 1) ^= 1;
  CHECK(!verifying.VerifyDigest(tamperedDigest, digestSig), "VerifyDigest should reject a tampered digest");

  CHECK(Throws<dstu::ArgumentError>([&] { key.SignDigest(std::vector<std::uint8_t>{1, 2, 3}); }),
        "SignDigest should reject a wrong-length digest");
  CHECK(Throws<dstu::ArgumentError>([&] { verifying.VerifyDigest(std::vector<std::uint8_t>{1, 2, 3}, sig); }),
        "VerifyDigest should reject a wrong-length digest");
}

void TestSign431() {
  auto key = dstu::SigningKey431::Generate();
  auto verifying = key.VerifyingKey();

  const std::string message = "a message whose origin and integrity matter";
  auto sig = key.Sign(ToBytes(message));
  CHECK(verifying.Verify(ToBytes(message), sig), "Verify should accept its own signature");

  const std::string other = "a different message";
  CHECK(!verifying.Verify(ToBytes(other), sig), "Verify should reject a different message");

  auto otherKey = dstu::SigningKey431::Generate();
  auto otherVerifying = otherKey.VerifyingKey();
  CHECK(!otherVerifying.Verify(ToBytes(message), sig), "Verify should reject a signature from a different key");

  std::vector<std::uint8_t> zero(dstu::kSign431PrivateKeyBytes, 0);
  CHECK(Throws<dstu::ArgumentError>([&] { dstu::SigningKey431::FromBytes(zero); }),
        "FromBytes should reject an all-zero scalar");

  auto pubBytes = verifying.Bytes();
  auto roundTripped = dstu::VerifyingKey431::FromBytes(pubBytes);
  CHECK(roundTripped.Bytes() == pubBytes, "VerifyingKey431::Bytes should round-trip FromBytes");

  auto digest = dstu::GenericHash384(ToBytes(message));
  auto digestSig = key.SignDigest(digest);
  CHECK(digestSig == sig, "SignDigest(GenericHash384(msg)) should equal Sign(msg) exactly - both are deterministic");
  CHECK(verifying.VerifyDigest(digest, digestSig), "VerifyDigest should accept its own digest signature");

  auto tamperedDigest = digest;
  tamperedDigest.at(tamperedDigest.size() - 1) ^= 1;
  CHECK(!verifying.VerifyDigest(tamperedDigest, digestSig), "VerifyDigest should reject a tampered digest");

  CHECK(Throws<dstu::ArgumentError>([&] { key.SignDigest(std::vector<std::uint8_t>{1, 2, 3}); }),
        "SignDigest should reject a wrong-length digest");
  CHECK(Throws<dstu::ArgumentError>([&] { verifying.VerifyDigest(std::vector<std::uint8_t>{1, 2, 3}, sig); }),
        "VerifyDigest should reject a wrong-length digest");
}

void TestStream() {
  auto key = dstu::StreamCipherKey::Generate();
  const std::string plaintext = "message";
  auto sealed = key.Encrypt(ToBytes(plaintext));
  auto opened = key.Decrypt(sealed);
  CHECK(opened == ToBytes(plaintext), "decrypted plaintext should match the original");

  // contrast with secretbox: tampering does NOT error, it silently changes the plaintext.
  auto tampered = FlipLastByte(sealed);
  CHECK(!Throws<dstu::CryptoError>([&] { key.Decrypt(tampered); }),
        "stream decrypt never fails on tampered input - no tag to check");
  CHECK(key.Decrypt(tampered) != ToBytes(plaintext), "tampered decryption should produce different plaintext");

  CHECK(Throws<dstu::CryptoError>([&] { key.Decrypt(std::vector<std::uint8_t>{1, 2, 3}); }),
        "stream decrypt should reject input shorter than the IV");
}

// T-219: concurrency contract for this binding's own wrapper types, decided and recorded rather
// than assumed.
//  - Read-only key types are safe to share across threads: dstu::VerifyingKey257/SigningKey257 wrap an
//    immutable native key behind a std::unique_ptr with a custom deleter; every operation on them
//    (Verify/Sign, both `const`) only reads that key - no caller-visible mutable state exists to
//    race on. Verified below by calling the SAME key concurrently from many std::threads.
//  - Stateful streaming types are NOT safe to share across threads: dstu::SecretStreamEncryptor/
//    SecretStreamDecryptor hold a native push/pull state that advances (nonce/counter) with every
//    call, with no lock anywhere in this wrapper (and are non-movable/non-copyable, so sharing one
//    across threads would require an explicit raw pointer + external synchronization this binding
//    doesn't provide). The supported concurrency model is one stream per thread. Verified below:
//    many threads, each driving its own encryptor/decryptor pair concurrently, all round-trip
//    correctly - deliberately not tested by racing a single shared instance, since that would just
//    induce undefined behavior on the native side rather than test a contract.
void TestThreadSafety() {
  {
    auto signingKey = dstu::SigningKey257::Generate();
    auto verifyingKey = signingKey.VerifyingKey();
    const std::string message = "shared-key concurrent verify";
    auto sig = signingKey.Sign(ToBytes(message));

    constexpr int kThreads = 16;
    constexpr int kPerThread = 200;
    std::atomic<int> failures_seen{0};
    std::vector<std::thread> threads;
    threads.reserve(kThreads);
    for (int t = 0; t < kThreads; t++) {
      threads.emplace_back([&] {
        for (int i = 0; i < kPerThread; i++) {
          if (!verifyingKey.Verify(ToBytes(message), sig)) {
            failures_seen++;
          }
        }
      });
    }
    for (auto &th : threads) {
      th.join();
    }
    CHECK(failures_seen == 0, "concurrent Verify on a shared VerifyingKey should never fail on a valid signature");
  }

  {
    auto signingKey = dstu::SigningKey257::Generate();
    auto verifyingKey = signingKey.VerifyingKey();
    const std::string message = "shared-key concurrent sign";

    constexpr int kThreads = 16;
    constexpr int kPerThread = 50;
    std::atomic<int> failures_seen{0};
    std::vector<std::thread> threads;
    threads.reserve(kThreads);
    for (int t = 0; t < kThreads; t++) {
      threads.emplace_back([&] {
        for (int i = 0; i < kPerThread; i++) {
          auto sig = signingKey.Sign(ToBytes(message));
          if (!verifyingKey.Verify(ToBytes(message), sig)) {
            failures_seen++;
          }
        }
      });
    }
    for (auto &th : threads) {
      th.join();
    }
    CHECK(failures_seen == 0, "concurrent Sign+Verify on a shared SigningKey/VerifyingKey should always agree");
  }

  {
    constexpr int kThreads = 8;
    constexpr int kChunksPerThread = 20;
    std::atomic<int> failures_seen{0};
    std::vector<std::thread> threads;
    threads.reserve(kThreads);
    for (int t = 0; t < kThreads; t++) {
      threads.emplace_back([&, t] {
        auto key = dstu::SecretstreamKey::Generate();
        std::vector<std::vector<std::uint8_t>> chunks;
        std::vector<std::uint8_t> expected;
        for (int i = 0; i < kChunksPerThread; i++) {
          std::ostringstream label;
          label << "thread " << t << " chunk " << i;
          auto chunk = ToBytes(label.str());
          expected.insert(expected.end(), chunk.begin(), chunk.end());
          chunks.push_back(std::move(chunk));
        }

        std::ostringstream out;
        {
          dstu::SecretStreamEncryptor enc(out, key);
          for (auto &chunk : chunks) {
            enc.Write(chunk);
          }
          enc.Finish();
        }

        std::istringstream in(out.str());
        dstu::SecretStreamDecryptor dec(in, key);
        auto decrypted = dec.ReadAll();
        if (decrypted != expected) {
          failures_seen++;
        }
      });
    }
    for (auto &th : threads) {
      th.join();
    }
    CHECK(failures_seen == 0, "independent secretstream loops on separate threads should each round-trip correctly");
  }
}

void TestPwhash() {
  const std::string password = "correct horse battery staple";
  auto hash = dstu::HashPassword(ToBytes(password), dstu::PwhashStrength::kInteractive);
  CHECK(dstu::VerifyPassword(ToBytes(password), hash), "VerifyPassword should accept the correct password");

  const std::string wrong = "wrong guess";
  CHECK(!dstu::VerifyPassword(ToBytes(wrong), hash), "VerifyPassword should reject the wrong password");
  CHECK(!dstu::VerifyPassword(ToBytes(password), "not a real phc string"),
        "VerifyPassword should reject a malformed hash string, not crash");

  // T-240: PwhashStrength has a fixed underlying type, so 7 is a legal value that reaches the C ABI.
  CHECK(Throws<dstu::ArgumentError>(
            // The out-of-range value is the point of the test.
            // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange)
            [] { dstu::HashPassword(ToBytes("anything"), static_cast<dstu::PwhashStrength>(7)); }),
        "an out-of-range strength should throw ArgumentError");
}

// T-272/D-222: a crafted hash string returns false instead of aborting the process. The file has
// one field per line, so the per-line JsonField lookup applies here too.
void TestPwhashSharedVerifyVectors() {
  std::ifstream file(DSTU_PWHASH_VERIFY_VECTORS);
  CHECK(file.good(), "the shared pwhash verify vectors should be readable");
  int cases = 0;
  std::string name;
  std::string password;
  std::string hash;
  for (std::string line; std::getline(file, line);) {
    if (line.find("\"name\":") != std::string::npos) {
      name = JsonField(line, "name");
    } else if (line.find("\"password\":") != std::string::npos) {
      password = JsonField(line, "password");
    } else if (line.find("\"hash\":") != std::string::npos) {
      hash = JsonField(line, "hash");
    } else if (line.find("\"expect\":") != std::string::npos) {
      cases++;
      const bool accept = JsonField(line, "expect") == "accept";
      CHECK(dstu::VerifyPassword(ToBytes(password), hash) == accept, name.c_str());
      CHECK(!dstu::VerifyPassword(ToBytes(password + "x"), hash), name.c_str());
    }
  }
  CHECK(cases == 22, "the shared pwhash verify file should hold 22 cases");
}

// ---- T-269: streaming crypto_box/crypto_box384/crypto_box512, passphrase files, DeriveKey ----
// Shared vectors: box/v3.json and legacy_v2.json (the 0.4-0.6 format must be an unsupported
// version, not "too short" - the T-265 mislabel), pwhash/passphrase_file.json (written by the
// released 0.6.0 uacrypt; only the Argon2 cases run Argon2, 256 MiB, t=3) and
// pwhash/derive_key.json (libsodium's crypto_pwhash, the one oracle). Plaintext of a valid case is
// (i*31+7) mod 256.

std::string ReadText(const char *path) {
  std::ifstream file(path);
  std::stringstream all;
  all << file.rdbuf();
  return all.str();
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
long JsonNumber(const std::string &text, const std::string &key) {
  const std::string pattern = "\"" + key + "\": ";
  const std::size_t start = text.find(pattern);
  if (start == std::string::npos) {
    return -1;
  }
  return std::strtol(text.c_str() + start + pattern.size(), nullptr, 10);
}

std::vector<std::uint8_t> Pattern(std::size_t n) {
  std::vector<std::uint8_t> out(n);
  for (std::size_t i = 0; i < n; i++) {
    out[i] = static_cast<std::uint8_t>((i * 31 + 7) % 256);
  }
  return out;
}

/// One curve's operations behind a common shape, so each check runs on every size.
template <class Secret, class Public>
struct BoxCurve {
  Secret secret;

  std::vector<std::uint8_t> OneShotOpen(const std::vector<std::uint8_t> &sealedMessage) const {
    return secret.Open(sealedMessage);
  }

  std::vector<std::uint8_t> StreamOpen(const std::vector<std::uint8_t> &sealedMessage) const {
    std::istringstream source(std::string(sealedMessage.begin(), sealedMessage.end()));
    if constexpr (std::is_same_v<Secret, dstu::BoxSecretKey>) {
      auto dec = dstu::SecretStreamDecryptor::ForBox(source, secret);
      return dec.ReadAll();
    } else if constexpr (std::is_same_v<Secret, dstu::Box384SecretKey>) {
      auto dec = dstu::SecretStreamDecryptor::ForBox384(source, secret);
      return dec.ReadAll();
    } else {
      auto dec = dstu::SecretStreamDecryptor::ForBox512(source, secret);
      return dec.ReadAll();
    }
  }

  std::string StreamSealPartial(const std::vector<std::uint8_t> &message, bool finish) const {
    std::ostringstream sink;
    const Public pk = secret.PublicKey();
    auto run = [&](dstu::SecretStreamEncryptor &enc) {
      const std::size_t first = std::min<std::size_t>(7, message.size());
      enc.Write(dstu::ByteView(message.data(), first));
      enc.Write(dstu::ByteView(message.data() + first, message.size() - first));
      if (finish) {
        enc.Finish();
      }
    };
    if constexpr (std::is_same_v<Secret, dstu::BoxSecretKey>) {
      auto enc = dstu::SecretStreamEncryptor::ForBox(sink, pk);
      run(enc);
    } else if constexpr (std::is_same_v<Secret, dstu::Box384SecretKey>) {
      auto enc = dstu::SecretStreamEncryptor::ForBox384(sink, pk);
      run(enc);
    } else {
      auto enc = dstu::SecretStreamEncryptor::ForBox512(sink, pk);
      run(enc);
    }
    return sink.str();
  }

  std::vector<std::uint8_t> StreamSeal(const std::vector<std::uint8_t> &message) const {
    const std::string s = StreamSealPartial(message, true);
    return std::vector<std::uint8_t>(s.begin(), s.end());
  }
};

template <class Curve>
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
void CheckBoxStream(const Curve &curve, const Curve &other, const char *label) {
  for (std::size_t size : {0u, 1u, 8192u, 8193u, 3u * 8192u + 5u}) {
    const auto message = Pattern(size);
    const auto sealedMessage = curve.StreamSeal(message);
    CHECK(curve.StreamOpen(sealedMessage) == message, label);
    CHECK(curve.OneShotOpen(sealedMessage) == message, label);
  }
  const auto sealedMessage = curve.StreamSeal(Pattern(100));
  CHECK(Throws<dstu::CryptoError>([&] { other.StreamOpen(sealedMessage); }), "a wrong key should be refused");
  for (std::size_t index : {std::size_t{1}, sealedMessage.size() / 2, sealedMessage.size() - 1}) {
    auto bad = sealedMessage;
    bad[index] ^= 1;
    CHECK(Throws<dstu::CryptoError>([&] { curve.StreamOpen(bad); }), "a flipped byte should be refused");
  }
  auto trailing = sealedMessage;
  trailing.push_back(0);
  CHECK(Throws<dstu::CryptoError>([&] { curve.StreamOpen(trailing); }), "trailing data should be refused");
  for (std::size_t cut : {std::size_t{0}, std::size_t{1}, std::size_t{50}}) {
    std::string message;
    try {
      curve.StreamOpen(std::vector<std::uint8_t>(sealedMessage.begin(), sealedMessage.begin() + cut));
    } catch (const dstu::CryptoError &e) {
      message = e.what();
    }
    CHECK(message.find("too short") != std::string::npos, "a cut prefix should be too short");
  }
  const std::string unfinished = curve.StreamSealPartial(Pattern(std::size_t{3} * 8192), false);
  CHECK(Throws<dstu::CryptoError>([&] { curve.StreamOpen(std::vector<std::uint8_t>(unfinished.begin(), unfinished.end())); }),
        "an encryptor destroyed without Finish() should leave no Final record");
}

// What a refused v3 case must say: one-shot, then streaming.
std::pair<std::string, std::string> V3Reasons(const std::string &name) {
  if (name == "tampered_auth_tag") {
    return {"authentication failed", "authentication failed"};
  }
  if (name == "cut_last_byte") {
    return {"shorter than the minimum", "truncated"};
  }
  if (name == "trailing_byte") {
    return {"authentication failed", "trailing data"};
  }
  if (name == "unknown_version") {
    return {"version", "version"};
  }
  return {"no reason listed for this case", "no reason listed for this case"};
}

// The message of the CryptoError that `call` throws, or "" when it throws none.
template <class Call> std::string CryptoMessage(Call call) {
  try {
    call();
  } catch (const dstu::CryptoError &e) {
    return e.what();
  }
  return "";
}

template <class Curve>
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
void CheckBoxVectors(const Curve &curve, long bits, const std::string &v3, const std::string &legacy) {
  int seen = 0;
  std::istringstream lines(v3);
  for (std::string line; std::getline(lines, line);) {
    if (line.find("\"curve\": " + std::to_string(bits)) == std::string::npos) {
      continue;
    }
    const auto sealedMessage = FromHex(JsonField(line, "sealed_hex"));
    const std::string name = JsonField(line, "name");
    if (JsonField(line, "expect") == "ok") {
      const auto expected = Pattern(static_cast<std::size_t>(JsonNumber(line, "plaintext_len")));
      CHECK(curve.OneShotOpen(sealedMessage) == expected, name.c_str());
      CHECK(curve.StreamOpen(sealedMessage) == expected, name.c_str());
    } else {
      const auto reasons = V3Reasons(name);
      const auto oneShot = CryptoMessage([&] { curve.OneShotOpen(sealedMessage); });
      const auto streaming = CryptoMessage([&] { curve.StreamOpen(sealedMessage); });
      CHECK(oneShot.find(reasons.first) != std::string::npos, std::string(name).append(", one-shot: ").append(oneShot).c_str());
      CHECK(streaming.find(reasons.second) != std::string::npos, std::string(name).append(", streaming: ").append(streaming).c_str());
    }
    seen++;
  }
  CHECK(seen > 0, "the v3 vectors should hold cases for this curve");
  int legacySeen = 0;
  std::istringstream legacyLines(legacy);
  for (std::string line; std::getline(legacyLines, line);) {
    if (line.find("\"curve\": " + std::to_string(bits)) == std::string::npos) {
      continue;
    }
    const auto sealedMessage = FromHex(JsonField(line, "sealed_hex"));
    for (int streaming = 0; streaming < 2; streaming++) {
      std::string message;
      try {
        if (streaming == 0) {
          curve.OneShotOpen(sealedMessage);
        } else {
          curve.StreamOpen(sealedMessage);
        }
      } catch (const dstu::CryptoError &e) {
        message = e.what();
      }
      CHECK(message.find("version") != std::string::npos, "a 0.4-0.6 blob should be an unsupported version");
    }
    legacySeen++;
  }
  // 0.4-0.6 had no l(p)=384.
  CHECK((legacySeen > 0) == (bits != 384), "the legacy vectors should hold cases for 256 and 512");
}

void TestBoxStream() {
  const std::string v3 = ReadText(DSTU_BOX_V3_VECTORS);
  const std::string legacy = ReadText(DSTU_BOX_LEGACY_VECTORS);
  CHECK(!v3.empty() && !legacy.empty(), "the box vectors should be readable");
  using Curve256 = BoxCurve<dstu::BoxSecretKey, dstu::BoxPublicKey>;
  using Curve384 = BoxCurve<dstu::Box384SecretKey, dstu::Box384PublicKey>;
  using Curve512 = BoxCurve<dstu::Box512SecretKey, dstu::Box512PublicKey>;
  CheckBoxVectors(Curve256{dstu::BoxSecretKey::FromBytes(FromHex(JsonField(v3, "box256_secret_key_hex")))}, 256, v3,
                  legacy);
  CheckBoxVectors(Curve384{dstu::Box384SecretKey::FromBytes(FromHex(JsonField(v3, "box384_secret_key_hex")))}, 384,
                  v3, legacy);
  CheckBoxVectors(Curve512{dstu::Box512SecretKey::FromBytes(FromHex(JsonField(v3, "box512_secret_key_hex")))}, 512,
                  v3, legacy);
  CheckBoxStream(Curve256{dstu::BoxSecretKey::Generate()}, Curve256{dstu::BoxSecretKey::Generate()}, "box256 stream");
  CheckBoxStream(Curve384{dstu::Box384SecretKey::Generate()}, Curve384{dstu::Box384SecretKey::Generate()},
                 "box384 stream");
  // 0.4-0.6 had no l(p)=384 (T-297): a version-2 byte in front of a long enough blob stands in.
  {
    const Curve384 curve{dstu::Box384SecretKey::Generate()};
    std::vector<std::uint8_t> v2(dstu::kBox384OpenMinOverhead + 10, 0);
    v2[0] = 2;
    for (int streaming = 0; streaming < 2; streaming++) {
      std::string message;
      try {
        if (streaming == 0) {
          curve.OneShotOpen(v2);
        } else {
          curve.StreamOpen(v2);
        }
      } catch (const dstu::CryptoError &e) {
        message = e.what();
      }
      CHECK(message.find("version") != std::string::npos, "a version-2 blob should be an unsupported version at 384");
    }
  }
  CheckBoxStream(Curve512{dstu::Box512SecretKey::Generate()}, Curve512{dstu::Box512SecretKey::Generate()},
                 "box512 stream");
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
std::vector<std::uint8_t> OpenPassphraseFile(const std::vector<std::uint8_t> &passphrase,
                                             const std::vector<std::uint8_t> &data) {
  std::istringstream source(std::string(data.begin(), data.end()));
  auto dec = dstu::SecretStreamDecryptor::ForPassphrase(source, passphrase);
  return dec.ReadAll();
}

// The shared cases (test_api_spec.cpp) cover the rest; a NUL is this binding's own trap, because the C
// side stops reading the kind there.
void TestKeyLineKindWithNul() {
  const std::string kind("symmetric\0x", 11);
  const std::vector<std::uint8_t> key(32);
  CHECK(Throws<dstu::ArgumentError>([&] { dstu::EncodeKeyLine(kind, key); }), "a kind with a NUL should be refused");
  CHECK(Throws<dstu::ArgumentError>([&] { dstu::DecodeKeyLine(kind, key); }), "a kind with a NUL should be refused");
}

void TestPassphraseFile() {
  const std::string text = ReadText(DSTU_PASSPHRASE_FILE_VECTORS);
  CHECK(!text.empty(), "the passphrase-file vectors should be readable");
  int header = 0;
  int argon2 = 0;
  std::istringstream lines(text);
  for (std::string line; std::getline(lines, line);) {
    if (line.find("{\"name\"") == std::string::npos) {
      continue;
    }
    const std::string name = JsonField(line, "name");
    const std::string expect = JsonField(line, "expect");
    const auto passphrase = FromHex(JsonField(line, "passphrase_hex"));
    const auto sealedFile = FromHex(JsonField(line, "sealed_hex"));
    std::string message;
    std::vector<std::uint8_t> plaintext;
    try {
      plaintext = OpenPassphraseFile(passphrase, sealedFile);
    } catch (const dstu::CryptoError &e) {
      message = e.what();
    }
    if (line.find("\"argon2\": false") != std::string::npos) {
      header++;
      // The C ABI reports statuses, not the core's messages: these are this binding's.
      const char *wanted = expect == "unsupported_params" ? "Argon2 parameters"
                           : expect == "truncated"         ? "too short"
                                                           : "unsupported format version";
      CHECK(message.find(wanted) != std::string::npos, name.c_str());
    } else if (expect == "ok") {
      argon2++;
      CHECK(message.empty() && plaintext == Pattern(static_cast<std::size_t>(JsonNumber(line, "plaintext_len"))),
            name.c_str());
    } else {
      argon2++;
      CHECK(!message.empty(), name.c_str());
    }
  }
  CHECK(header == 6 && argon2 == 4, "the passphrase-file vectors should hold 6 header and 4 Argon2 cases");
  std::ostringstream sink;
  CHECK(Throws<dstu::ArgumentError>([&] { dstu::SecretStreamEncryptor::ForPassphrase(sink, dstu::ByteView()); }),
        "an empty passphrase should be refused when writing");
  CHECK(Throws<dstu::ArgumentError>([&] { OpenPassphraseFile({}, Pattern(40)); }),
        "an empty passphrase should be refused when reading");
}

void TestClassicalSecurityBits() {
  const std::string text = ReadText(DSTU_CLASSICAL_SECURITY_BITS_VECTOR);
  CHECK(JsonNumber(text, "sign") == dstu::kSignClassicalSecurityBits, "sign bits should match the shared vector");
  CHECK(JsonNumber(text, "sign257") == dstu::kSign257ClassicalSecurityBits, "sign257 bits should match the shared vector");
  CHECK(JsonNumber(text, "sign431") == dstu::kSign431ClassicalSecurityBits, "sign431 bits should match the shared vector");
  CHECK(JsonNumber(text, "box") == dstu::kBoxClassicalSecurityBits, "box bits should match the shared vector");
  CHECK(JsonNumber(text, "box384") == dstu::kBox384ClassicalSecurityBits, "box384 bits should match the shared vector");
  CHECK(JsonNumber(text, "box512") == dstu::kBox512ClassicalSecurityBits, "box512 bits should match the shared vector");
  CHECK(dstu::kSignClassicalSecurityBits < 128 && dstu::kSign257ClassicalSecurityBits >= 128,
        "an application's >= 128 minimum should reject m=163 and accept m=257");
  CHECK(dstu::kSign431ClassicalSecurityBits >= 192, "m=431 should meet a 192-bit minimum");
}

void TestDeriveKey() {
  const std::string text = ReadText(DSTU_DERIVE_KEY_VECTORS);
  int cases = 0;
  std::size_t pos = 0;
  while ((pos = text.find("\"password_hex\"", pos)) != std::string::npos) {
    const std::string block = text.substr(pos, text.find('}', pos) - pos);
    const auto key = dstu::DeriveKey(FromHex(JsonField(block, "password_hex")), FromHex(JsonField(block, "salt_hex")),
                                     dstu::PwhashStrength::kModerate);
    CHECK(key == FromHex(JsonField(block, "key_hex")), "DeriveKey should equal libsodium's crypto_pwhash");
    cases++;
    pos += 1;
  }
  CHECK(cases == 3, "derive_key.json should hold 3 cases");
  CHECK(Throws<dstu::ArgumentError>([] { dstu::DeriveKey(ToBytes("pw"), Pattern(15), dstu::PwhashStrength::kModerate); }),
        "a 15-byte salt should be refused");
}

// A moved-from key must refuse every use, never return its zeroed buffer as a key or signature. The
// use after the move is the point of these tests.
// NOLINTBEGIN(bugprone-use-after-move,clang-analyzer-cplusplus.Move)
template <typename Key, typename... Uses>
void CheckMovedFrom(Key key, const char *what, Uses... uses) {
  const Key taken = std::move(key);
  const bool allRefused = (Throws<dstu::ArgumentError>([&] { uses(key); }) && ...);
  CHECK(allRefused, what);
}

// Tests the deprecated m=163 API on purpose (T-334).
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996)
#else
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
template <typename Signing>
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
void CheckMovedFromSigning(std::size_t digestLen, std::size_t signatureLen, const char *what) {
  const std::vector<std::uint8_t> message(32);
  const std::vector<std::uint8_t> digest(digestLen);
  const std::vector<std::uint8_t> signature(signatureLen);
  auto verifying = Signing::Generate().VerifyingKey();
  CheckMovedFrom(
      Signing::Generate(), what, [](auto &k) { k.Bytes(); }, [](auto &k) { k.VerifyingKey(); },
      [&](auto &k) { k.Sign(message); }, [&](auto &k) { k.SignDigest(digest); });
  CheckMovedFrom(
      std::move(verifying), what, [](auto &k) { k.Bytes(); }, [&](auto &k) { k.Verify(message, signature); },
      [&](auto &k) { k.VerifyDigest(digest, signature); });
}

void TestMovedFromSign163IsRefused() {
  CheckMovedFromSigning<dstu::SigningKey>(dstu::kSignDigestBytes, dstu::kSignSignatureBytes, "moved-from sign keys");
}
#if defined(_MSC_VER)
#pragma warning(pop)
#else
#pragma GCC diagnostic pop
#endif

template <typename Secret>
void CheckMovedFromBox(const char *what) {
  const std::vector<std::uint8_t> bytes(400);
  auto recipient = Secret::Generate().PublicKey();
  CheckMovedFrom(
      Secret::Generate(), what, [](auto &k) { k.Bytes(); }, [](auto &k) { k.PublicKey(); },
      [&](auto &k) { k.Open(bytes); });
  CheckMovedFrom(
      std::move(recipient), what, [](auto &k) { k.Bytes(); }, [&](auto &k) { k.Seal(bytes); });
}

template <typename Hasher>
void CheckMovedFromHasher(const char *what) {
  const std::vector<std::uint8_t> bytes(32);
  CheckMovedFrom(
      Hasher(), what, [&](auto &h) { h.Update(bytes); }, [](auto &h) { h.Finalize(); });
}

void TestMovedFromHandlesAreRefused() {
  const std::vector<std::uint8_t> bytes(400);
  const std::vector<std::uint8_t> context(dstu::kKdfContextBytes);
  const std::vector<std::uint8_t> tag(dstu::kAuthTagBytes);
  CheckMovedFrom(
      dstu::AuthKey::Generate(), "moved-from AuthKey", [](auto &k) { k.Bytes(); },
      [&](auto &k) { k.Compute(bytes); }, [&](auto &k) { k.Verify(bytes, tag); });
  CheckMovedFrom(
      dstu::KdfMasterKey::Generate(), "moved-from KdfMasterKey", [](auto &k) { k.Bytes(); },
      [&](auto &k) { k.DeriveSubkey(1, context); });
  CheckMovedFrom(
      dstu::SecretboxKey::Generate(), "moved-from SecretboxKey", [](auto &k) { k.Bytes(); },
      [&](auto &k) { k.Seal(bytes); }, [&](auto &k) { k.Open(bytes); });
  CheckMovedFrom(
      dstu::StreamCipherKey::Generate(), "moved-from StreamCipherKey", [](auto &k) { k.Bytes(); },
      [&](auto &k) { k.Encrypt(bytes); }, [&](auto &k) { k.Decrypt(bytes); });
  CheckMovedFrom(
      dstu::SecretstreamKey::Generate(), "moved-from SecretstreamKey", [](auto &k) { k.Bytes(); },
      [](auto &k) { dstu::SecretStreamPushState state(k); });
  auto streamKey = dstu::SecretstreamKey::Generate();
  const std::vector<std::uint8_t> authTag(dstu::kSecretstreamTagBytes);
  dstu::SecretStreamPushState push(streamKey);
  dstu::SecretStreamPullState pull(streamKey, push.Header());
  CheckMovedFrom(
      std::move(push), "moved-from SecretStreamPushState", [](auto &p) { p.IsFinalized(); },
      [&](auto &p) { p.Push(dstu::SecretstreamTag::kMessage, bytes); });
  CheckMovedFrom(
      std::move(pull), "moved-from SecretStreamPullState", [](auto &p) { p.IsFinalized(); },
      [&](auto &p) { p.Pull(dstu::SecretstreamTag::kMessage, bytes, authTag); });
  CheckMovedFromBox<dstu::BoxSecretKey>("moved-from box keys");
  CheckMovedFromBox<dstu::Box384SecretKey>("moved-from box384 keys");
  CheckMovedFromBox<dstu::Box512SecretKey>("moved-from box512 keys");
  CheckMovedFromSigning<dstu::SigningKey257>(dstu::kSign257DigestBytes, dstu::kSign257SignatureBytes,
                                             "moved-from sign257 keys");
  CheckMovedFromSigning<dstu::SigningKey431>(dstu::kSign431DigestBytes, dstu::kSign431SignatureBytes,
                                             "moved-from sign431 keys");
  CheckMovedFromHasher<dstu::Kupyna256Hasher>("moved-from Kupyna256Hasher");
  CheckMovedFromHasher<dstu::Kupyna384Hasher>("moved-from Kupyna384Hasher");
  CheckMovedFromHasher<dstu::Kupyna512Hasher>("moved-from Kupyna512Hasher");
}
// NOLINTEND(bugprone-use-after-move,clang-analyzer-cplusplus.Move)

#ifdef DSTU_UACRYPT_EXE
void TestPassphraseFileUacryptInterop() {
  namespace fs = std::filesystem;
  fs::path dir = fs::temp_directory_path() / "dstu_cpp_passphrase_interop";
  std::error_code stale;
  fs::remove_all(dir, stale);
  fs::create_directories(dir);
  const auto message = Pattern(8192 + 9);
  const std::vector<std::uint8_t> passphrase = ToBytes("shared passphrase, C++ side");
  const fs::path pw = dir / "pw.txt";
  {
    std::ofstream f(pw, std::ios::binary);
    f.write(reinterpret_cast<const char *>(passphrase.data()), static_cast<std::streamsize>(passphrase.size()));
  }
  const fs::path ours = dir / "ours.uac";
  {
    std::ofstream out(ours, std::ios::binary);
    auto enc = dstu::SecretStreamEncryptor::ForPassphrase(out, passphrase);
    enc.Write(message);
    enc.Finish();
  }
  const fs::path back = dir / "ours.back";
  const std::string decrypt = "\"" DSTU_UACRYPT_EXE "\" decrypt --passphrase-file \"" + pw.string() + "\" --in \"" +
                              ours.string() + "\" --out \"" + back.string() + "\"";
  CHECK(RunCommand(decrypt) == 0, "uacrypt decrypt should open a C++ passphrase file");
  {
    std::ifstream in(back, std::ios::binary);
    const std::vector<std::uint8_t> got((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    CHECK(got == message, "uacrypt decrypt should give back the C++ plaintext");
  }
  const fs::path plain = dir / "plain.bin";
  {
    std::ofstream f(plain, std::ios::binary);
    f.write(reinterpret_cast<const char *>(message.data()), static_cast<std::streamsize>(message.size()));
  }
  const fs::path theirs = dir / "theirs.uac";
  const std::string encrypt = "\"" DSTU_UACRYPT_EXE "\" encrypt --passphrase-file \"" + pw.string() + "\" --in \"" +
                              plain.string() + "\" --out \"" + theirs.string() + "\"";
  CHECK(RunCommand(encrypt) == 0, "uacrypt encrypt --passphrase-file should succeed");
  {
    std::ifstream in(theirs, std::ios::binary);
    auto dec = dstu::SecretStreamDecryptor::ForPassphrase(in, passphrase);
    CHECK(dec.ReadAll() == message, "a uacrypt passphrase file should open here");
  }
  fs::remove_all(dir, stale);
}
#endif

}  // namespace

// bugprone-exception-escape flags std::cout/cerr use reachable from main (ostream::operator<<'s
// own theoretical ios_base::failure), unrelated to the dstu::DstuException catch below - same
// false-positive shape as every example's own main(), see bindings/cpp/examples/box.cpp's comment.
// NOLINTNEXTLINE(bugprone-exception-escape)
int main() {
  try {
    TestSelfTest();
    TestRandombytesAndMemzero();
    TestMovedFromHandlesAreRefused();
    TestMovedFromSign163IsRefused();
    TestAuth();
    TestKdf();
    TestGenerichashOfficialVector();
    TestGenerichash();
    TestSecretbox();
    TestBox();
    TestBox512();
    TestBox384();
    TestSecretstream();
    TestSecretstreamPushPullRoundTrip();
    TestSecretstreamCodecWritesTheStreamFileFormat();
    TestSecretstreamCodecFeedAfterFinish();
    TestSecretstreamOversizedDeclaredChunkLength();
    TestSecretstreamSharedVectors();
    TestSecretstreamWritesAndTrailingFinal();
    TestSecretstreamReadError();
    TestMemoryLeak();
    TestEveryHandleIsFreed();
#ifdef DSTU_UACRYPT_EXE
    TestUacryptInterop();
#endif
    TestSign();
    TestSign257();
    TestSign431();
    TestStream();
    TestThreadSafety();
    TestPwhash();
    TestPwhashSharedVerifyVectors();
    TestBoxStream();
    TestKeyLineKindWithNul();
  TestPassphraseFile();
    TestDeriveKey();
    TestClassicalSecurityBits();
#ifdef DSTU_UACRYPT_EXE
    TestPassphraseFileUacryptInterop();
#endif
  } catch (const dstu::DstuException &e) {
    std::fprintf(stderr, "uncaught dstu::DstuException: %s\n", e.what());
    return 1;
  }

  if (failures == 0) {
    std::printf("all dstu-core C++ binding tests passed\n");
    return 0;
  }
  std::fprintf(stderr, "%d dstu-core C++ binding test(s) failed\n", failures);
  return 1;
}
