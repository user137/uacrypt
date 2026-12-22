// T-335/D-276: this binding against the shared API spec (crates/dstu-core/tests/vectors/api/):
// every operation and constant exists under its spec name, and every behavior case gives the
// spec's outcome and error category (docs/api-spec.md). Keys are objects here, so each operation
// a case uses is one entry of Ops(), taking and returning raw bytes. Mirrors bindings/python/tests/test_api_spec.py. C++17 has no JSON in its standard library
// and this binding takes no test dependency (D-158 point 4), hence the small reader below.

#include "dstu/dstu.hpp"

#include <cstdint>
#include <cstdio>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace {

int failures = 0;

/// Reports one failed check; the message is its parts joined.
template <typename... Parts>
void Fail(const Parts &...parts) {
  std::string message;
  (message.append(parts), ...);
  std::fprintf(stderr, "FAIL %s\n", message.c_str());
  failures++;
}

// ---- a JSON reader for the two spec files ----

struct Json {
  enum class Kind : std::uint8_t { kNull, kBool, kNumber, kString, kArray, kObject };
  Kind kind = Kind::kNull;
  bool boolean = false;
  long long number = 0;
  std::string string;
  std::vector<Json> items;
  std::vector<std::string> keys;  // parallel to items for an object

  const Json *Find(const std::string &key) const {
    for (std::size_t i = 0; i < keys.size(); i++) {
      if (keys[i] == key) {
        return &items[i];
      }
    }
    return nullptr;
  }
  const Json &At(const std::string &key) const {
    const Json *found = Find(key);
    if (found == nullptr) {
      throw std::runtime_error("no key " + key);
    }
    return *found;
  }
};

class JsonReader {
 public:
  explicit JsonReader(std::string text) : text_(std::move(text)) {}

  Json Document() {
    Json value = Value(0);
    SkipSpace();
    if (pos_ != text_.size()) {
      throw std::runtime_error("trailing data in JSON");
    }
    return value;
  }

 private:
  // The spec files nest about five levels; the limit only turns a malformed file into an error.
  static constexpr int kMaxDepth = 32;

  void SkipSpace() {
    while (pos_ < text_.size() && (text_[pos_] == ' ' || text_[pos_] == '\n' || text_[pos_] == '\r' ||
                                   text_[pos_] == '\t')) {
      pos_++;
    }
  }

  char Next() {
    if (pos_ >= text_.size()) {
      throw std::runtime_error("unexpected end of JSON");
    }
    return text_[pos_++];
  }

  void Expect(char c) {
    if (Next() != c) {
      throw std::runtime_error(std::string("expected ") + c + " in JSON");
    }
  }

  static void AppendUtf8(std::string &out, unsigned long cp) {
    if (cp < 0x80) {
      out += static_cast<char>(cp);
    } else if (cp < 0x800) {
      out += static_cast<char>(0xC0 | (cp >> 6));
      out += static_cast<char>(0x80 | (cp & 0x3F));
    } else if (cp < 0x10000) {
      out += static_cast<char>(0xE0 | (cp >> 12));
      out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
      out += static_cast<char>(0x80 | (cp & 0x3F));
    } else {
      out += static_cast<char>(0xF0 | (cp >> 18));
      out += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
      out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
      out += static_cast<char>(0x80 | (cp & 0x3F));
    }
  }

  unsigned long Hex4() {
    if (pos_ + 4 > text_.size()) {
      throw std::runtime_error("short \\u escape in JSON");
    }
    const unsigned long value = std::stoul(text_.substr(pos_, 4), nullptr, 16);
    pos_ += 4;
    return value;
  }

  std::string String() {
    Expect('"');
    std::string out;
    for (char c = Next(); c != '"'; c = Next()) {
      if (c != '\\') {
        out += c;
        continue;
      }
      const char e = Next();
      switch (e) {
        case '"':
        case '\\':
        case '/':
          out += e;
          break;
        case 'n':
          out += '\n';
          break;
        case 't':
          out += '\t';
          break;
        case 'r':
          out += '\r';
          break;
        case 'b':
          out += '\b';
          break;
        case 'f':
          out += '\f';
          break;
        case 'u': {
          unsigned long cp = Hex4();
          if (cp >= 0xD800 && cp < 0xDC00) {
            Expect('\\');
            Expect('u');
            cp = 0x10000 + ((cp - 0xD800) << 10) + (Hex4() - 0xDC00);
          }
          AppendUtf8(out, cp);
          break;
        }
        default:
          throw std::runtime_error("bad escape in JSON");
      }
    }
    return out;
  }

  Json Value(int depth) {
    if (depth > kMaxDepth) {
      throw std::runtime_error("JSON nested too deeply");
    }
    SkipSpace();
    Json value;
    if (pos_ >= text_.size()) {
      throw std::runtime_error("unexpected end of JSON");
    }
    const char c = text_[pos_];
    if (c == '{') {
      value.kind = Json::Kind::kObject;
      pos_++;
      SkipSpace();
      if (text_[pos_] == '}') {
        pos_++;
        return value;
      }
      for (;;) {
        SkipSpace();
        value.keys.push_back(String());
        SkipSpace();
        Expect(':');
        value.items.push_back(Value(depth + 1));
        SkipSpace();
        if (Next() == '}') {
          return value;
        }
      }
    }
    if (c == '[') {
      value.kind = Json::Kind::kArray;
      pos_++;
      SkipSpace();
      if (text_[pos_] == ']') {
        pos_++;
        return value;
      }
      for (;;) {
        value.items.push_back(Value(depth + 1));
        SkipSpace();
        if (Next() == ']') {
          return value;
        }
      }
    }
    if (c == '"') {
      value.kind = Json::Kind::kString;
      value.string = String();
      return value;
    }
    if (text_.compare(pos_, 4, "true") == 0 || text_.compare(pos_, 5, "false") == 0) {
      value.kind = Json::Kind::kBool;
      value.boolean = c == 't';
      pos_ += value.boolean ? 4 : 5;
      return value;
    }
    if (text_.compare(pos_, 4, "null") == 0) {
      pos_ += 4;
      return value;
    }
    std::size_t used = 0;
    value.kind = Json::Kind::kNumber;
    value.number = std::stoll(text_.substr(pos_), &used);
    pos_ += used;
    return value;
  }

  std::string text_;
  std::size_t pos_ = 0;
};

Json LoadSpec(const char *path) {
  std::ifstream file(path, std::ios::binary);
  if (!file) {
    throw std::runtime_error(std::string("cannot open ") + path);
  }
  std::ostringstream text;
  text << file.rdbuf();
  return JsonReader(text.str()).Document();
}

// ---- existence and constants ----

/// Every spec operation, each named so the compiler checks it exists: a member or free function
/// by its address, a constructor by its type. The m=163 key constructors are [[deprecated]] (T-334).
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996)
#else
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
const std::set<std::string> &CompiledNames() {
#define DSTU_FN(name) (static_cast<void>(&dstu::name), std::string(#name))
#define DSTU_TYPE(name) (static_cast<void>(sizeof(dstu::name)), std::string(#name))
  static const std::set<std::string> names = {
      DSTU_FN(AuthKey::Generate), DSTU_FN(AuthKey::Compute), DSTU_FN(AuthKey::Verify),
      DSTU_FN(BoxSecretKey::Generate), DSTU_FN(BoxSecretKey::PublicKey), DSTU_FN(BoxPublicKey::Seal),
      DSTU_FN(BoxSecretKey::Open), DSTU_FN(Box384SecretKey::Generate), DSTU_FN(Box384SecretKey::PublicKey),
      DSTU_FN(Box384PublicKey::Seal), DSTU_FN(Box384SecretKey::Open), DSTU_FN(Box512SecretKey::Generate),
      DSTU_FN(Box512SecretKey::PublicKey), DSTU_FN(Box512PublicKey::Seal), DSTU_FN(Box512SecretKey::Open),
      DSTU_FN(GenericHash256), DSTU_TYPE(Kupyna256Hasher), DSTU_FN(Kupyna256Hasher::Update),
      DSTU_FN(Kupyna256Hasher::Finalize), DSTU_FN(GenericHash384), DSTU_TYPE(Kupyna384Hasher),
      DSTU_FN(Kupyna384Hasher::Update), DSTU_FN(Kupyna384Hasher::Finalize),
      DSTU_FN(GenericHash512), DSTU_TYPE(Kupyna512Hasher),
      DSTU_FN(Kupyna512Hasher::Update), DSTU_FN(Kupyna512Hasher::Finalize), DSTU_FN(KdfMasterKey::Generate),
      DSTU_FN(KdfMasterKey::DeriveSubkey), DSTU_FN(EncodeKeyLine), DSTU_FN(DecodeKeyLine),
      DSTU_FN(HashPassword), DSTU_FN(VerifyPassword), DSTU_FN(DeriveKey),
      DSTU_FN(RandomBytes), DSTU_FN(SecretboxKey::Generate), DSTU_FN(SecretboxKey::Seal),
      DSTU_FN(SecretboxKey::Open), DSTU_FN(SelfTest), DSTU_FN(SigningKey::Generate),
      DSTU_FN(SigningKey::VerifyingKey), DSTU_FN(SigningKey::Sign), DSTU_FN(SigningKey::SignDigest),
      DSTU_FN(VerifyingKey::Verify), DSTU_FN(VerifyingKey::VerifyDigest), DSTU_FN(SigningKey257::Generate),
      DSTU_FN(SigningKey257::VerifyingKey), DSTU_FN(SigningKey257::Sign), DSTU_FN(SigningKey257::SignDigest),
      DSTU_FN(VerifyingKey257::Verify), DSTU_FN(VerifyingKey257::VerifyDigest), DSTU_FN(SigningKey431::Generate),
      DSTU_FN(SigningKey431::VerifyingKey), DSTU_FN(SigningKey431::Sign), DSTU_FN(SigningKey431::SignDigest),
      DSTU_FN(VerifyingKey431::Verify), DSTU_FN(VerifyingKey431::VerifyDigest), DSTU_FN(StreamCipherKey::Generate),
      DSTU_FN(StreamCipherKey::Encrypt), DSTU_FN(StreamCipherKey::Decrypt), DSTU_FN(SecretstreamKey::Generate),
      DSTU_FN(SecretStreamEncryptor::ForBox), DSTU_FN(SecretStreamEncryptor::ForBox384),
      DSTU_FN(SecretStreamEncryptor::ForBox512), DSTU_FN(SecretStreamEncryptor::ForPassphrase),
      DSTU_FN(SecretStreamDecryptor::ForBox), DSTU_FN(SecretStreamDecryptor::ForBox384),
      DSTU_FN(SecretStreamDecryptor::ForBox512), DSTU_FN(SecretStreamDecryptor::ForPassphrase),
      DSTU_TYPE(SecretStreamPushState), DSTU_FN(SecretStreamPushState::Header),
      DSTU_FN(SecretStreamPushState::IsFinalized), DSTU_FN(SecretStreamPushState::Push),
      DSTU_TYPE(SecretStreamPullState), DSTU_FN(SecretStreamPullState::IsFinalized),
      DSTU_FN(SecretStreamPullState::Pull), DSTU_TYPE(SecretStreamFileEncryptor),
      DSTU_FN(SecretStreamFileEncryptor::BoxSeal), DSTU_FN(SecretStreamFileEncryptor::Box384Seal),
      DSTU_FN(SecretStreamFileEncryptor::Box512Seal), DSTU_FN(SecretStreamFileEncryptor::PassphraseSeal),
      DSTU_FN(SecretStreamFileEncryptor::Prefix), DSTU_FN(SecretStreamFileEncryptor::SealChunk),
      DSTU_FN(SecretStreamFileEncryptor::SealFinal), DSTU_TYPE(SecretStreamFileDecryptor),
      DSTU_FN(SecretStreamFileDecryptor::BoxOpen), DSTU_FN(SecretStreamFileDecryptor::Box384Open),
      DSTU_FN(SecretStreamFileDecryptor::Box512Open), DSTU_FN(SecretStreamFileDecryptor::PassphraseOpen),
      DSTU_FN(SecretStreamFileDecryptor::NextLen), DSTU_FN(SecretStreamFileDecryptor::Feed),
      DSTU_FN(SecretStreamFileDecryptor::Finish),
  };
#undef DSTU_FN
#undef DSTU_TYPE
  return names;
}
#if defined(_MSC_VER)
#pragma warning(pop)
#else
#pragma GCC diagnostic pop
#endif

void TestEveryOperationExists(const Json &operations) {
  std::set<std::string> spec;
  for (const Json &op : operations.At("operations").items) {
    spec.insert(op.At("names").At("cpp").string);
  }
  if (spec != CompiledNames()) {
    for (const auto &name : spec) {
      if (CompiledNames().count(name) == 0) {
        Fail("spec name not checked here: ", name);
      }
    }
    for (const auto &name : CompiledNames()) {
      if (spec.count(name) == 0) {
        Fail("checked name not in the spec: ", name);
      }
    }
  }
}

void TestEveryConstantHasTheSpecValue(const Json &operations) {
#define DSTU_CONST(name) {#name, static_cast<long long>(dstu::name)}
  const std::map<std::string, long long> values = {
      DSTU_CONST(kAuthKeyBytes), DSTU_CONST(kAuthTagBytes), DSTU_CONST(kBoxSecretKeyBytes),
      DSTU_CONST(kBoxPublicKeyBytes), DSTU_CONST(kBoxClassicalSecurityBits), DSTU_CONST(kBoxOpenMinOverhead),
      DSTU_CONST(kBoxSealStreamPrefixBytes), DSTU_CONST(kBoxOpenStreamPrefixBytes), DSTU_CONST(kBox384SecretKeyBytes),
      DSTU_CONST(kBox384PublicKeyBytes), DSTU_CONST(kBox384ClassicalSecurityBits), DSTU_CONST(kBox384OpenMinOverhead),
      DSTU_CONST(kBox384SealStreamPrefixBytes), DSTU_CONST(kBox384OpenStreamPrefixBytes),
      DSTU_CONST(kBox512SecretKeyBytes), DSTU_CONST(kBox512PublicKeyBytes), DSTU_CONST(kBox512ClassicalSecurityBits),
      DSTU_CONST(kBox512OpenMinOverhead), DSTU_CONST(kBox512SealStreamPrefixBytes),
      DSTU_CONST(kBox512OpenStreamPrefixBytes), DSTU_CONST(kGenericHash256Bytes), DSTU_CONST(kGenericHash384Bytes),
      DSTU_CONST(kGenericHash512Bytes),
      DSTU_CONST(kKdfKeyBytes), DSTU_CONST(kKdfContextBytes), DSTU_CONST(kKdfSubkeyBytes),
      DSTU_CONST(kPwhashSaltBytes), DSTU_CONST(kPwhashKeyBytes), DSTU_CONST(kPwhashStrBytes),
      DSTU_CONST(kPassphraseFileHeaderBytes), DSTU_CONST(kPassphraseFileSealStreamPrefixBytes),
      DSTU_CONST(kSecretboxKeyBytes), DSTU_CONST(kSecretboxOverhead), DSTU_CONST(kSecretstreamKeyBytes),
      DSTU_CONST(kSecretstreamHeaderBytes), DSTU_CONST(kSecretstreamTagBytes), DSTU_CONST(kSecretstreamChunkBytes),
      DSTU_CONST(kSecretstreamFilePrefixBytes), DSTU_CONST(kSecretstreamRecordOverheadBytes),
      DSTU_CONST(kSecretstreamMaxRecordBytes), DSTU_CONST(kSignPrivateKeyBytes), DSTU_CONST(kSignPublicKeyBytes),
      DSTU_CONST(kSignSignatureBytes), DSTU_CONST(kSignDigestBytes), DSTU_CONST(kSignClassicalSecurityBits),
      DSTU_CONST(kSign257PrivateKeyBytes), DSTU_CONST(kSign257PublicKeyBytes), DSTU_CONST(kSign257SignatureBytes),
      DSTU_CONST(kSign257DigestBytes), DSTU_CONST(kSign257ClassicalSecurityBits),
      DSTU_CONST(kSign431PrivateKeyBytes), DSTU_CONST(kSign431PublicKeyBytes), DSTU_CONST(kSign431SignatureBytes),
      DSTU_CONST(kSign431DigestBytes), DSTU_CONST(kSign431ClassicalSecurityBits), DSTU_CONST(kStreamKeyBytes),
      DSTU_CONST(kStreamOverhead),
  };
#undef DSTU_CONST
  std::set<std::string> seen;
  for (const Json &c : operations.At("constants").items) {
    const std::string &name = c.At("names").At("cpp").string;
    seen.insert(name);
    const auto it = values.find(name);
    if (it == values.end()) {
      Fail("spec constant not checked here: ", name);
    } else if (it->second != c.At("value").number) {
      Fail(name, " differs from the spec");
    }
  }
  for (const auto &entry : values) {
    if (seen.count(entry.first) == 0) {
      Fail("checked constant not in the spec: ", entry.first);
    }
  }
}

// ---- behavior cases ----

using Bytes = std::vector<std::uint8_t>;

/// A value a step returns, an argument, or a saved object.
using Value = std::variant<std::monostate, Bytes, std::string, long long, bool, std::shared_ptr<void>>;

struct Fixture {
  std::map<std::string, Value> saved;
};

Bytes AsBytes(const Value &v) {
  if (const auto *b = std::get_if<Bytes>(&v)) {
    return *b;
  }
  if (const auto *s = std::get_if<std::string>(&v)) {
    return Bytes(s->begin(), s->end());
  }
  throw std::runtime_error("not bytes");
}

std::string AsString(const Value &v) {
  if (const auto *s = std::get_if<std::string>(&v)) {
    return *s;
  }
  const Bytes b = AsBytes(v);
  return std::string(b.begin(), b.end());
}

long long AsInt(const Value &v) { return std::get<long long>(v); }

template <typename T>
T &As(const Value &v) {
  return *static_cast<T *>(std::get<std::shared_ptr<void>>(v).get());
}

/// A strength argument. A value the enum's underlying type cannot hold is refused here, before the
/// call: the language's type is what rejects it, and a cast would wrap it to another preset.
dstu::PwhashStrength Strength(const Value &v) {
  const long long n = AsInt(v);
  if (n < 0 || n > 255) {
    throw dstu::ArgumentError("no PwhashStrength has this value");
  }
  return static_cast<dstu::PwhashStrength>(n);
}

/// A "tag" argument, carried as its wire value.
dstu::SecretstreamTag Tag(const Value &v) { return static_cast<dstu::SecretstreamTag>(std::get<long long>(v)); }

template <typename T>
Value Hold(T &&object) {
  return std::shared_ptr<void>(std::make_shared<std::decay_t<T>>(std::forward<T>(object)));
}

Bytes FromHex(const std::string &hex) {
  Bytes out(hex.size() / 2);
  for (std::size_t i = 0; i < out.size(); i++) {
    out[i] = static_cast<std::uint8_t>(std::stoul(hex.substr(2 * i, 2), nullptr, 16));
  }
  return out;
}

using Op = std::function<Value(const Value &target, const std::vector<Value> &a)>;

template <typename Key>
Bytes Generated() {
  return Key::Generate().Bytes();
}

std::map<std::string, Op> Ops() {
  using dstu::ByteView;
  auto b = [](const Value &v) { return AsBytes(v); };
  std::map<std::string, Op> ops = {
      {"auth.keygen", [](const Value &, const std::vector<Value> &) { return Value(Generated<dstu::AuthKey>()); }},
      {"auth.compute",
       [b](const Value &, const std::vector<Value> &a) { return Value(dstu::AuthKey::FromBytes(b(a[0])).Compute(b(a[1]))); }},
      {"auth.verify",
       [b](const Value &, const std::vector<Value> &a) {
         dstu::AuthKey::FromBytes(b(a[0])).Verify(b(a[1]), b(a[2]));
         return Value();
       }},
      {"box.keygen", [](const Value &, const std::vector<Value> &) { return Value(Generated<dstu::BoxSecretKey>()); }},
      {"box.public_key",
       [b](const Value &, const std::vector<Value> &a) {
         return Value(dstu::BoxSecretKey::FromBytes(b(a[0])).PublicKey().Bytes());
       }},
      {"box.seal",
       [b](const Value &, const std::vector<Value> &a) { return Value(dstu::BoxPublicKey::FromBytes(b(a[0])).Seal(b(a[1]))); }},
      {"box.open",
       [b](const Value &, const std::vector<Value> &a) { return Value(dstu::BoxSecretKey::FromBytes(b(a[0])).Open(b(a[1]))); }},
      {"box384.keygen",
       [](const Value &, const std::vector<Value> &) { return Value(Generated<dstu::Box384SecretKey>()); }},
      {"box384.public_key",
       [b](const Value &, const std::vector<Value> &a) {
         return Value(dstu::Box384SecretKey::FromBytes(b(a[0])).PublicKey().Bytes());
       }},
      {"box384.seal",
       [b](const Value &, const std::vector<Value> &a) {
         return Value(dstu::Box384PublicKey::FromBytes(b(a[0])).Seal(b(a[1])));
       }},
      {"box384.open",
       [b](const Value &, const std::vector<Value> &a) {
         return Value(dstu::Box384SecretKey::FromBytes(b(a[0])).Open(b(a[1])));
       }},
      {"box512.keygen",
       [](const Value &, const std::vector<Value> &) { return Value(Generated<dstu::Box512SecretKey>()); }},
      {"box512.public_key",
       [b](const Value &, const std::vector<Value> &a) {
         return Value(dstu::Box512SecretKey::FromBytes(b(a[0])).PublicKey().Bytes());
       }},
      {"box512.seal",
       [b](const Value &, const std::vector<Value> &a) {
         return Value(dstu::Box512PublicKey::FromBytes(b(a[0])).Seal(b(a[1])));
       }},
      {"box512.open",
       [b](const Value &, const std::vector<Value> &a) {
         return Value(dstu::Box512SecretKey::FromBytes(b(a[0])).Open(b(a[1])));
       }},

      {"generichash.hash256", [b](const Value &, const std::vector<Value> &a) { return Value(dstu::GenericHash256(b(a[0]))); }},
      {"generichash.hash384", [b](const Value &, const std::vector<Value> &a) { return Value(dstu::GenericHash384(b(a[0]))); }},
      {"generichash.hash512", [b](const Value &, const std::vector<Value> &a) { return Value(dstu::GenericHash512(b(a[0]))); }},
      {"generichash.kupyna256_hasher.new",
       [](const Value &, const std::vector<Value> &) { return Hold(dstu::Kupyna256Hasher()); }},
      {"generichash.kupyna256_hasher.update",
       [b](const Value &h, const std::vector<Value> &a) {
         As<dstu::Kupyna256Hasher>(h).Update(b(a[0]));
         return Value();
       }},
      {"generichash.kupyna256_hasher.finalize",
       [](const Value &h, const std::vector<Value> &) { return Value(As<dstu::Kupyna256Hasher>(h).Finalize()); }},
      {"generichash.kupyna384_hasher.new",
       [](const Value &, const std::vector<Value> &) { return Hold(dstu::Kupyna384Hasher()); }},
      {"generichash.kupyna384_hasher.update",
       [b](const Value &h, const std::vector<Value> &a) {
         As<dstu::Kupyna384Hasher>(h).Update(b(a[0]));
         return Value();
       }},
      {"generichash.kupyna384_hasher.finalize",
       [](const Value &h, const std::vector<Value> &) { return Value(As<dstu::Kupyna384Hasher>(h).Finalize()); }},
      {"generichash.kupyna512_hasher.new",
       [](const Value &, const std::vector<Value> &) { return Hold(dstu::Kupyna512Hasher()); }},
      {"generichash.kupyna512_hasher.update",
       [b](const Value &h, const std::vector<Value> &a) {
         As<dstu::Kupyna512Hasher>(h).Update(b(a[0]));
         return Value();
       }},
      {"generichash.kupyna512_hasher.finalize",
       [](const Value &h, const std::vector<Value> &) { return Value(As<dstu::Kupyna512Hasher>(h).Finalize()); }},

      {"kdf.keygen", [](const Value &, const std::vector<Value> &) { return Value(Generated<dstu::KdfMasterKey>()); }},
      {"kdf.derive_subkey",
       [b](const Value &, const std::vector<Value> &a) {
         return Value(dstu::KdfMasterKey::FromBytes(b(a[0])).DeriveSubkey(static_cast<std::uint64_t>(AsInt(a[1])), b(a[2])));
       }},

      {"key_line.encode",
       [b](const Value &, const std::vector<Value> &a) { return Value(dstu::EncodeKeyLine(AsString(a[0]), b(a[1]))); }},
      {"key_line.decode",
       [b](const Value &, const std::vector<Value> &a) { return Value(dstu::DecodeKeyLine(AsString(a[0]), b(a[1]))); }},

      {"pwhash.hash_password",
       [b](const Value &, const std::vector<Value> &a) {
         return Value(dstu::HashPassword(b(a[0]), Strength(a[1])));
       }},
      {"pwhash.verify_password",
       [b](const Value &, const std::vector<Value> &a) { return Value(dstu::VerifyPassword(b(a[0]), AsString(a[1]))); }},
      {"pwhash.derive_key",
       [b](const Value &, const std::vector<Value> &a) {
         return Value(dstu::DeriveKey(b(a[0]), b(a[1]), Strength(a[2])));
       }},

      {"randombytes.buf",
       [](const Value &, const std::vector<Value> &a) { return Value(dstu::RandomBytes(static_cast<std::size_t>(AsInt(a[0])))); }},

      {"secretbox.keygen", [](const Value &, const std::vector<Value> &) { return Value(Generated<dstu::SecretboxKey>()); }},
      {"secretbox.seal",
       [b](const Value &, const std::vector<Value> &a) { return Value(dstu::SecretboxKey::FromBytes(b(a[0])).Seal(b(a[1]))); }},
      {"secretbox.open",
       [b](const Value &, const std::vector<Value> &a) { return Value(dstu::SecretboxKey::FromBytes(b(a[0])).Open(b(a[1]))); }},

      {"secretstream.keygen",
       [](const Value &, const std::vector<Value> &) { return Value(Generated<dstu::SecretstreamKey>()); }},
      {"secretstream.push_state.new",
       [b](const Value &, const std::vector<Value> &a) {
         return Hold(dstu::SecretStreamPushState(dstu::SecretstreamKey::FromBytes(b(a[0]))));
       }},
      {"secretstream.pull_state.new",
       [b](const Value &, const std::vector<Value> &a) {
         return Hold(dstu::SecretStreamPullState(dstu::SecretstreamKey::FromBytes(b(a[0])), b(a[1])));
       }},
      {"secretstream.file_encryptor.new",
       [b](const Value &, const std::vector<Value> &a) {
         return Hold(dstu::SecretStreamFileEncryptor(dstu::SecretstreamKey::FromBytes(b(a[0]))));
       }},
      {"secretstream.file_decryptor.new",
       [b](const Value &, const std::vector<Value> &a) {
         return Hold(dstu::SecretStreamFileDecryptor(dstu::SecretstreamKey::FromBytes(b(a[0]))));
       }},
      {"secretstream.push_state.header",
       [](const Value &s, const std::vector<Value> &) { return Value(As<dstu::SecretStreamPushState>(s).Header()); }},
      {"secretstream.push_state.is_finalized",
       [](const Value &s, const std::vector<Value> &) { return Value(As<dstu::SecretStreamPushState>(s).IsFinalized()); }},
      {"secretstream.push_state.push",
       [b](const Value &s, const std::vector<Value> &a) {
         return Value(As<dstu::SecretStreamPushState>(s).Push(Tag(a[0]), b(a[1])).ciphertext);
       }},
      {"secretstream.pull_state.is_finalized",
       [](const Value &s, const std::vector<Value> &) { return Value(As<dstu::SecretStreamPullState>(s).IsFinalized()); }},
      {"secretstream.file_encryptor.box_seal",
       [b](const Value &, const std::vector<Value> &a) {
         return Hold(dstu::SecretStreamFileEncryptor::BoxSeal(dstu::BoxPublicKey::FromBytes(b(a[0]))));
       }},
      {"secretstream.file_decryptor.box_open",
       [b](const Value &, const std::vector<Value> &a) {
         return Hold(dstu::SecretStreamFileDecryptor::BoxOpen(dstu::BoxSecretKey::FromBytes(b(a[0])), b(a[1])));
       }},
      {"secretstream.file_encryptor.box384_seal",
       [b](const Value &, const std::vector<Value> &a) {
         return Hold(dstu::SecretStreamFileEncryptor::Box384Seal(dstu::Box384PublicKey::FromBytes(b(a[0]))));
       }},
      {"secretstream.file_decryptor.box384_open",
       [b](const Value &, const std::vector<Value> &a) {
         return Hold(dstu::SecretStreamFileDecryptor::Box384Open(dstu::Box384SecretKey::FromBytes(b(a[0])), b(a[1])));
       }},
      {"secretstream.file_encryptor.box512_seal",
       [b](const Value &, const std::vector<Value> &a) {
         return Hold(dstu::SecretStreamFileEncryptor::Box512Seal(dstu::Box512PublicKey::FromBytes(b(a[0]))));
       }},
      {"secretstream.file_decryptor.box512_open",
       [b](const Value &, const std::vector<Value> &a) {
         return Hold(dstu::SecretStreamFileDecryptor::Box512Open(dstu::Box512SecretKey::FromBytes(b(a[0])), b(a[1])));
       }},
      {"secretstream.pull_state.pull",
       [b](const Value &s, const std::vector<Value> &a) {
         return Value(As<dstu::SecretStreamPullState>(s).Pull(Tag(a[0]), b(a[1]), b(a[2])).plaintext);
       }},
      {"secretstream.file_encryptor.seal_chunk",
       [b](const Value &e, const std::vector<Value> &a) { return Value(As<dstu::SecretStreamFileEncryptor>(e).SealChunk(b(a[0]))); }},
      {"secretstream.file_encryptor.seal_final",
       [b](const Value &e, const std::vector<Value> &a) { return Value(As<dstu::SecretStreamFileEncryptor>(e).SealFinal(b(a[0]))); }},
      {"secretstream.file_decryptor.feed",
       [b](const Value &d, const std::vector<Value> &a) { return Value(As<dstu::SecretStreamFileDecryptor>(d).Feed(b(a[0]))); }},
      {"secretstream.file_decryptor.finish",
       [](const Value &d, const std::vector<Value> &) { return Value(As<dstu::SecretStreamFileDecryptor>(d).Finish()); }},
      {"secretstream.file_encryptor.passphrase_seal",
       [b](const Value &, const std::vector<Value> &a) { return Hold(dstu::SecretStreamFileEncryptor::PassphraseSeal(b(a[0]))); }},
      {"secretstream.file_decryptor.passphrase_open",
       [b](const Value &, const std::vector<Value> &a) {
         return Hold(dstu::SecretStreamFileDecryptor::PassphraseOpen(b(a[0]), b(a[1])));
       }},

      {"self_test",
       [](const Value &, const std::vector<Value> &) {
         dstu::SelfTest();
         return Value();
       }},
  };
  // The m=163 entry points are [[deprecated]] (T-334); calling them is these cases' point.
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996)
#else
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
  ops.insert({
      {"sign.keygen", [](const Value &, const std::vector<Value> &) { return Value(dstu::SigningKey::Generate().Bytes()); }},
      {"sign.verifying_key",
       [b](const Value &, const std::vector<Value> &a) {
         return Value(dstu::SigningKey::FromBytes(b(a[0])).VerifyingKey().Bytes());
       }},
      {"sign.sign",
       [b](const Value &, const std::vector<Value> &a) { return Value(dstu::SigningKey::FromBytes(b(a[0])).Sign(b(a[1]))); }},
      {"sign.sign_digest",
       [b](const Value &, const std::vector<Value> &a) {
         return Value(dstu::SigningKey::FromBytes(b(a[0])).SignDigest(b(a[1])));
       }},
      {"sign.verify",
       [b](const Value &, const std::vector<Value> &a) {
         return Value(dstu::VerifyingKey::FromBytes(b(a[0])).Verify(b(a[1]), b(a[2])));
       }},
      {"sign.verify_digest",
       [b](const Value &, const std::vector<Value> &a) {
         return Value(dstu::VerifyingKey::FromBytes(b(a[0])).VerifyDigest(b(a[1]), b(a[2])));
       }},
  });
#if defined(_MSC_VER)
#pragma warning(pop)
#else
#pragma GCC diagnostic pop
#endif
  ops.insert({
      {"sign257.keygen",
       [](const Value &, const std::vector<Value> &) { return Value(Generated<dstu::SigningKey257>()); }},
      {"sign257.verifying_key",
       [b](const Value &, const std::vector<Value> &a) {
         return Value(dstu::SigningKey257::FromBytes(b(a[0])).VerifyingKey().Bytes());
       }},
      {"sign257.sign",
       [b](const Value &, const std::vector<Value> &a) {
         return Value(dstu::SigningKey257::FromBytes(b(a[0])).Sign(b(a[1])));
       }},
      {"sign257.sign_digest",
       [b](const Value &, const std::vector<Value> &a) {
         return Value(dstu::SigningKey257::FromBytes(b(a[0])).SignDigest(b(a[1])));
       }},
      {"sign257.verify",
       [b](const Value &, const std::vector<Value> &a) {
         return Value(dstu::VerifyingKey257::FromBytes(b(a[0])).Verify(b(a[1]), b(a[2])));
       }},
      {"sign257.verify_digest",
       [b](const Value &, const std::vector<Value> &a) {
         return Value(dstu::VerifyingKey257::FromBytes(b(a[0])).VerifyDigest(b(a[1]), b(a[2])));
       }},
      {"sign431.keygen",
       [](const Value &, const std::vector<Value> &) { return Value(Generated<dstu::SigningKey431>()); }},
      {"sign431.verifying_key",
       [b](const Value &, const std::vector<Value> &a) {
         return Value(dstu::SigningKey431::FromBytes(b(a[0])).VerifyingKey().Bytes());
       }},
      {"sign431.sign",
       [b](const Value &, const std::vector<Value> &a) {
         return Value(dstu::SigningKey431::FromBytes(b(a[0])).Sign(b(a[1])));
       }},
      {"sign431.sign_digest",
       [b](const Value &, const std::vector<Value> &a) {
         return Value(dstu::SigningKey431::FromBytes(b(a[0])).SignDigest(b(a[1])));
       }},
      {"sign431.verify",
       [b](const Value &, const std::vector<Value> &a) {
         return Value(dstu::VerifyingKey431::FromBytes(b(a[0])).Verify(b(a[1]), b(a[2])));
       }},
      {"sign431.verify_digest",
       [b](const Value &, const std::vector<Value> &a) {
         return Value(dstu::VerifyingKey431::FromBytes(b(a[0])).VerifyDigest(b(a[1]), b(a[2])));
       }},

      {"stream.keygen",
       [](const Value &, const std::vector<Value> &) { return Value(Generated<dstu::StreamCipherKey>()); }},
      {"stream.encrypt",
       [b](const Value &, const std::vector<Value> &a) {
         return Value(dstu::StreamCipherKey::FromBytes(b(a[0])).Encrypt(b(a[1])));
       }},
      {"stream.decrypt",
       [b](const Value &, const std::vector<Value> &a) {
         return Value(dstu::StreamCipherKey::FromBytes(b(a[0])).Decrypt(b(a[1])));
       }},
  });
  return ops;
}

Value Arg(const Json &spec, const Fixture &fixture) {
  if (const Json *append = spec.Find("append")) {
    Bytes out = AsBytes(fixture.saved.at(append->string));
    const Bytes tail = FromHex(spec.At("hex").string);
    out.insert(out.end(), tail.begin(), tail.end());
    return out;
  }
  if (const Json *hex = spec.Find("hex")) {
    return FromHex(hex->string);
  }
  if (const Json *fill = spec.Find("fill")) {
    return Bytes(static_cast<std::size_t>(fill->items[1].number), static_cast<std::uint8_t>(fill->items[0].number));
  }
  if (const Json *ref = spec.Find("ref")) {
    return fixture.saved.at(ref->string);
  }
  if (const Json *flip = spec.Find("flip")) {
    Bytes out = AsBytes(fixture.saved.at(flip->string));
    long long at = spec.At("at").number;
    if (at < 0) {
      at += static_cast<long long>(out.size());
    }
    out.at(static_cast<std::size_t>(at)) ^= 1;
    return out;
  }
  if (const Json *n = spec.Find("int")) {
    return n->number;
  }
  if (const Json *text = spec.Find("text")) {
    return text->string;
  }
  if (const Json *utf8 = spec.Find("utf8")) {
    return Bytes(utf8->string.begin(), utf8->string.end());
  }
  if (const Json *tag = spec.Find("tag")) {
    const std::map<std::string, long long> wire = {{"message", 0}, {"push", 1}, {"rekey", 2}, {"final", 3}};
    return wire.at(tag->string);
  }
  throw std::runtime_error("unknown argument kind");
}

/// The error category an exception belongs to (docs/api-spec.md: state is an ArgumentError here).
std::string Category(const std::exception_ptr &error) {
  std::string category = "other";
  try {
    std::rethrow_exception(error);
  } catch (const dstu::ArgumentError &) {
    category = "argument";
  } catch (const dstu::CryptoError &) {
    category = "crypto";
  } catch (const std::exception &e) {
    category += ": ";
    category += e.what();
  } catch (...) {
    category += ": not a std::exception";
  }
  return category;
}

void RunCase(const Json &testCase, const std::map<std::string, Op> &ops) {
  const std::string &name = testCase.At("name").string;
  Fixture fixture;
  for (const Json &step : testCase.At("steps").items) {
    const std::string &opName = step.At("op").string;
    const auto op = ops.find(opName);
    if (op == ops.end()) {
      Fail(name, ": no entry for ", opName);
      return;
    }
    std::vector<Value> args;
    for (const Json &a : step.At("args").items) {
      args.push_back(Arg(a, fixture));
    }
    const Value target = step.Find("on") != nullptr ? fixture.saved.at(step.At("on").string) : Value();
    const Json &expect = step.At("expect");
    const std::string &kind = expect.keys.at(0);
    Value got;
    std::exception_ptr error;
    try {
      got = op->second(target, args);
    } catch (...) {
      error = std::current_exception();
    }
    if (kind == "error") {
      const std::string want = expect.items[0].string == "state" ? "argument" : expect.items[0].string;
      if (!error) {
        Fail(name, ": ", opName, " did not fail");
      } else if (Category(error) != want) {
        Fail(name, ": ", opName, " failed as ", Category(error), ", want ", want);
      }
      continue;
    }
    if (error) {
      Fail(name, ": ", opName, " failed as ", Category(error));
      return;
    }
    const Json &want = expect.items[0];
    if (kind == "returns") {
      if (std::get<bool>(got) != want.boolean) {
        Fail(name, ": ", opName, " returned the wrong bool");
      }
    } else if (kind == "equals" || kind == "not_equals") {
      if ((AsBytes(Arg(want, fixture)) == AsBytes(got)) != (kind == "equals")) {
        Fail(name, ": ", opName, " ", kind, " failed");
      }
    } else if (kind == "length") {
      if (static_cast<long long>(AsBytes(got).size()) != want.number) {
        Fail(name, ": ", opName, " has the wrong length");
      }
    } else if (kind != "ok") {
      Fail(name, ": unknown expectation ", kind);
    }
    if (const Json *save = step.Find("save")) {
      fixture.saved[save->string] = got;
    }
  }
}

int Run() {
  try {
    const Json operations = LoadSpec(DSTU_API_OPERATIONS);
    const Json behavior = LoadSpec(DSTU_API_BEHAVIOR);
    TestEveryOperationExists(operations);
    TestEveryConstantHasTheSpecValue(operations);
    const auto ops = Ops();
    int cases = 0;
    for (const Json &testCase : behavior.At("cases").items) {
      RunCase(testCase, ops);
      cases++;
    }
    std::printf("%d behavior cases\n", cases);
  } catch (const std::exception &e) {
    Fail(std::string("spec test aborted: "), e.what());
  }
  if (failures > 0) {
    std::fprintf(stderr, "%d failure(s)\n", failures);
    return 1;
  }
  std::printf("all API spec checks passed\n");
  return 0;
}

}  // namespace

int main() {
  try {
    return Run();
  } catch (...) {
    std::fprintf(stderr, "the API spec test could not report a failure\n");
    return 2;
  }
}
