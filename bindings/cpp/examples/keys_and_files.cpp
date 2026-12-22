// Four jobs with real files: keep a key in a file, encrypt with a passphrase, encrypt to a public
// key, sign a large file. No file is ever whole in memory, and uacrypt can use every file made here.
//
// Run: keys_and_files [an empty directory to leave the files in]

#ifdef _MSC_VER
#define _CRT_SECURE_NO_WARNINGS  // std::fopen
#endif

#ifndef _WIN32
#include <sys/stat.h>  // umask
#endif

#include "dstu/dstu.hpp"

#include <array>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
namespace fs = std::filesystem;
using Bytes = std::vector<std::uint8_t>;
using File = std::unique_ptr<std::FILE, int (*)(std::FILE *)>;

constexpr std::size_t kBufferBytes = 64 * std::size_t{1024};
constexpr const char *kReport = "report.bin";

std::ifstream OpenForReading(const fs::path &path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    throw std::runtime_error("cannot open " + path.string());
  }
  return in;
}

std::ofstream OpenForWriting(const fs::path &path) {
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  if (!out) {
    throw std::runtime_error("cannot create " + path.string());
  }
  return out;
}

// A full disk may show only here.
void Close(std::ofstream &out) {
  out.close();
  if (!out) {
    throw std::runtime_error("cannot write the whole file");
  }
}

// Mode x never replaces a file that is already there. Only the owner can read the new one, from its
// first moment: the mask sets the rights, for the whole process, so create such files before you start
// threads. On Windows the rights come from the folder.
File CreatePrivate(const fs::path &path) {
#ifndef _WIN32
  const mode_t mask = ::umask(S_IRWXG | S_IRWXO);
#endif
  File file(std::fopen(path.string().c_str(), "wbx"), &std::fclose);
#ifndef _WIN32
  ::umask(mask);
#endif
  if (!file) {
    throw std::runtime_error("cannot create " + path.string() + ": it may already exist");
  }
  return file;
}

void Write(const File &file, const std::uint8_t *data, std::size_t size) {
  if (std::fwrite(data, 1, size, file.get()) != size) {
    throw std::runtime_error("cannot write the file");
  }
}

// A full disk may show only here.
void Close(File &file) {
  if (std::fclose(file.release()) != 0) {
    throw std::runtime_error("cannot write the whole file");
  }
}

void SaveKey(const fs::path &path, const std::string &kind, const Bytes &key) {
  const Bytes line = dstu::EncodeKeyLine(kind, key);
  File file = CreatePrivate(path);
  Write(file, line.data(), line.size());
  Close(file);
}

// Refuses a damaged file and a key of another kind.
Bytes LoadKey(const fs::path &path, const std::string &kind) {
  std::ifstream in = OpenForReading(path);
  const Bytes line((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  return dstu::DecodeKeyLine(kind, line);
}

// Calls use(part) for each part of the file.
template <class Use>
void ForEachPart(const fs::path &path, Use use) {
  std::ifstream in = OpenForReading(path);
  Bytes buffer(kBufferBytes);
  do {
    in.read(reinterpret_cast<char *>(buffer.data()), static_cast<std::streamsize>(buffer.size()));
    use(dstu::ByteView(buffer.data(), static_cast<std::size_t>(in.gcount())));
  } while (in);
  if (!in.eof()) {
    throw std::runtime_error("cannot read " + path.string());
  }
}

void CopyInto(dstu::SecretStreamEncryptor &encryptor, const fs::path &source) {
  ForEachPart(source, [&](dstu::ByteView part) { encryptor.Write(part); });
  // Writes the last chunk: without it nobody can decrypt the file.
  encryptor.Finish();
}

// A cut or damaged file shows only when its bad chunk is reached, so the plaintext gets its real
// name after the last chunk is checked.
void SaveDecrypted(dstu::SecretStreamDecryptor &decryptor, const fs::path &target) {
  fs::path part = target;
  part += ".part";
  File out = CreatePrivate(part);
  try {
    Bytes buffer(kBufferBytes);
    std::size_t n = 0;
    while ((n = decryptor.Read(buffer.data(), buffer.size())) > 0) {
      Write(out, buffer.data(), n);
    }
    Close(out);
    fs::rename(part, target);
  } catch (...) {
    out.reset();  // Windows does not remove an open file.
    std::error_code ignored;
    fs::remove(part, ignored);
    throw;
  }
}

void KeyInAFile(const fs::path &dir) {
  SaveKey(dir / "symmetric.key", "symmetric", dstu::SecretstreamKey::Generate().Bytes());

  const auto key = dstu::SecretstreamKey::FromBytes(LoadKey(dir / "symmetric.key", "symmetric"));
  std::ofstream out = OpenForWriting(dir / "report.enc");
  dstu::SecretStreamEncryptor encryptor(out, key);
  CopyInto(encryptor, dir / kReport);
  Close(out);
  std::cout << "saved a key, loaded it and encrypted a file with it\n";
}

void Passphrase(const fs::path &dir) {
  // Each side runs Argon2id once: about a second and 256 MiB of memory.
  const std::string text = "correct horse battery staple";
  const Bytes secret(text.begin(), text.end());
  std::ofstream out = OpenForWriting(dir / "report.pass");
  auto encryptor = dstu::SecretStreamEncryptor::ForPassphrase(out, secret);
  CopyInto(encryptor, dir / kReport);
  Close(out);

  std::ifstream in = OpenForReading(dir / "report.pass");
  auto decryptor = dstu::SecretStreamDecryptor::ForPassphrase(in, secret);
  SaveDecrypted(decryptor, dir / "report.from-pass");
  std::cout << "encrypted and decrypted a file with a passphrase\n";
}

void ToAPublicKey(const fs::path &dir) {
  const auto generated = dstu::Box384SecretKey::Generate();
  SaveKey(dir / "box-secret.key", "box384-secret", generated.Bytes());
  SaveKey(dir / "box-public.key", "box384-public", generated.PublicKey().Bytes());

  // The sender needs the public key only.
  const auto publicKey = dstu::Box384PublicKey::FromBytes(LoadKey(dir / "box-public.key", "box384-public"));
  std::ofstream out = OpenForWriting(dir / "report.box");
  auto encryptor = dstu::SecretStreamEncryptor::ForBox384(out, publicKey);
  CopyInto(encryptor, dir / kReport);
  Close(out);

  const auto secretKey = dstu::Box384SecretKey::FromBytes(LoadKey(dir / "box-secret.key", "box384-secret"));
  std::ifstream in = OpenForReading(dir / "report.box");
  auto decryptor = dstu::SecretStreamDecryptor::ForBox384(in, secretKey);
  SaveDecrypted(decryptor, dir / "report.from-box");
  std::cout << "encrypted a file to a public key and decrypted it with the secret key\n";
}

Bytes HashFile(const fs::path &path) {
  dstu::Kupyna256Hasher hasher;
  ForEachPart(path, [&](dstu::ByteView part) { hasher.Update(part); });
  return hasher.Finalize();
}

void SignALargeFile(const fs::path &dir) {
  const auto signingKey = dstu::SigningKey257::Generate();
  const auto verifyingKey = signingKey.VerifyingKey();
  SaveKey(dir / "sign-secret.key", "sign257-secret", signingKey.Bytes());
  SaveKey(dir / "sign-public.key", "sign257-public", verifyingKey.Bytes());

  const auto signature = signingKey.SignDigest(HashFile(dir / kReport));
  std::ofstream out = OpenForWriting(dir / "report.sig");
  out.write(reinterpret_cast<const char *>(signature.data()), static_cast<std::streamsize>(signature.size()));
  Close(out);

  if (!verifyingKey.VerifyDigest(HashFile(dir / kReport), signature)) {
    throw std::runtime_error("the signature does not match the file");
  }
  std::cout << "hashed a file in parts, signed the hash and verified the signature\n";
}

void Run(const fs::path &dir) {
  std::ofstream out = OpenForWriting(dir / kReport);
  for (int number = 0; number <= 20000; number++) {
    out << "line " << number << " of a report\n";
  }
  Close(out);

  KeyInAFile(dir);
  Passphrase(dir);
  ToAPublicKey(dir);
  SignALargeFile(dir);
}
}  // namespace

// bugprone-exception-escape flags every std::cout/cerr use in main, same as box.cpp's own comment on
// this.
// NOLINTNEXTLINE(bugprone-exception-escape)
int main(int argc, char **argv) {
  try {
    if (argc > 1) {
      Run(argv[1]);
      return 0;
    }
    const fs::path dir = "dstu_cpp_example_files";
    if (!fs::create_directory(dir)) {
      throw std::runtime_error(dir.string() + " already exists");
    }
    Run(dir);
    fs::remove_all(dir);
    return 0;
  } catch (const std::exception &e) {
    std::cerr << "error: " << e.what() << "\n";
    return 1;
  }
}
