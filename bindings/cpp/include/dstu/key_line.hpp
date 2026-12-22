#ifndef DSTU_CPP_KEY_LINE_HPP
#define DSTU_CPP_KEY_LINE_HPP

#include "bytes.hpp"
#include "dstu_core.h"
#include "memzero.hpp"
#include "status.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace dstu {

namespace detail {

template <class Call>
std::vector<std::uint8_t> KeyLineCall(const std::string &kind, ByteView input, Call call) {
  // The C side stops at the first NUL, which would accept "symmetric\0...".
  if (kind.find('\0') != std::string::npos) {
    throw ArgumentError("unknown key kind");
  }
  std::array<std::uint8_t, DSTU_KEY_LINE_MAX_BYTES> buffer{};
  std::size_t length = 0;
  const DstuStatus status =
      call(kind.c_str(), input.data(), input.size(), buffer.data(), buffer.size(), &length);
  if (status == DSTU_ERR_INVALID_LENGTH) {
    throw ArgumentError("the key is not of this kind's length");
  }
  CheckStatus(status);
  std::vector<std::uint8_t> out(length);
  std::copy_n(buffer.data(), length, out.data());
  dstu_memzero(buffer.data(), buffer.size());
  return out;
}

}  // namespace detail

/// key as the line of text uacrypt keeps in its key files, final newline included, so that one key
/// file serves both (T-348). kind is the kind's name, as uacrypt key-import --kind takes it:
/// "symmetric" (a SecretstreamKey), or "sign163", "sign257", "sign431", "box256", "box384", "box512"
/// followed by "-secret" or "-public". Only the key's length is checked. A line of a secret kind is as
/// secret as the key. Throws ArgumentError for an unknown kind or a key of another length.
inline std::vector<std::uint8_t> EncodeKeyLine(const std::string &kind, ByteView key) {
  return detail::KeyLineCall(kind, key, dstu_key_line_encode);
}

/// The raw key in line, which must hold a key of expectedKind (see EncodeKeyLine). Throws CryptoError
/// for a damaged line or a line of another kind, ArgumentError for an unknown kind.
inline std::vector<std::uint8_t> DecodeKeyLine(const std::string &expectedKind, ByteView line) {
  return detail::KeyLineCall(expectedKind, line, dstu_key_line_decode);
}

}  // namespace dstu

#endif  // DSTU_CPP_KEY_LINE_HPP
