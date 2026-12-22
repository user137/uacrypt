#ifndef DSTU_CPP_RANDOMBYTES_HPP
#define DSTU_CPP_RANDOMBYTES_HPP

#include "bytes.hpp"
#include "dstu_core.h"
#include "status.hpp"

#include <cstdint>
#include <new>
#include <stdexcept>
#include <vector>

namespace dstu {

/// Fills a fresh length-byte vector from the OS CSPRNG. Throws ArgumentError for a length no
/// buffer can have, such as a negative number converted to std::size_t.
inline std::vector<std::uint8_t> RandomBytes(std::size_t length) {
  std::vector<std::uint8_t> buf;
  try {
    buf.resize(length);
  } catch (const std::length_error &) {
    throw ArgumentError("length is too large");
  } catch (const std::bad_alloc &) {
    throw ArgumentError("length is too large");
  }
  CheckStatus(dstu_randombytes_buf(buf.empty() ? nullptr : buf.data(), buf.size()));
  return buf;
}

}  // namespace dstu

#endif  // DSTU_CPP_RANDOMBYTES_HPP
