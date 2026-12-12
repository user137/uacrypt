// T-334: a user of only crypto_sign257/crypto_sign431/crypto_box* must see no deprecation warning. CMake builds
// this file with deprecation warnings as errors; it is never run.

#include "dstu/dstu.hpp"

#include <cstdint>
#include <vector>

bool UsesOnlyCurrentCurves() {
  const std::vector<std::uint8_t> message{1, 2, 3};
  auto signingKey = dstu::SigningKey257::Generate();
  const bool signed_ok = signingKey.VerifyingKey().Verify(message, signingKey.Sign(message));
  auto signingKey431 = dstu::SigningKey431::Generate();
  const bool signed431_ok = signingKey431.VerifyingKey().Verify(message, signingKey431.Sign(message));
  auto secret = dstu::BoxSecretKey::Generate();
  return signed_ok && signed431_ok && secret.Open(secret.PublicKey().Seal(message)) == message;
}
