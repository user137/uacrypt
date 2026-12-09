// T-335: the names the shared API spec replaced must stay [[deprecated]] for one release. A ctest
// builds this file with deprecation warnings as errors and passes only if the compiler prints the
// rename message (as deprecation_positive_check.cpp does for the m=163 curve).

#include "dstu/dstu.hpp"

void UsesTheOldNames() {
  dstu::Selftest();
  auto box = dstu::BoxSecretKey::Generate();
  (void)box.Public();
  auto box384 = dstu::Box384SecretKey::Generate();
  (void)box384.Public();
  auto box512 = dstu::Box512SecretKey::Generate();
  (void)box512.Public();
  auto signingKey = dstu::SigningKey257::Generate();
  (void)signingKey.Verifying();
}
