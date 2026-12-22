/* T-356: `cargo xtask capi` compiles this file, it never runs it. As it is, it must compile. With
 * `-DIGNORE_<n>` it drops the status of one signing function, and must not compile under
 * `-Werror=unused-result`: that shows DSTU_MUST_USE is there and works. */
#include "dstu_core.h"

#ifdef IGNORE_1
#define USE_1
#else
#define USE_1 failed +=
#endif
#ifdef IGNORE_2
#define USE_2
#else
#define USE_2 failed +=
#endif
#ifdef IGNORE_3
#define USE_3
#else
#define USE_3 failed +=
#endif
#ifdef IGNORE_4
#define USE_4
#else
#define USE_4 failed +=
#endif
#ifdef IGNORE_5
#define USE_5
#else
#define USE_5 failed +=
#endif
#ifdef IGNORE_6
#define USE_6
#else
#define USE_6 failed +=
#endif

int sign_all(const DstuSigningKey *k163, const DstuSigningKey257 *k257, const DstuSigningKey431 *k431,
             const uint8_t *data, uint8_t *sig) {
  int failed = 0;
  USE_1 dstu_sign(k163, data, 1, sig);
  USE_2 dstu_sign_digest(k163, data, sig);
  USE_3 dstu_sign257(k257, data, 1, sig);
  USE_4 dstu_sign257_digest(k257, data, sig);
  USE_5 dstu_sign431(k431, data, 1, sig);
  USE_6 dstu_sign431_digest(k431, data, sig);
  return failed;
}
