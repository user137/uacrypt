/* T-356, T-357: `cargo xtask capi` compiles this file, it never runs it. As it is, it must compile
 * without a warning. With `-DIGNORE` it drops the status of every call below, and each of them must
 * be warned about: that shows DSTU_MUST_USE is there and works. */
#include "dstu_core.h"

#ifdef IGNORE
#define CALL(call) call
#else
#define CALL(call) failed += (int)(call)
#endif

int call_all(void) {
  int failed = 0;
  CALL(dstu_auth_key_bytes(0, 0));
  CALL(dstu_auth(0, 0, 0, 0));
  CALL(dstu_box384_secretkey_bytes(0, 0));
  CALL(dstu_box384_publickey_bytes(0, 0));
  CALL(dstu_box512_secretkey_bytes(0, 0));
  CALL(dstu_box512_publickey_bytes(0, 0));
  CALL(dstu_box_secretkey_bytes(0, 0));
  CALL(dstu_box_publickey_bytes(0, 0));
  CALL(dstu_generichash_256(0, 0, 0));
  CALL(dstu_generichash_384(0, 0, 0));
  CALL(dstu_generichash_512(0, 0, 0));
  CALL(dstu_kupyna256_hasher_update(0, 0, 0));
  CALL(dstu_kupyna256_hasher_finalize(0, 0));
  CALL(dstu_kupyna384_hasher_update(0, 0, 0));
  CALL(dstu_kupyna384_hasher_finalize(0, 0));
  CALL(dstu_kupyna512_hasher_update(0, 0, 0));
  CALL(dstu_kupyna512_hasher_finalize(0, 0));
  CALL(dstu_kdf_master_key_bytes(0, 0));
  CALL(dstu_kdf_derive_subkey(0, 0, 0, 0));
  CALL(dstu_secretbox_key_bytes(0, 0));
  CALL(dstu_secretstream_key_bytes(0, 0));
  CALL(dstu_sign_key_bytes(0, 0));
  CALL(dstu_verifying_key_to_bytes(0, 0));
  CALL(dstu_sign(0, 0, 0, 0));
  CALL(dstu_sign_digest(0, 0, 0));
  CALL(dstu_sign257_key_bytes(0, 0));
  CALL(dstu_verifying_key257_to_bytes(0, 0));
  CALL(dstu_sign257(0, 0, 0, 0));
  CALL(dstu_sign257_digest(0, 0, 0));
  CALL(dstu_sign431_key_bytes(0, 0));
  CALL(dstu_verifying_key431_to_bytes(0, 0));
  CALL(dstu_sign431(0, 0, 0, 0));
  CALL(dstu_sign431_digest(0, 0, 0));
  CALL(dstu_stream_key_bytes(0, 0));
  return failed;
}
