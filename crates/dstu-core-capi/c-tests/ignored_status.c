/* T-356 to T-358: `cargo xtask capi` compiles this file, it never runs it. As it is, it must compile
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
  CALL(dstu_auth_key_generate(0));
  CALL(dstu_auth_key_bytes(0, 0));
  CALL(dstu_auth(0, 0, 0, 0));
  CALL(dstu_auth_verify(0, 0, 0, 0));
  CALL(dstu_box384_secretkey_generate(0));
  CALL(dstu_box384_secretkey_from_bytes(0, 0));
  CALL(dstu_box384_secretkey_bytes(0, 0));
  CALL(dstu_box384_publickey_from_bytes(0, 0));
  CALL(dstu_box384_publickey_bytes(0, 0));
  CALL(dstu_box384_seal(0, 0, 0, 0, 0, 0));
  CALL(dstu_box384_open(0, 0, 0, 0, 0, 0));
  CALL(dstu_box384_sealed_len(0, 0));
  CALL(dstu_box384_seal_stream(0, 0, 0));
  CALL(dstu_box384_open_stream(0, 0, 0));
  CALL(dstu_box512_secretkey_generate(0));
  CALL(dstu_box512_secretkey_from_bytes(0, 0));
  CALL(dstu_box512_secretkey_bytes(0, 0));
  CALL(dstu_box512_publickey_from_bytes(0, 0));
  CALL(dstu_box512_publickey_bytes(0, 0));
  CALL(dstu_box512_seal(0, 0, 0, 0, 0, 0));
  CALL(dstu_box512_open(0, 0, 0, 0, 0, 0));
  CALL(dstu_box512_sealed_len(0, 0));
  CALL(dstu_box512_seal_stream(0, 0, 0));
  CALL(dstu_box512_open_stream(0, 0, 0));
  CALL(dstu_box_secretkey_generate(0));
  CALL(dstu_box_secretkey_from_bytes(0, 0));
  CALL(dstu_box_secretkey_bytes(0, 0));
  CALL(dstu_box_publickey_from_bytes(0, 0));
  CALL(dstu_box_publickey_bytes(0, 0));
  CALL(dstu_box_seal(0, 0, 0, 0, 0, 0));
  CALL(dstu_box_open(0, 0, 0, 0, 0, 0));
  CALL(dstu_box_sealed_len(0, 0));
  CALL(dstu_box_seal_stream(0, 0, 0));
  CALL(dstu_box_open_stream(0, 0, 0));
  CALL(dstu_generichash_256(0, 0, 0));
  CALL(dstu_generichash_384(0, 0, 0));
  CALL(dstu_generichash_512(0, 0, 0));
  CALL(dstu_kupyna256_hasher_update(0, 0, 0));
  CALL(dstu_kupyna256_hasher_finalize(0, 0));
  CALL(dstu_kupyna384_hasher_update(0, 0, 0));
  CALL(dstu_kupyna384_hasher_finalize(0, 0));
  CALL(dstu_kupyna512_hasher_update(0, 0, 0));
  CALL(dstu_kupyna512_hasher_finalize(0, 0));
  CALL(dstu_kdf_master_key_generate(0));
  CALL(dstu_kdf_master_key_bytes(0, 0));
  CALL(dstu_kdf_derive_subkey(0, 0, 0, 0));
  CALL(dstu_key_line_encode(0, 0, 0, 0, 0, 0));
  CALL(dstu_key_line_decode(0, 0, 0, 0, 0, 0));
  CALL(dstu_pwhash_hash_password(0, 0, 0, 0));
  CALL(dstu_pwhash_verify_password(0, 0, 0));
  CALL(dstu_pwhash_derive_key(0, 0, 0, 0, 0));
  CALL(dstu_passphrase_file_check_header(0));
  CALL(dstu_passphrase_file_seal_stream(0, 0, 0, 0));
  CALL(dstu_passphrase_file_open_stream(0, 0, 0, 0));
  CALL(dstu_randombytes_buf(0, 0));
  CALL(dstu_secretbox_key_generate(0));
  CALL(dstu_secretbox_key_bytes(0, 0));
  CALL(dstu_secretbox_seal(0, 0, 0, 0, 0, 0));
  CALL(dstu_secretbox_open(0, 0, 0, 0, 0, 0));
  CALL(dstu_secretstream_key_generate(0));
  CALL(dstu_secretstream_key_bytes(0, 0));
  CALL(dstu_secretstream_push_init(0, 0, 0));
  CALL(dstu_secretstream_push(0, 0, 0, 0, 0, 0, 0));
  CALL(dstu_secretstream_pull(0, 0, 0, 0, 0, 0, 0, 0));
  CALL(dstu_secretstream_file_encryptor_new(0, 0, 0));
  CALL(dstu_secretstream_file_encryptor_seal_chunk(0, 0, 0, 0, 0));
  CALL(dstu_secretstream_file_encryptor_seal_final(0, 0, 0, 0, 0, 0));
  CALL(dstu_secretstream_file_decryptor_feed(0, 0, 0, 0, 0, 0));
  CALL(dstu_secretstream_file_decryptor_finish(0, 0, 0, 0));
  CALL(dstu_selftest());
  CALL(dstu_sign_key_generate(0));
  CALL(dstu_sign_key_from_bytes(0, 0));
  CALL(dstu_sign_key_bytes(0, 0));
  CALL(dstu_verifying_key_to_bytes(0, 0));
  CALL(dstu_sign(0, 0, 0, 0));
  CALL(dstu_sign_digest(0, 0, 0));
  CALL(dstu_verify(0, 0, 0, 0));
  CALL(dstu_verify_digest(0, 0, 0));
  CALL(dstu_sign257_key_generate(0));
  CALL(dstu_sign257_key_from_bytes(0, 0));
  CALL(dstu_sign257_key_bytes(0, 0));
  CALL(dstu_verifying_key257_to_bytes(0, 0));
  CALL(dstu_sign257(0, 0, 0, 0));
  CALL(dstu_sign257_digest(0, 0, 0));
  CALL(dstu_verify257(0, 0, 0, 0));
  CALL(dstu_verify257_digest(0, 0, 0));
  CALL(dstu_sign431_key_generate(0));
  CALL(dstu_sign431_key_from_bytes(0, 0));
  CALL(dstu_sign431_key_bytes(0, 0));
  CALL(dstu_verifying_key431_to_bytes(0, 0));
  CALL(dstu_sign431(0, 0, 0, 0));
  CALL(dstu_sign431_digest(0, 0, 0));
  CALL(dstu_verify431(0, 0, 0, 0));
  CALL(dstu_verify431_digest(0, 0, 0));
  CALL(dstu_stream_key_generate(0));
  CALL(dstu_stream_key_bytes(0, 0));
  CALL(dstu_stream_encrypt(0, 0, 0, 0, 0, 0));
  CALL(dstu_stream_decrypt(0, 0, 0, 0, 0, 0));
  return failed;
}
