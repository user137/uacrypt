"""Type stub for the compiled extension (T-336).

`mypy.stubtest` checks names and signatures against the built module; the types are kept by hand.
"""

from typing import final

__all__ = [
    "AUTH_KEY_BYTES",
    "AUTH_TAG_BYTES",
    "BOX384_CLASSICAL_SECURITY_BITS",
    "BOX384_OPEN_MIN_OVERHEAD",
    "BOX384_OPEN_STREAM_PREFIX_BYTES",
    "BOX384_PUBLIC_KEY_BYTES",
    "BOX384_SEAL_STREAM_PREFIX_BYTES",
    "BOX384_SECRET_KEY_BYTES",
    "BOX512_CLASSICAL_SECURITY_BITS",
    "BOX512_OPEN_MIN_OVERHEAD",
    "BOX512_OPEN_STREAM_PREFIX_BYTES",
    "BOX512_PUBLIC_KEY_BYTES",
    "BOX512_SEAL_STREAM_PREFIX_BYTES",
    "BOX512_SECRET_KEY_BYTES",
    "BOX_CLASSICAL_SECURITY_BITS",
    "BOX_OPEN_MIN_OVERHEAD",
    "BOX_OPEN_STREAM_PREFIX_BYTES",
    "BOX_PUBLIC_KEY_BYTES",
    "BOX_SEAL_STREAM_PREFIX_BYTES",
    "BOX_SECRET_KEY_BYTES",
    "GENERICHASH256_BYTES",
    "GENERICHASH384_BYTES",
    "GENERICHASH512_BYTES",
    "KDF_CONTEXT_BYTES",
    "KDF_KEY_BYTES",
    "KDF_SUBKEY_BYTES",
    "PASSPHRASE_FILE_HEADER_BYTES",
    "PASSPHRASE_FILE_SEAL_STREAM_PREFIX_BYTES",
    "PWHASH_INTERACTIVE",
    "PWHASH_KEY_BYTES",
    "PWHASH_MODERATE",
    "PWHASH_SALT_BYTES",
    "PWHASH_SENSITIVE",
    "PWHASH_STR_BYTES",
    "SECRETBOX_KEY_BYTES",
    "SECRETBOX_OVERHEAD",
    "SECRETSTREAM_CHUNK_BYTES",
    "SECRETSTREAM_FILE_PREFIX_BYTES",
    "SECRETSTREAM_HEADER_BYTES",
    "SECRETSTREAM_KEY_BYTES",
    "SECRETSTREAM_MAX_RECORD_BYTES",
    "SECRETSTREAM_RECORD_OVERHEAD_BYTES",
    "SECRETSTREAM_TAG_BYTES",
    "SECRETSTREAM_TAG_FINAL",
    "SECRETSTREAM_TAG_MESSAGE",
    "SECRETSTREAM_TAG_PUSH",
    "SECRETSTREAM_TAG_REKEY",
    "SIGN257_CLASSICAL_SECURITY_BITS",
    "SIGN257_DIGEST_BYTES",
    "SIGN257_PRIVATE_KEY_BYTES",
    "SIGN257_PUBLIC_KEY_BYTES",
    "SIGN257_SIGNATURE_BYTES",
    "SIGN431_CLASSICAL_SECURITY_BITS",
    "SIGN431_DIGEST_BYTES",
    "SIGN431_PRIVATE_KEY_BYTES",
    "SIGN431_PUBLIC_KEY_BYTES",
    "SIGN431_SIGNATURE_BYTES",
    "SIGN_CLASSICAL_SECURITY_BITS",
    "SIGN_DIGEST_BYTES",
    "SIGN_PRIVATE_KEY_BYTES",
    "SIGN_PUBLIC_KEY_BYTES",
    "SIGN_SIGNATURE_BYTES",
    "STREAM_KEY_BYTES",
    "STREAM_OVERHEAD",
    "DstuError",
    "Kupyna256Hasher",
    "Kupyna384Hasher",
    "Kupyna512Hasher",
    "SecretStreamFileDecryptor",
    "SecretStreamFileEncryptor",
    "SecretStreamPullState",
    "SecretStreamPushState",
    "auth",
    "auth_keygen",
    "auth_verify",
    "box384_keygen",
    "box384_open",
    "box384_public_key",
    "box384_seal",
    "box512_keygen",
    "box512_open",
    "box512_public_key",
    "box512_seal",
    "box_keygen",
    "box_open",
    "box_public_key",
    "box_seal",
    "generichash_hash256",
    "generichash_hash384",
    "generichash_hash512",
    "kdf_derive_subkey",
    "kdf_keygen",
    "key_line_decode",
    "key_line_encode",
    "pwhash_derive_key",
    "pwhash_hash_password",
    "pwhash_verify_password",
    "randombytes_buf",
    "secretbox_keygen",
    "secretbox_open",
    "secretbox_seal",
    "secretstream_keygen",
    "self_test",
    "sign257_digest",
    "sign257_keygen",
    "sign257_message",
    "sign257_verify",
    "sign257_verify_digest",
    "sign257_verifying_key",
    "sign431_digest",
    "sign431_keygen",
    "sign431_message",
    "sign431_verify",
    "sign431_verify_digest",
    "sign431_verifying_key",
    "sign_digest",
    "sign_keygen",
    "sign_message",
    "sign_verify",
    "sign_verify_digest",
    "sign_verifying_key",
    "stream_decrypt",
    "stream_encrypt",
    "stream_keygen",
]

AUTH_KEY_BYTES: int
AUTH_TAG_BYTES: int
BOX384_CLASSICAL_SECURITY_BITS: int
BOX384_OPEN_MIN_OVERHEAD: int
BOX384_OPEN_STREAM_PREFIX_BYTES: int
BOX384_PUBLIC_KEY_BYTES: int
BOX384_SEAL_STREAM_PREFIX_BYTES: int
BOX384_SECRET_KEY_BYTES: int
BOX512_CLASSICAL_SECURITY_BITS: int
BOX512_OPEN_MIN_OVERHEAD: int
BOX512_OPEN_STREAM_PREFIX_BYTES: int
BOX512_PUBLIC_KEY_BYTES: int
BOX512_SEAL_STREAM_PREFIX_BYTES: int
BOX512_SECRET_KEY_BYTES: int
BOX_CLASSICAL_SECURITY_BITS: int
BOX_OPEN_MIN_OVERHEAD: int
BOX_OPEN_STREAM_PREFIX_BYTES: int
BOX_PUBLIC_KEY_BYTES: int
BOX_SEAL_STREAM_PREFIX_BYTES: int
BOX_SECRET_KEY_BYTES: int
GENERICHASH256_BYTES: int
GENERICHASH384_BYTES: int
GENERICHASH512_BYTES: int
KDF_CONTEXT_BYTES: int
KDF_KEY_BYTES: int
KDF_SUBKEY_BYTES: int
PASSPHRASE_FILE_HEADER_BYTES: int
PASSPHRASE_FILE_SEAL_STREAM_PREFIX_BYTES: int
PWHASH_INTERACTIVE: int
PWHASH_KEY_BYTES: int
PWHASH_MODERATE: int
PWHASH_SALT_BYTES: int
PWHASH_SENSITIVE: int
PWHASH_STR_BYTES: int
SECRETBOX_KEY_BYTES: int
SECRETBOX_OVERHEAD: int
SECRETSTREAM_CHUNK_BYTES: int
SECRETSTREAM_FILE_PREFIX_BYTES: int
SECRETSTREAM_HEADER_BYTES: int
SECRETSTREAM_KEY_BYTES: int
SECRETSTREAM_MAX_RECORD_BYTES: int
SECRETSTREAM_RECORD_OVERHEAD_BYTES: int
SECRETSTREAM_TAG_BYTES: int
SECRETSTREAM_TAG_FINAL: int
SECRETSTREAM_TAG_MESSAGE: int
SECRETSTREAM_TAG_PUSH: int
SECRETSTREAM_TAG_REKEY: int
SIGN257_CLASSICAL_SECURITY_BITS: int
SIGN257_DIGEST_BYTES: int
SIGN257_PRIVATE_KEY_BYTES: int
SIGN257_PUBLIC_KEY_BYTES: int
SIGN257_SIGNATURE_BYTES: int
SIGN431_CLASSICAL_SECURITY_BITS: int
SIGN431_DIGEST_BYTES: int
SIGN431_PRIVATE_KEY_BYTES: int
SIGN431_PUBLIC_KEY_BYTES: int
SIGN431_SIGNATURE_BYTES: int
SIGN_CLASSICAL_SECURITY_BITS: int
SIGN_DIGEST_BYTES: int
SIGN_PRIVATE_KEY_BYTES: int
SIGN_PUBLIC_KEY_BYTES: int
SIGN_SIGNATURE_BYTES: int
STREAM_KEY_BYTES: int
STREAM_OVERHEAD: int

class DstuError(Exception): ...

@final
class Kupyna256Hasher:
    def __new__(cls) -> Kupyna256Hasher: ...
    def update(self, data: bytes) -> None: ...
    def finalize(self) -> bytes: ...

@final
class Kupyna384Hasher:
    def __new__(cls) -> Kupyna384Hasher: ...
    def update(self, data: bytes) -> None: ...
    def finalize(self) -> bytes: ...

@final
class Kupyna512Hasher:
    def __new__(cls) -> Kupyna512Hasher: ...
    def update(self, data: bytes) -> None: ...
    def finalize(self) -> bytes: ...

@final
class SecretStreamFileDecryptor:
    def __new__(cls, key: bytes) -> SecretStreamFileDecryptor: ...
    @staticmethod
    def box_open(secret_key: bytes, prefix: bytes) -> SecretStreamFileDecryptor: ...
    @staticmethod
    def box384_open(secret_key: bytes, prefix: bytes) -> SecretStreamFileDecryptor: ...
    @staticmethod
    def box512_open(secret_key: bytes, prefix: bytes) -> SecretStreamFileDecryptor: ...
    @staticmethod
    def passphrase_open(
        header: bytes, passphrase: bytes
    ) -> SecretStreamFileDecryptor: ...
    def next_len(self) -> int: ...
    def feed(self, data: bytes) -> bytes: ...
    def finish(self) -> bytes: ...

@final
class SecretStreamFileEncryptor:
    def __new__(cls, key: bytes) -> SecretStreamFileEncryptor: ...
    @staticmethod
    def box_seal(public_key: bytes) -> SecretStreamFileEncryptor: ...
    @staticmethod
    def box384_seal(public_key: bytes) -> SecretStreamFileEncryptor: ...
    @staticmethod
    def box512_seal(public_key: bytes) -> SecretStreamFileEncryptor: ...
    @staticmethod
    def passphrase_seal(passphrase: bytes) -> SecretStreamFileEncryptor: ...
    @property
    def prefix(self) -> bytes: ...
    def seal_chunk(self, chunk: bytes) -> bytes: ...
    def seal_final(self, last: bytes) -> bytes: ...

@final
class SecretStreamPullState:
    def __new__(cls, key: bytes, header: bytes) -> SecretStreamPullState: ...
    def is_finalized(self) -> bool: ...
    def pull(
        self, tag_byte: int, ciphertext: bytes, auth_tag: bytes
    ) -> tuple[int, bytes]: ...

@final
class SecretStreamPushState:
    def __new__(cls, key: bytes) -> SecretStreamPushState: ...
    @property
    def header(self) -> bytes: ...
    def is_finalized(self) -> bool: ...
    def push(self, tag: int, plaintext: bytes) -> tuple[bytes, bytes]: ...

def auth(key: bytes, message: bytes) -> bytes: ...
def auth_keygen() -> bytes: ...
def auth_verify(key: bytes, message: bytes, tag: bytes) -> None: ...
def box384_keygen() -> bytes: ...
def box384_open(secret_key: bytes, sealed: bytes) -> bytes: ...
def box384_public_key(secret_key: bytes) -> bytes: ...
def box384_seal(public_key: bytes, message: bytes) -> bytes: ...
def box512_keygen() -> bytes: ...
def box512_open(secret_key: bytes, sealed: bytes) -> bytes: ...
def box512_public_key(secret_key: bytes) -> bytes: ...
def box512_seal(public_key: bytes, message: bytes) -> bytes: ...
def box_keygen() -> bytes: ...
def box_open(secret_key: bytes, sealed: bytes) -> bytes: ...
def box_public_key(secret_key: bytes) -> bytes: ...
def box_seal(public_key: bytes, message: bytes) -> bytes: ...
def generichash_hash256(message: bytes) -> bytes: ...
def generichash_hash384(message: bytes) -> bytes: ...
def generichash_hash512(message: bytes) -> bytes: ...
def kdf_derive_subkey(master_key: bytes, subkey_id: int, context: bytes) -> bytes: ...
def kdf_keygen() -> bytes: ...
def key_line_decode(expected_kind: str, line: bytes) -> bytes: ...
def key_line_encode(kind: str, key: bytes) -> bytes: ...
def pwhash_derive_key(password: bytes, salt: bytes, strength: int = 1) -> bytes: ...
def pwhash_hash_password(password: bytes, strength: int = 1) -> str: ...
def pwhash_verify_password(password: bytes, hash: str) -> bool: ...
def randombytes_buf(size: int) -> bytes: ...
def secretbox_keygen() -> bytes: ...
def secretbox_open(key: bytes, sealed: bytes) -> bytes: ...
def secretbox_seal(key: bytes, plaintext: bytes) -> bytes: ...
def secretstream_keygen() -> bytes: ...
def self_test() -> None: ...
def sign257_digest(signing_key: bytes, digest: bytes) -> bytes: ...
def sign257_keygen() -> bytes: ...
def sign257_message(signing_key: bytes, message: bytes) -> bytes: ...
def sign257_verify(verifying_key: bytes, message: bytes, signature: bytes) -> bool: ...
def sign257_verify_digest(
    verifying_key: bytes, digest: bytes, signature: bytes
) -> bool: ...
def sign257_verifying_key(signing_key: bytes) -> bytes: ...
def sign431_digest(signing_key: bytes, digest: bytes) -> bytes: ...
def sign431_keygen() -> bytes: ...
def sign431_message(signing_key: bytes, message: bytes) -> bytes: ...
def sign431_verify(verifying_key: bytes, message: bytes, signature: bytes) -> bool: ...
def sign431_verify_digest(
    verifying_key: bytes, digest: bytes, signature: bytes
) -> bool: ...
def sign431_verifying_key(signing_key: bytes) -> bytes: ...
def sign_digest(signing_key: bytes, digest: bytes) -> bytes: ...
def sign_keygen() -> bytes: ...
def sign_message(signing_key: bytes, message: bytes) -> bytes: ...
def sign_verify(verifying_key: bytes, message: bytes, signature: bytes) -> bool: ...
def sign_verify_digest(
    verifying_key: bytes, digest: bytes, signature: bytes
) -> bool: ...
def sign_verifying_key(signing_key: bytes) -> bytes: ...
def stream_decrypt(key: bytes, sealed: bytes) -> bytes: ...
def stream_encrypt(key: bytes, plaintext: bytes) -> bytes: ...
def stream_keygen() -> bytes: ...
