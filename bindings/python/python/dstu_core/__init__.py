"""Python bindings for dstu-core (Ukrainian DSTU cryptographic standards).

Not independently audited. See the root project's docs/SECURITY.md and
docs/DECISIONS.md for the full threat model and per-construction status
(docs/bindings-strategy.md T-49).
"""

import warnings as _warnings

from ._dstu_core import (
    AUTH_KEY_BYTES,
    AUTH_TAG_BYTES,
    BOX384_CLASSICAL_SECURITY_BITS,
    BOX384_OPEN_MIN_OVERHEAD,
    BOX384_OPEN_STREAM_PREFIX_BYTES,
    BOX384_PUBLIC_KEY_BYTES,
    BOX384_SEAL_STREAM_PREFIX_BYTES,
    BOX384_SECRET_KEY_BYTES,
    BOX512_CLASSICAL_SECURITY_BITS,
    BOX512_OPEN_MIN_OVERHEAD,
    BOX512_OPEN_STREAM_PREFIX_BYTES,
    BOX512_PUBLIC_KEY_BYTES,
    BOX512_SEAL_STREAM_PREFIX_BYTES,
    BOX512_SECRET_KEY_BYTES,
    BOX_CLASSICAL_SECURITY_BITS,
    BOX_OPEN_MIN_OVERHEAD,
    BOX_OPEN_STREAM_PREFIX_BYTES,
    BOX_PUBLIC_KEY_BYTES,
    BOX_SEAL_STREAM_PREFIX_BYTES,
    BOX_SECRET_KEY_BYTES,
    GENERICHASH256_BYTES,
    GENERICHASH512_BYTES,
    KDF_CONTEXT_BYTES,
    KDF_KEY_BYTES,
    KDF_SUBKEY_BYTES,
    PASSPHRASE_FILE_HEADER_BYTES,
    PASSPHRASE_FILE_SEAL_STREAM_PREFIX_BYTES,
    PWHASH_INTERACTIVE,
    PWHASH_KEY_BYTES,
    PWHASH_MODERATE,
    PWHASH_SALT_BYTES,
    PWHASH_SENSITIVE,
    PWHASH_STR_BYTES,
    SECRETBOX_KEY_BYTES,
    SECRETBOX_OVERHEAD,
    SECRETSTREAM_CHUNK_BYTES,
    SECRETSTREAM_FILE_PREFIX_BYTES,
    SECRETSTREAM_HEADER_BYTES,
    SECRETSTREAM_KEY_BYTES,
    SECRETSTREAM_MAX_RECORD_BYTES,
    SECRETSTREAM_RECORD_OVERHEAD_BYTES,
    SECRETSTREAM_TAG_BYTES,
    SECRETSTREAM_TAG_FINAL,
    SECRETSTREAM_TAG_MESSAGE,
    SECRETSTREAM_TAG_PUSH,
    SECRETSTREAM_TAG_REKEY,
    SIGN257_CLASSICAL_SECURITY_BITS,
    SIGN257_DIGEST_BYTES,
    SIGN257_PRIVATE_KEY_BYTES,
    SIGN257_PUBLIC_KEY_BYTES,
    SIGN257_SIGNATURE_BYTES,
    SIGN_CLASSICAL_SECURITY_BITS,
    SIGN_DIGEST_BYTES,
    SIGN_PRIVATE_KEY_BYTES,
    SIGN_PUBLIC_KEY_BYTES,
    SIGN_SIGNATURE_BYTES,
    STREAM_KEY_BYTES,
    STREAM_OVERHEAD,
    DstuError,
    Kupyna256Hasher,
    Kupyna512Hasher,
    SecretStreamFileDecryptor,
    SecretStreamFileEncryptor,
    SecretStreamPullState,
    SecretStreamPushState,
    auth,
    auth_keygen,
    auth_verify,
    box384_keygen,
    box384_open,
    box384_public_key,
    box384_seal,
    box512_keygen,
    box512_open,
    box512_public_key,
    box512_seal,
    box_keygen,
    box_open,
    box_public_key,
    box_seal,
    generichash_hash256,
    generichash_hash512,
    kdf_derive_subkey,
    kdf_keygen,
    pwhash_derive_key,
    pwhash_hash_password,
    pwhash_verify_password,
    randombytes_buf,
    secretbox_keygen,
    secretbox_open,
    secretbox_seal,
    secretstream_keygen,
    self_test,
    sign257_digest,
    sign257_keygen,
    sign257_message,
    sign257_verify,
    sign257_verify_digest,
    sign257_verifying_key,
    stream_decrypt,
    stream_encrypt,
    stream_keygen,
)
from ._dstu_core import (
    sign_digest as _sign_digest,
)
from ._dstu_core import (
    sign_keygen as _sign_keygen,
)
from ._dstu_core import (
    sign_message as _sign_message,
)
from ._dstu_core import (
    sign_verify as _sign_verify,
)
from ._dstu_core import (
    sign_verify_digest as _sign_verify_digest,
)
from ._dstu_core import (
    sign_verifying_key as _sign_verifying_key,
)
from .secretstream import (
    _DEPRECATED as _DEPRECATED_STREAM_CLASSES,
)
from .secretstream import (
    SecretStreamDecryptor,
    SecretStreamEncryptor,
)

_M163_DEPRECATION = (
    "DSTU 4145 m=163 gives about 80-bit security and is deprecated; "
    "use the sign257_* functions for new keys (see docs/SECURITY.md)"
)


def _warn_m163() -> None:
    _warnings.warn(_M163_DEPRECATION, DeprecationWarning, stacklevel=3)


def sign_keygen() -> bytes:
    """Deprecated: m=163 legacy signing key (about 80-bit security). Use sign257_keygen."""
    _warn_m163()
    return _sign_keygen()


def sign_verifying_key(signing_key: bytes) -> bytes:
    """Deprecated: m=163 legacy verifying key. Use sign257_verifying_key."""
    _warn_m163()
    return _sign_verifying_key(signing_key)


def sign_message(signing_key: bytes, message: bytes) -> bytes:
    """Deprecated: m=163 legacy signature. Use sign257_message."""
    _warn_m163()
    return _sign_message(signing_key, message)


def sign_verify(verifying_key: bytes, message: bytes, signature: bytes) -> bool:
    """Deprecated: m=163 legacy verification. Use sign257_verify."""
    _warn_m163()
    return _sign_verify(verifying_key, message, signature)


def sign_digest(signing_key: bytes, digest: bytes) -> bytes:
    """Deprecated: m=163 legacy signature over a 32-byte digest. Use sign257_digest."""
    _warn_m163()
    return _sign_digest(signing_key, digest)


def sign_verify_digest(verifying_key: bytes, digest: bytes, signature: bytes) -> bool:
    """Deprecated: m=163 legacy verification over a 32-byte digest. Use sign257_verify_digest."""
    _warn_m163()
    return _sign_verify_digest(verifying_key, digest, signature)


# T-335/D-276: names from before the shared API spec; they still work and warn, for one release.
_RENAMED = {
    "selftest": "self_test",
    "kupyna256": "generichash_hash256",
    "kupyna512": "generichash_hash512",
    "PWHASH_SALTBYTES": "PWHASH_SALT_BYTES",
}


def __getattr__(name: str) -> object:
    if name in _RENAMED:
        new = _RENAMED[name]
        _warnings.warn(
            f"{name} is deprecated; use {new}", DeprecationWarning, stacklevel=2
        )
        return globals()[new]
    if name in _DEPRECATED_STREAM_CLASSES:
        new, cls = _DEPRECATED_STREAM_CLASSES[name]
        _warnings.warn(
            f"{name} is deprecated; use {new}", DeprecationWarning, stacklevel=2
        )
        return cls
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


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
    "SIGN_CLASSICAL_SECURITY_BITS",
    "SIGN_DIGEST_BYTES",
    "SIGN_PRIVATE_KEY_BYTES",
    "SIGN_PUBLIC_KEY_BYTES",
    "SIGN_SIGNATURE_BYTES",
    "STREAM_KEY_BYTES",
    "STREAM_OVERHEAD",
    "DstuError",
    "Kupyna256Hasher",
    "Kupyna512Hasher",
    "SecretStreamDecryptor",
    "SecretStreamEncryptor",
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
    "generichash_hash512",
    "kdf_derive_subkey",
    "kdf_keygen",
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
