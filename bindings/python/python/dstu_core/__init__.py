"""Python bindings for dstu-core (Ukrainian DSTU cryptographic standards).

Not independently audited. See the root project's docs/SECURITY.md and
docs/DECISIONS.md for the full threat model and per-construction status
(docs/bindings-strategy.md T-49).
"""

import warnings as _warnings

from ._dstu_core import (
    BOX384_CLASSICAL_SECURITY_BITS,
    BOX384_OPEN_STREAM_PREFIX_BYTES,
    BOX512_CLASSICAL_SECURITY_BITS,
    BOX512_OPEN_STREAM_PREFIX_BYTES,
    BOX_CLASSICAL_SECURITY_BITS,
    BOX_OPEN_STREAM_PREFIX_BYTES,
    PASSPHRASE_FILE_HEADER_BYTES,
    PWHASH_INTERACTIVE,
    PWHASH_MODERATE,
    PWHASH_SALTBYTES,
    PWHASH_SENSITIVE,
    SECRETSTREAM_TAG_FINAL,
    SECRETSTREAM_TAG_MESSAGE,
    SECRETSTREAM_TAG_PUSH,
    SECRETSTREAM_TAG_REKEY,
    SIGN257_CLASSICAL_SECURITY_BITS,
    SIGN_CLASSICAL_SECURITY_BITS,
    DstuError,
    Kupyna256Hasher,
    Kupyna512Hasher,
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
    kdf_derive_subkey,
    kdf_keygen,
    kupyna256,
    kupyna512,
    pwhash_derive_key,
    pwhash_hash_password,
    pwhash_verify_password,
    randombytes_buf,
    secretbox_keygen,
    secretbox_open,
    secretbox_seal,
    secretstream_keygen,
    selftest,
    sign257_keygen,
    sign257_message,
    sign257_verify,
    sign257_verifying_key,
    stream_decrypt,
    stream_encrypt,
    stream_keygen,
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
    sign_verifying_key as _sign_verifying_key,
)
from .secretstream import (
    Box384Decryptor,
    Box384Encryptor,
    Box512Decryptor,
    Box512Encryptor,
    BoxDecryptor,
    BoxEncryptor,
    PassphraseDecryptor,
    PassphraseEncryptor,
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


__all__ = [
    "BOX384_CLASSICAL_SECURITY_BITS",
    "BOX384_OPEN_STREAM_PREFIX_BYTES",
    "BOX512_CLASSICAL_SECURITY_BITS",
    "BOX512_OPEN_STREAM_PREFIX_BYTES",
    "BOX_CLASSICAL_SECURITY_BITS",
    "BOX_OPEN_STREAM_PREFIX_BYTES",
    "PASSPHRASE_FILE_HEADER_BYTES",
    "PWHASH_INTERACTIVE",
    "PWHASH_MODERATE",
    "PWHASH_SALTBYTES",
    "PWHASH_SENSITIVE",
    "SECRETSTREAM_TAG_FINAL",
    "SECRETSTREAM_TAG_MESSAGE",
    "SECRETSTREAM_TAG_PUSH",
    "SECRETSTREAM_TAG_REKEY",
    "SIGN257_CLASSICAL_SECURITY_BITS",
    "SIGN_CLASSICAL_SECURITY_BITS",
    "Box384Decryptor",
    "Box384Encryptor",
    "Box512Decryptor",
    "Box512Encryptor",
    "BoxDecryptor",
    "BoxEncryptor",
    "DstuError",
    "Kupyna256Hasher",
    "Kupyna512Hasher",
    "PassphraseDecryptor",
    "PassphraseEncryptor",
    "SecretStreamDecryptor",
    "SecretStreamEncryptor",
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
    "kdf_derive_subkey",
    "kdf_keygen",
    "kupyna256",
    "kupyna512",
    "pwhash_derive_key",
    "pwhash_hash_password",
    "pwhash_verify_password",
    "randombytes_buf",
    "secretbox_keygen",
    "secretbox_open",
    "secretbox_seal",
    "secretstream_keygen",
    "selftest",
    "sign257_keygen",
    "sign257_message",
    "sign257_verify",
    "sign257_verifying_key",
    "sign_keygen",
    "sign_message",
    "sign_verify",
    "sign_verifying_key",
    "stream_decrypt",
    "stream_encrypt",
    "stream_keygen",
]
