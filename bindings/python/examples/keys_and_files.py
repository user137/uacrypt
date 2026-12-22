"""Four jobs with real files: keep a key in a file, encrypt with a passphrase, encrypt to a public
key, sign a large file. No file is ever whole in memory, and `uacrypt` can use every file made here.

Run: python examples/keys_and_files.py [an empty directory to leave the files in]
"""

import os
import sys
import tempfile
from pathlib import Path
from typing import BinaryIO

import dstu_core as d

BUFFER_BYTES = 64 * 1024


def create_private(path: Path) -> BinaryIO:
    # Never replaces a file that is already there. Only the owner can read the new one; on Windows the
    # mode does nothing, and the rights come from the folder.
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    return os.fdopen(os.open(path, flags, 0o600), "wb")


def save_key(path: Path, kind: str, key: bytes) -> None:
    with create_private(path) as f:
        f.write(d.key_line_encode(kind, key))


def load_key(path: Path, kind: str) -> bytes:
    # Refuses a damaged file and a key of another kind.
    return d.key_line_decode(kind, path.read_bytes())


def copy_into(enc: d.SecretStreamEncryptor, source: Path) -> None:
    with source.open("rb") as f:
        while chunk := f.read(BUFFER_BYTES):
            enc.write(chunk)


def save_decrypted(dec: d.SecretStreamDecryptor, target: Path) -> None:
    # A cut or damaged file shows only when its bad chunk is reached, so the plaintext gets its real
    # name after the last chunk is checked.
    part = target.with_name(target.name + ".part")
    out = create_private(part)
    try:
        with out as f:
            for chunk in dec:
                f.write(chunk)
        part.replace(target)
    except BaseException:
        part.unlink(missing_ok=True)
        raise


def key_in_a_file(folder: Path, report: Path) -> None:
    save_key(folder / "symmetric.key", "symmetric", d.secretstream_keygen())

    key = load_key(folder / "symmetric.key", "symmetric")
    with (
        (folder / "report.enc").open("wb") as out,
        d.SecretStreamEncryptor(key, out) as enc,
    ):
        copy_into(enc, report)
    print("saved a key, loaded it and encrypted a file with it")


def passphrase(folder: Path, report: Path) -> None:
    # Each side runs Argon2id once: about a second and 256 MiB of memory.
    secret = b"correct horse battery staple"
    with (
        (folder / "report.pass").open("wb") as out,
        d.SecretStreamEncryptor.for_passphrase(secret, out) as enc,
    ):
        copy_into(enc, report)

    with (
        (folder / "report.pass").open("rb") as inp,
        d.SecretStreamDecryptor.for_passphrase(secret, inp) as dec,
    ):
        save_decrypted(dec, folder / "report.from-pass")
    print("encrypted and decrypted a file with a passphrase")


def to_a_public_key(folder: Path, report: Path) -> None:
    secret_key = d.box384_keygen()
    save_key(folder / "box-secret.key", "box384-secret", secret_key)
    save_key(
        folder / "box-public.key", "box384-public", d.box384_public_key(secret_key)
    )

    # The sender needs the public key only.
    public_key = load_key(folder / "box-public.key", "box384-public")
    with (
        (folder / "report.box").open("wb") as out,
        d.SecretStreamEncryptor.for_box384(public_key, out) as enc,
    ):
        copy_into(enc, report)

    with (
        (folder / "report.box").open("rb") as inp,
        d.SecretStreamDecryptor.for_box384(
            load_key(folder / "box-secret.key", "box384-secret"), inp
        ) as dec,
    ):
        save_decrypted(dec, folder / "report.from-box")
    print("encrypted a file to a public key and decrypted it with the secret key")


def hash_file(path: Path) -> bytes:
    hasher = d.Kupyna256Hasher()
    with path.open("rb") as f:
        while chunk := f.read(BUFFER_BYTES):
            hasher.update(chunk)
    return hasher.finalize()


def sign_a_large_file(folder: Path, report: Path) -> None:
    signing_key = d.sign257_keygen()
    verifying_key = d.sign257_verifying_key(signing_key)
    save_key(folder / "sign-secret.key", "sign257-secret", signing_key)
    save_key(folder / "sign-public.key", "sign257-public", verifying_key)

    signature = d.sign257_digest(signing_key, hash_file(report))
    (folder / "report.sig").write_bytes(signature)

    if not d.sign257_verify_digest(verifying_key, hash_file(report), signature):
        raise SystemExit("the signature does not match the file")
    print("hashed a file in parts, signed the hash and verified the signature")


def run(folder: Path) -> None:
    report = folder / "report.bin"
    with report.open("wb") as f:
        for number in range(20001):
            f.write(b"line %05d of a report\n" % number)

    key_in_a_file(folder, report)
    passphrase(folder, report)
    to_a_public_key(folder, report)
    sign_a_large_file(folder, report)


def main() -> None:
    if len(sys.argv) > 1:
        run(Path(sys.argv[1]))
    else:
        with tempfile.TemporaryDirectory() as tmp:
            run(Path(tmp))


if __name__ == "__main__":
    main()
