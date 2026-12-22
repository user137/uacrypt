"""crypto_secretstream: encrypt/decrypt a file incrementally, chunk by chunk, via the file-like
SecretStreamEncryptor/SecretStreamDecryptor wrapper (docs/DECISIONS.md D-118). The wire format
matches `uacrypt encrypt`/`decrypt` exactly - a file this writes is decryptable by the `uacrypt`
CLI and vice versa. Neither the plaintext nor the encrypted file is ever whole in memory.

Run: python examples/secretstream_file.py
"""

import filecmp
import tempfile
from pathlib import Path

import dstu_core as d


def main() -> None:
    key = d.secretstream_keygen()

    with tempfile.TemporaryDirectory() as tmp:
        plain_path = Path(tmp) / "message.txt"
        encrypted_path = Path(tmp) / "message.enc"
        decrypted_path = Path(tmp) / "message.dec"
        with plain_path.open("wb") as f:
            for _ in range(1000):
                f.write(b"a message spread across more than one 8 KiB chunk\n")

        with (
            plain_path.open("rb") as inp,
            encrypted_path.open("wb") as out,
            d.SecretStreamEncryptor(key, out) as enc,
        ):
            while chunk := inp.read(64 * 1024):
                enc.write(chunk)

        # A cut or damaged file shows only when its bad chunk is reached: use the plaintext only
        # after the loop ends without an exception.
        with (
            encrypted_path.open("rb") as inp,
            d.SecretStreamDecryptor(key, inp) as dec,
            decrypted_path.open("wb") as out,
        ):
            for chunk in dec:
                out.write(chunk)

        assert filecmp.cmp(plain_path, decrypted_path, shallow=False)
        print(
            f"{plain_path.stat().st_size} bytes -> {encrypted_path.stat().st_size} bytes on disk, "
            "round-tripped OK"
        )


if __name__ == "__main__":
    main()
