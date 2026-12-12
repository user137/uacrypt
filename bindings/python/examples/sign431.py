"""crypto_sign431 (DSTU 4145 m=431, T-338): generate a signing keypair, sign a message,
verify it.

Run: python examples/sign431.py
"""

import dstu_core as d


def main() -> None:
    signing_key = d.sign431_keygen()
    verifying_key = d.sign431_verifying_key(signing_key)

    message = b"a message whose origin and integrity matter"
    signature = d.sign431_message(signing_key, message)
    assert d.sign431_verify(verifying_key, message, signature)
    print(f"signed and verified a {len(message)}-byte message")

    if not d.sign431_verify(verifying_key, b"a different message", signature):
        print("signature over a different message correctly rejected")


if __name__ == "__main__":
    main()
