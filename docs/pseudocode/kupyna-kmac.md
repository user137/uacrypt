# Kupyna-KMAC (DSTU 7564:2014, annex В) - pseudocode

Read from annex В of the standard's text (draft edition). Checked against the code in T-352
(`docs/DECISIONS.md` D-284). Before that text was available the mode was taken from two
implementations, UAPKI's `dstu7564.c` and Bouncy Castle's `DSTU7564Mac.java` (D-44); both agree with
the annex.

## Construction (В.4)

```
phi(M, K) = H(Pad(K) || Pad(M) || ~K)
```

- `H` is the whole hash of clause 6 with its own padding, whose length field counts everything fed to
  it: `Pad(K)`, `Pad(M)` and `~K`.
- `Pad` is clause 7's padding (`docs/pseudocode/kupyna.md`). The length field of `Pad(K)` is the
  length of `K`, that of `Pad(M)` is the length of `M` alone.
- `~K` is `K` with every bit inverted.

## Parameters (В.3)

| Mode | MAC and key, bits | state `l` |
|---|---|---|
| Kupyna-256(КАП) | 256 | 512 |
| Kupyna-384(КАП) | 384 | 1024 |
| Kupyna-512(КАП) | 512 | 1024 |

The key is as long as the MAC; any other key length is refused. The message is up to `2^96 - 2048`
bits. `Pad(K)` is always one block: 32 + 13 ≤ 64, 48 + 13 ≤ 128, 64 + 13 ≤ 128 bytes.

The result is the last bytes of the state, as in `R_{l,n}`. KMAC-384 is the one whose MAC is
shorter than half the state, so its vector is the one that would show a cut from the wrong end.

## Implementation note

`KupynaCore::update` takes the bytes that `Pad(M)` adds like any other input. The tail of `M` is in
the core's buffer already, so only the new bytes go in. One function computes the padding in all three
places.

## Tests

- В.5: `crates/dstu-core/tests/vectors/kupyna-kmac/kmac-{256,384,512}.json`, one message per size.
- Every message length from 0 to 300 bytes, against `H` over the three parts joined by the test:
  `mac_of_every_length_is_the_hash_of_the_three_parts` in `hazmat/kupyna_kmac.rs`.
