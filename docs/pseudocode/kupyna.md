# Kupyna (DSTU 7564:2014) - pseudocode

Read from the standard's own text (draft edition, `docs/papers/`, not committed), clauses 5-8 and
annex А; clause numbers below are the standard's. Checked against the code clause by clause in T-352
(`docs/DECISIONS.md` D-284). First transcribed from the designers' paper `docs/papers/Kupyna.pdf`,
whose section numbers and Greek letters are different; `oracles/kupyna-reference/kupyna.c` is a
verify-only cross-check (`docs/ORACLES.md`).

## Parameters (clause 5, clause 6, table 8.1)

| Hash length `n`, bits | state `l` | iterations `t` | columns `c` |
|---|---|---|---|
| 8 ≤ n ≤ 256 | 512 | 10 | 8 |
| 256 < n ≤ 512 | 1024 | 14 | 16 |

`n` is a multiple of 8. The recommended modes are Kupyna-256, Kupyna-384 and Kupyna-512. The state is
an 8×`c` byte matrix `G = (g[i][j])`, filled and read by columns (clause 8.1).

## Padding (clause 7)

Every message is padded, whatever its length. For `N` bits, `0 ≤ N ≤ 2^96 - 1`:

```
padded = M || 1 || 0^d || N as 96 bits, little-endian        d = (-N - 97) mod l
```

For whole bytes: `0x80`, zero bytes, then 12 bytes of length. The length field and `0x80` take 13
bytes, so from 52 bytes (`l = 512`) or 116 bytes (`l = 1024`) in the last block on, the padding needs
one more block.

## Structure (clause 6)

```
h_0 = IV
h_v = T⊕(h_{v-1} xor m_v) xor T+(m_v) xor h_{v-1}            v = 1 .. k
H   = R_{l,n}(T⊕(h_k) xor h_k)
```

- `IV = 1 << 510` for `l = 512`, `1 << 1023` for `l = 1024`. Written with the most significant byte
  first, that is a first byte of `0x40` or `0x80` and zeros, i.e. `l / 8`.
- `R_{l,n}` returns the `n` senior bits of the block. Here the bytes count from the junior one, so
  those are the **last** `n / 8` bytes. Hence Kupyna-384's digest is the last 48 bytes of Kupyna-512's.

The two items number the bytes in opposite orders. Annex Б's printed intermediate states and
digests, which the tests reproduce, fix both readings.

## `T⊕` and `T+` (clause 8.1)

`t` iterations, `v = 0 .. t-1`. The composition is applied right to left: the constant first.

```
T⊕ iteration:  ψ ∘ τ ∘ π' ∘ κ_v
T+ iteration:  ψ ∘ τ ∘ π' ∘ η_v
```

- **κ_v** (8.2), addition of the constant modulo 2: column `j` is XORed with
  `ω_j = ((j << 4) xor v, 0, 0, 0, 0, 0, 0, 0)`; only its first byte changes.
- **η_v** (8.2), addition modulo 2^64: column `j`, as a little-endian 64-bit number, plus
  `ς_j = (0xF3, 0xF0, 0xF0, 0xF0, 0xF0, 0xF0, 0xF0, ((c - 1 - j) << 4) xor v)`, first byte junior.
- **π'** (8.3), S-boxes: `g[i][j] = π_(i mod 4)(g[i][j])`, annex А. The same four as Kalyna's.
- **τ** (8.4), permutation: row `i` is rotated right by `i` for `i = 0 .. 6`; row 7 by 7
  (`l = 512`) or 11 (`l = 1024`).
- **ψ** (8.5), linear layer: `w[i][j] = (v >>> i) ⊗ G_j` over GF(2^8) modulo `0x11D`,
  `v = (01, 01, 05, 01, 08, 06, 07, 04)`. The same as Kalyna's.

## Tests

- Annex Б: `crates/dstu-core/tests/vectors/kupyna/*.json`; its bit-length examples, with every
  intermediate state, in `annex-b-bit-level.json`.
- Padding at every message length, and a length above 64 bits, against clause 7's formula written
  independently: `padding_formula_tests` in `hazmat/kupyna.rs`.
