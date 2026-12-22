# Strumok (DSTU 8845:2019) - pseudocode

Read from clause 7 of the standard's own text (a library scan, `docs/papers/`, not committed); clause
numbers below are the standard's. Checked against the code clause by clause in T-352
(`docs/DECISIONS.md` D-284). First transcribed from the designers' paper `docs/papers/Strumok.pdf`,
whose text extraction lost a few signs. `oracles/strumok-dstu8845/strumok.c` and UAPKI's `dstu8845.c`
are verify-only cross-checks (`docs/ORACLES.md`).

## Parameters

- Words are 64 bits. The state is `S_i = (s, r)`: 16 register words `s_0 .. s_15` and two words
  `r_1, r_2`.
- The key is 256 or 512 bits, the IV always 256 bits.
- Register feedback: `f(x) = x^16 + x^13 + α^-1·x^11 + α` over GF(2^64). GF(2^64) is built over GF(2^8)
  (modulus `0x11D`, as in Kalyna) with the root `α` of `g(z)`.

Three functions: `Init(K, IV)` gives `S_0`, `Next(S_i, mode)` gives `S_{i+1}`, `Strm(S_i)` gives the
64-bit keystream word `Z_i`.

## `Init(K, IV)` (7.2)

`¬` inverts every bit. The words are numbered so that the last one, `K_3`, `K_7` or `IV_3`, is the most
significant. In the byte strings of the API, word 0 is the first 8 bytes, little-endian; annex Д fixes
that order.

| | 256-bit key | 512-bit key |
|---|---|---|
| s15 | ¬K0 | K0 |
| s14 | K1 | ¬K1 |
| s13 | ¬K2 | K2 |
| s12 | K3 | K3 |
| s11 | K0 | ¬K7 |
| s10 | ¬K1 | K5 |
| s9 | K2 | ¬K6 |
| s8 | K3 | K4 ⊕ IV3 |
| s7 | ¬K0 | ¬K0 |
| s6 | ¬K1 | K1 |
| s5 | K2 ⊕ IV3 | K2 ⊕ IV2 |
| s4 | K3 | K3 |
| s3 | K0 ⊕ IV2 | K4 ⊕ IV1 |
| s2 | K1 ⊕ IV1 | K5 |
| s1 | K2 | K6 |
| s0 | K3 ⊕ IV0 | K7 ⊕ IV0 |

The loaded state is `S_-33`, with `r_1 = r_2 = 0`. Then:

```
S_-1 = Next^32(S_-33, INIT)              // 32 steps, no output
S_0  = Next(S_-1, NORMAL)                // one more step, no output
```

## `Next(S_i, mode)` (7.3)

Everything on the right is the state **before** the step.

```
r2' = T(r1)
r1' = r2 +64 s13                         // the old r2
s_j' = s_{j+1}                           j = 0 .. 14
s15' = α·s0 ⊕ α^-1·s11 ⊕ s13             // NORMAL
s15' = FSM(s15, r1, r2) ⊕ α·s0 ⊕ α^-1·s11 ⊕ s13     // INIT
```

The code keeps the 16 words in a ring and moves an index instead of the words. Its variables `r0` and
`r1` are the standard's `r_1` and `r_2`.

## `Strm(S_i)` (7.4)

```
Z_i = FSM(s15, r1, r2) ⊕ s0
```

## `FSM(x, y, z)` (7.5)

```
FSM(x, y, z) = (x +64 y) ⊕ z             // +64: addition modulo 2^64
```

## `T(w)` (7.6)

Each byte `w_j`, `w_0` the least significant, goes through S-box `j mod 4`, the four of Kalyna and Kupyna;
then the 8 bytes, as one column, through their linear layer. As tables:
`T(w) = T_0[w_0] ⊕ T_1[w_1] ⊕ .. ⊕ T_7[w_7]` (annex В).

## Multiplication by `α` and `α^-1` (7.7, 7.8)

```
α·w    = (w << 8) ⊕ Mulα[w >> 56]
α^-1·w = (w >> 8) ⊕ Mulα^-1[w & 0xFF]
```

The two 256-entry tables are in annex Г.

## Tests

- Annex Д, all 8 examples: `official_annex_d_vectors` in `crates/dstu-core/tests/strumok.rs`. A wrong
  old or new `r_2`, a lost or extra start step, `α` and `α^-1` swapped, XOR in place of the addition and an
  IV word in the wrong place each turn them red.
- Every entry of the ten tables is derived by unit tests in `hazmat/strumok.rs` (T-316, D-263).
- `tests/vectors/strumok/*.json`: UAPKI's examples and two from Держспецзв'язку (D-15, D-104).
