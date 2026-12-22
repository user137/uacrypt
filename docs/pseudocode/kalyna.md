# Kalyna (DSTU 7624:2014) - pseudocode

Read from the standard's own text (draft edition, `docs/papers/`, not committed), clause 6 and annexes
А and Б; clause numbers and letters below are the standard's. Checked against the code clause by
clause in T-352 (`docs/DECISIONS.md` D-284). First transcribed from the designers' paper
`docs/papers/Kalyna.pdf`, whose section numbers differ and **whose Greek letters mean other things**
(its `κ` is the addition modulo 2^64, here `η`). `oracles/kalyna-reference/kalyna.c` is a verify-only
cross-check (`docs/ORACLES.md`). The modes are described in the module docs of `hazmat/kalyna_*.rs`
and in `kalyna-ccm.md`.

## Parameters (6.1, table 6.1)

| Variant | block `l` | key `k` | iterations `t` | columns `c` |
|---|---|---|---|---|
| 128/128 | 128 | 128 | 10 | 2 |
| 128/256 | 128 | 256 | 14 | 2 |
| 256/256 | 256 | 256 | 14 | 4 |
| 256/512 | 256 | 512 | 18 | 4 |
| 512/512 | 512 | 512 | 18 | 8 |

The state is an 8×`c` byte matrix `G = (g[i][j])`, row `i`, column `j`, filled by columns (6.2).

## Building blocks

- **η^(K)** (6.3.2): add the round key modulo 2^64, column by column, little-endian.
- **π'** (6.3.3): `g[i][j] = π_(i mod 4)(g[i][j])`, the four S-boxes of annex А.
- **τ** (6.3.4): rotate row `i` right by `⌊i·l / 512⌋` elements.
- **ψ** (6.3.5): `w[i][j] = (v >>> i) ⊗ G_j` over GF(2^8) modulo `0x11D`,
  `v = (01, 01, 05, 01, 08, 06, 07, 04)`.
- **κ^(K)** (6.3.6): XOR the round key.

Their inverses are 6.4.2-6.4.5: subtraction modulo 2^64, the inverse S-boxes, rotation left, and the
vector `(AD, 95, 76, A8, 2F, 49, D7, CA)`. κ is its own inverse.

## Encryption (6.3.1)

The standard writes a composition, applied right to left:
`T = η^(K_t) ∘ ψ ∘ τ ∘ π' ∘ (∏ κ^(K_v) ∘ ψ ∘ τ ∘ π') ∘ η^(K_0)`, `v = 1 .. t-1`. In order of execution:

```
state = η(state, K_0)                    // modulo 2^64
for v in 1 .. t-1:
    state = ψ(τ(π'(state)))              // S-boxes, then rows, then the linear layer
    state = κ(state, K_v)                // XOR
state = ψ(τ(π'(state)))
state = η(state, K_t)                    // modulo 2^64
```

## Decryption (6.4.1)

```
state = η⁻¹(state, K_t)
for v in t-1 .. 1:
    state = π'⁻¹(τ⁻¹(ψ⁻¹(state)))
    state = κ(state, K_v)
state = π'⁻¹(τ⁻¹(ψ⁻¹(state)))
state = η⁻¹(state, K_0)
```

## Round keys (6.5)

**Auxiliary key `Kσ`** (6.5.1). `Kα = Kω = K` for `k = l`; `Kα || Kω = K` for `k = 2l`.

```
state = (l + k) / 64 + 1, an l-bit little-endian number
state = ψ(τ(π'(η(state, Kα))))
state = ψ(τ(π'(κ(state, Kω))))
Kσ    = ψ(τ(π'(η(state, Kα))))
```

**Even indices** `i = 0, 2, .., t` (6.5.2):

```
φ_i   = η(Kσ, ϑ << (i / 2))              // ϑ = 0x00010001..0001, l bits; modulo 2^64 per column
state = the key part for i, below
state = ψ(τ(π'(η(state, φ_i))))
state = ψ(τ(π'(κ(state, φ_i))))
K_i   = η(state, φ_i)
```

`i / 2` is at most 9, so the shifted constant never leaves its 16-bit lane, and shifting each column
is the same as shifting all `l` bits.

| | key part |
|---|---|
| `k = l` | `K >>> 32·i` |
| `k = 2l`, `i` a multiple of 4 | the first `l` bits of `K >>> 16·i` |
| `k = 2l`, other even `i` | the last `l` bits of `K >>> 64·⌊i/4⌋` |

`>>>` is a cyclic shift, and every amount above is a multiple of 64 bits. So the code keeps the key as
64-bit words and turns the whole ring by one word per step: per even key when `k = l`, per pair of
even keys when `k = 2l`. (The paper prints the sign as `⊞`; that left a doubt here for as long as the
standard's text was missing.)

**Odd indices** `i = 1, 3, .., t-1` (6.5.3): `K_i = K_{i-1} <<< (3l/4 - 24)` bits. In the
little-endian byte array this is a rotation left by `l/32 + 3` bytes, 7, 11 or 19.

## Padding (annex Б)

A 1 bit, then `(l - 1 - N) mod l` zero bits; always added where a mode calls for it, a whole block
when `N` is a multiple of `l` (Б.2). Removing it fails on a string of zeros and on an empty result (Б.3).
CMAC, GCM, GMAC, CCM and KW-p say themselves when they pad (D-204, D-205, D-206, D-243).

## Tests

Annex В for all five variants: `crates/dstu-core/tests/vectors/kalyna/*.json`. One block passes
through every step above, and no step here depends on a rare value of the state, so the vectors are
enough for the cipher. That does not hold for the modes: see D-282 and `docs/test-catalog.md`.
