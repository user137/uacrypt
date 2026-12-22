# Compatibility with other DSTU implementations

`dstu-core` implements the DSTU standards as written. Where another implementation reads a clause
differently, we follow the standard's text and its own worked examples, and record the difference
here. We don't copy the other implementation's behaviour.

Compared against:

- **UAPKI**: `library/uapkic/src/dstu7624.c` (vendored under `oracles/uapki/`), the one-shot
  `encrypt_gmac` path. Its self-test vectors are the annex examples of DSTU 7624:2014. Evidence comes
  from `dstu-core` ≤ 0.3, a line-by-line port of that file, run on the same inputs before this
  change. That is uapkic 2.0.2, the version in every tagged UAPKI release up to v2.0.17.
- **UAPKI 2.0.3**: uapkic as rewritten on 2026-09-29 (`deffe4a`, "Fix Kalyna GCM, GMAC and CCM
  modes"), not yet in a tagged release. Built from `master` `0bf2b68` and run directly against
  `dstu-core` on Kalyna-128/128 only (2026-10-03); `dstu7624_self_test` passes. Re-run on `master`
  `37039b1` (2026-10-18): same results, except that an empty CMAC message is now rejected (`62a1bdf`).
- **Bouncy Castle**: `bcprov-jdk18on` 1.85 (`KGCMBlockCipher`, `KGMac`, `KCCMBlockCipher`,
  `DSTU7624Mac`), run directly.
- **Standard**: DSTU 7624:2014 (draft edition), DSTU 7564:2014 (draft edition), DSTU 4145-2002,
  DSTU 9041:2020.

"Same" means byte-identical output on the tested inputs. Details and citations are in
[DECISIONS.md](DECISIONS.md) D-204–D-206.

## Kalyna (DSTU 7624:2014) modes

| Mode | Input class | dstu-core | UAPKI ≤ 2.0.2 | UAPKI 2.0.3 | Bouncy Castle 1.85 |
|---|---|---|---|---|---|
| Block cipher, ECB, CBC, CFB, OFB, CTR, XTS, KW | annex В examples | standard | same | same (self-test) | same where tested |
| KW-p | `\|M\| + l/2` not block-aligned (all annex В.11 examples) | standard (`kalyna_kw_p`, T-253) | same `encrypt_kw` code (read, not run) | same (run: 4/4 annex vectors) | no padded mode |
| KW-p | `\|M\| + l/2` block-aligned (DSTU 9041 `l(p)=384`) | Б.2 pads a full block (D-241) | same `encrypt_kw` code (read, not run) | no padding block: 96 bytes where the text gives 128 (run on Г.2's `M'`) | no padded mode |
| KW-p unwrap | a padding `wrap` does not produce | refused as an integrity error (D-243) | strips trailing zeros, length field unchecked (read) | same code (read) | - |
| GCM / GMAC | AAD and ciphertext block-aligned, not both empty (all annex examples) | standard | same | same | same |
| GCM / GMAC | AAD **and** data both empty | rejected (§12.1: AAD and data must not both be empty) | accepted: the tag is `E_K(0)`, the GHASH key itself | rejected | same as UAPKI ≤ 2.0.2 |
| GCM / GMAC | AAD not block-aligned | `0x80` pad, true length (§12.2) | zero pad | same as dstu-core | zero pad |
| GCM | ciphertext not block-aligned | `0x80` pad, true length | `0x80` pad, **padded** length | same as dstu-core | zero pad, true length |
| CCM | AAD and plaintext block-aligned (annex В.9) | standard | same | same | same |
| CCM | empty AAD | flag bit 7 = 0, `B = T(G1)` | bit 7 = 1, extra G2 block | bit 7 = 0, `B = G1` read literally (no `T`), so the tag differs | same as dstu-core when the plaintext is block-aligned; differs otherwise |
| CCM | plaintext not block-aligned (e.g. annex В.9.2) | standard | same | same | **differs**: fails annex В.9.2 |
| CCM | `AAD mod l > l/8 − N_Б` (e.g. 13–15 bytes for a 128-bit block) | G2 per §13.2 | shorter G2 | same as dstu-core | different G2 layout |
| CCM | AAD not block-aligned, otherwise | standard | same | same | differs (`len‖AAD‖0`, not `len‖0‖AAD`) |
| CCM | empty plaintext | rejected (outside §13.1's domain) | accepted | rejected | accepted |
| CTR | the low half of the counter wraps, probability about blocks / 2^(l/2) per message | high half kept (§7.2, D-282) | carry goes on into the high half (read) | same as ≤ 2.0.2 (read) | same as UAPKI (read) |
| GCM | the counter carries out of its low 64 bits, about blocks / 2^64 | carry through the low half (§12.3, D-282) | carry dropped at 64 bits, right for a 128-bit block only (read) | same as dstu-core (read) | carry through the whole block (read) |
| CCM | the low half of the counter wraps | high half kept (§13.3, D-282) | carry goes on into the high half (read) | same as dstu-core (read) | carry through the whole block (read) |
| CMAC | message not block-aligned (annex В.5.2) | standard | same | same | throws |
| CMAC | security (any input) | not EUF-CMA: `MAC(0^l ‖ Y) = E_K(Y)`; `hazmat` only, removed from `uacrypt` (T-298, D-247) | same | same | same (aligned branch) |
| CMAC | empty message | rejected (outside §9's domain) | `MAC(ε) = MAC(0^l)` | rejected (`62a1bdf`, 2026-10-06) | `MAC(ε) = MAC(0^l)` |

Practical consequence: for GCM/GMAC/CCM with arbitrary-length data, UAPKI ≤ 2.0.2, Bouncy Castle and
dstu-core produce different tags, so tags exchanged between them only verify on block-aligned inputs.
UAPKI 2.0.3 matches dstu-core on every tested GCM/GMAC/CCM input except CCM with an empty AAD, where
it reads §13.2's "B = G1" literally (D-205 (b) explains why we read it as `T(G1)`).

`crypto_secretbox`, `crypto_secretstream` and `crypto_box` use Kalyna-GCM with a non-block-aligned
internal AAD, so their output is not reproducible with UAPKI ≤ 2.0.2's or Bouncy Castle's GCM. That
doesn't matter for them: these are this library's own formats, not a standard interchange format.

## Kupyna (DSTU 7564:2014)

| Function | dstu-core | UAPKI | Bouncy Castle |
|---|---|---|---|
| Kupyna-256/512 (byte input, annex Б examples) | standard | same | same where tested |
| Kupyna-384 (annex Б, N = 760) | standard, `crypto_generichash::Kupyna384` (T-254, T-339) | - | same (`DSTU7564Digest(384)`) |
| Kupyna-48/304 (annex Б) | rightmost bytes of the 256/512 cores match; no public API | - | - |
| Kupyna-KMAC 256/384/512 (annex В.5) | standard | same | same |

## DSTU 4145-2002

The curve parameters for `m = 163`, `m = 257` and `m = 431` (annex Г) match the standard exactly.

| Point | Standard | dstu-core | Ukrainian signed documents (UAPKI, IIT) |
|---|---|---|---|
| Order in the signature | §5.10: `D = S \|\| R`, each half padded with zeros on the senior side | standard, big-endian: `BE(s) \|\| BE(r)` (D-286) | `LE(r) \|\| LE(s)`, that is `D` with its bytes reversed |
| Empty message | outside the domain (§12 step 5, §13 step 6: `L_T > 0`) | signed and verified | not checked |
| Per-signature secret `e` | random (§6.1, §6.3) | derived from the key and the message (D-46) | not checked |

To convert a dstu-core signature for a Ukrainian document, reverse all its bytes. For `m = 257` first drop
the leading byte of each half, which is always zero: ours are 33 bytes, theirs 32, so 66 bytes become 64.
A signature made by dstu-core 0.9.0 or earlier has its halves the other way round. This was derived from the formats and not yet
tried on a real document (T-318). The second row is an open decision of the project owner
([DECISIONS.md](DECISIONS.md) D-284).

## DSTU 9041:2020

No other implementation is available to compare with, so this compares the standard's text with its own
worked examples (annex Г).

| Point | Text | Examples | dstu-core |
|---|---|---|---|
| Key-wrap input, `l(p)` 256 and 512 | `M'` (clause 11 step 14) | `M' \|\| 0^l`, one block more | the examples |
| Key-wrap padding, `l(p)` 384 | DSTU 7624 §15.4 | Г.2: a padding that fits no clause | the text (D-241) |
| Reason for a refusal | "invalid ciphertext" and "invalid hash value" differ | the same | one error, so that a caller learns nothing about which check failed |
| `r = p - 1`; a point outside the subgroup of `P` | not excluded by clause 12 | - | refused (D-248) |
| Hash function | any, named by `i_H` | Kupyna-256 | Kupyna-256 only |

`crypto_box*` is a format of this library on top of clause 11, not an exchange format of the standard.
