# Performance

Canonical home for this project's benchmark numbers, methodology, and comparisons against other
implementations. `docs/DECISIONS.md` D-23 records *why* benchmarking exists at all and links here
rather than duplicating the numbers; update this file, not D-23, when new numbers are measured.

**Fused-vs-`small-tables` numbers live separately**, in `docs/resource-profiles.md` - that's an
internal resource-profile trade-off (`docs/DECISIONS.md` D-35/D-38/D-39), not a cross-implementation
comparison, so it doesn't belong in this file's scope.

## Why this is tracked at all

Performance is not a footnote for these algorithms. Kalyna's own design paper states high software
performance was a co-equal requirement alongside security in Ukraine's National Public
Cryptographic Competition (`docs/papers/Kalyna.pdf`), and cipher/hash design literature generally
treats throughput as a first-class, load-bearing property, not an afterthought — see e.g. the
comparative benchmarking tradition behind eSTREAM, SHA-3, and the AES competition itself, and
`docs/papers/Speed_of_modern_stream_ciphers.pdf` in this project's own paper collection. A
misuse-resistant library that's also unusably slow just pushes people back toward an unaudited,
faster alternative — so this project tracks its own numbers deliberately, not as an afterthought.

## Methodology

- **Rust**: `cargo bench -p dstu-core --bench kalyna --bench kupyna --bench strumok` (`criterion`
  0.8, `docs/DECISIONS.md` D-23). Release-profile, `std::hint::black_box` around every benchmarked call
  so the optimizer can't elide it.
- **C comparisons**: one-off timing harnesses, built with `gcc -O2` for a fair optimization-level
  comparison, run on the same machine on the same day. Each measures many iterations of a single
  encrypt/hash/keystream call (key schedule/init done once outside the timed loop, matching how the
  Rust benches and each C implementation's own natural API boundary work) and reports mean
  nanoseconds per call. **Not committed to this repo by default** (see "Reproducing" below) — the
  rationale (a lot of scaffolding for something that isn't run again regularly) held until this
  mode/oracle pairing was actually rebuilt and rerun multiple times in one week (T-131/T-133/T-138).
  **First exception, 2026-07-26 (`docs/DECISIONS.md` D-83)**: the Kalyna-CMAC vs. UAPKI wrapper is now
  committed at `tests/oracle-harness/uapki-cmac-bench/cmac_bench.c` (source only — the DLL/import
  lib it links against are downloaded/built fresh per its own doc-comment recipe, same "vendor
  nothing prebuilt" posture `oracles/` already has). The other 8 modes' UAPKI comparisons remain
  scratch-only/rebuilt-fresh for now — promote a mode to committed the same way if it starts getting
  rebuilt repeatedly, don't do it preemptively for a mode measured once.
- **Not a rigorous academic benchmark suite**: no CPU pinning, no isolated core, no disabled
  frequency scaling — real numbers from a real development machine, useful for relative comparison
  and regression tracking, not for citing as an authoritative cycles-per-byte figure. Ratios between
  implementations (the "Nx faster/slower" figures below) are far more robust than any single
  absolute number, since machine load affects all of them together.
- **10 MiB is now a mandatory message size for every binary-level (process) comparison table**,
  not an ad hoc addition (policy made explicit 2026-07-26, user-requested) — every mode that takes a
  variable-length message must include a 10 MiB row/column going forward, in addition to whatever
  smaller sizes that mode's own table already tracks. Rationale unchanged from when this was first
  added: at 10 MiB, per-call setup cost (key schedule, process spawn already amortized via
  `--iterations`) is negligible next to the actual bulk-throughput work, so it isolates steady-state
  MB/s from initialization noise better than the smaller 64 B/1 KB/64 KB points the "Results"
  section's older tables still carry. **Exempt, and why** (matching the existing "10 MiB
  re-measurement pass" section's own list, not a new carve-out): `kalyna-block` (single block only,
  no variable-length mode exists for it), `kalyna-kw` (`MAX_R = 20` blocks, `docs/DECISIONS.md` D-55 - key
  material, not a general message), `kalyna-gmac` (measured at exactly one block by design, D-57's
  UAPKI multi-block streaming-bug workaround — an oracle limitation, not an architectural one on
  this project's own side), `kalyna-ccm` (`MAX_PLAINTEXT_LEN = 255` bytes, a real cap in this
  implementation). **CMAC is not exempt** — it authenticates an arbitrary-length message the same
  way GCM/XTS do, and already has a published 10 MiB row.
- **A benchmark comparison must match the *regime* of what it's timing, not just the dominant
  primitive underneath it** (policy made explicit 2026-08-06, user-requested, T-179's `crypto_box`
  addendum). If the construction under test is a full sealed-box/envelope operation over an
  arbitrary-length message (KEM + KDF + bulk symmetric encryption, not a bare scalar multiplication
  or block-cipher call), the comparison binary must be doing the same kind of full operation — e.g.
  `openssl cms -encrypt`/`-decrypt` with an EC recipient for a hybrid public-key seal/open, not
  `openssl speed ecdh`'s bare scalar-multiplication loop. A primitive-level table (matching just the
  dominant cost) is still useful and can stay published alongside, but it does not substitute for a
  same-regime one once a full-construction comparison is possible — see DSTU 9041/`crypto_box`'s two
  tables below for the pattern to repeat for any future asymmetric construction.
- **Byte-identity-verified UAPKI comparison is now the standard for every future binary-level
  table** (policy made explicit 2026-07-26, established by T-131/D-78's CMAC/XTS wrapper rebuild —
  a "`uacrypt`-only, no UAPKI column, wrapper not rebuilt" table is a stopgap, not an acceptable
  final state, going forward). Concretely, before publishing a new or refreshed comparison table for
  any mode: (1) build or extend a small C wrapper against the pinned official prebuilt `uapkic.dll`
  (`gendef`/`dlltool` import lib, no CMake needed — D-71/D-78's method) mirroring `uacrypt`'s own
  file-based CLI shape for that mode; (2) byte-diff the wrapper's output against the real `uacrypt`
  binary for the same key/nonce-or-tweak/input, every variant, every direction, **before trusting
  any timing** — a number from an unverified wrapper is two programs possibly doing different work
  at different speeds, not a comparison (T-133's standing check, first applied this way in D-78);
  (3) time both binaries back-to-back in the same session with nothing else CPU-heavy running (a
  contemporaneous Miri run once produced a spurious +4.9% "regression" this way — discarded, not
  published, see D-77's narrative). Tables measured before this policy (block/CCM/GCM/GMAC/KW as of
  2026-07-26) are not retroactively invalidated, but their `uacrypt`-only re-runs should be paired
  with a real UAPKI column the next time that mode's table is touched, not left permanently
  `uacrypt`-only.
- **Both directions are now standard, not just the forward one** (policy made explicit 2026-07-26,
  user-requested — a one-sided table was found to be the norm up to this point and is being
  corrected going forward): every mode's binary-level table must measure `decrypt` alongside
  `encrypt` (`kalyna-block`/`kalyna-ccm`/`kalyna-gcm`/`kalyna-xts`), `verify` alongside `compute`
  (`kalyna-cmac`/`kalyna-gmac`), and `unwrap` alongside `wrap` (`kalyna-kw`) — not just whichever
  single direction happened to be measured first. **Exempt, and why**: Strumok's `apply_keystream`
  is its own inverse (XOR-based, encrypt and decrypt are the literal same operation) — measuring a
  second "direction" would just be re-measuring the same function, not new information. Kupyna has
  no inverse direction to measure (a hash has no decrypt).

**Dev machine**: AMD Ryzen 5 PRO 4650U (6 cores / 12 threads, ~2.1 GHz base), Windows 11 Pro. All
UAPKI/Oliynykov/outspace comparison numbers below are from this machine only - those oracles
aren't built on the Raspberry Pi (see below), so it contributes no comparison columns, only this
project's own numbers.

**Raspberry Pi**: Raspberry Pi 5 Model B, Broadcom BCM2712 / ARM Cortex-A76 (4 cores, 2.4 GHz),
Debian 12 (bookworm), `aarch64-unknown-linux-gnu` - the ARM/Linux hardware rig `docs/TASKS.md` "Testing
& hardening" tracks (`.claude.local.md` has access details). Added 2026-07-22 to check this
project's own numbers across a genuinely different CPU architecture, not just a different OS.

**Recorded**: 2026-07-22 (dev machine); 2026-07-22, later the same day (Raspberry Pi, once the rig
existed).

## Implementations compared

| | What it is | Optimization posture |
|---|---|---|
| **This project** (`dstu_core`) | Rust, `hazmat` layer | Correctness-first MVP: shared S-box/MDS tables (D-13), but no combined/merged tables, no SIMD; Strumok's original literal 16-word shift register (D-18) was replaced by a ring buffer 2026-07-22 (D-26), and `apply_keystream` gained a batched/fixed-index 128-byte bulk path 2026-07-27 (T-135, D-86) — this table's "Strumok uses a literal shift register" framing is stale and superseded, kept only as the historical record of D-18's original tradeoff |
| **Oliynykov reference C** (`oracles/kalyna-reference`, `oracles/kupyna-reference`) | The designers' own reference implementation | Optimizes for auditability/clarity, not speed — confirmed by reading the source: `MixColumns` in `kupyna-reference/kupyna.c` computes `GF(2^8)` multiplication via an 8-iteration bit-serial loop (`MultiplyGF`), no precomputed table anywhere |
| **UAPKI** (`oracles/uapki`, `library/uapkic`) | A real, state-expertise-pedigree PKI library (D-16) | Production-optimized: combined S-box+permutation tables, no correctness/speed tradeoff made in this project's favor |
| **outspace/dstu8845** | Unofficial Strumok-only implementation (D-15) | Optimized — a rotating buffer plus a batched, fixed-index 128-byte bulk path (`next_stream_full_crypt`); this project matched both (D-26, then T-135/D-86), closing most of the former gap |

Kalyna/Kupyna official test vectors matched Oliynykov's reference and Bouncy Castle already
(D-13/D-10); UAPKI's own self-test data matched this project's vectors too (D-16). These are
already-trusted oracles for correctness — this is the same set of implementations, measured for
speed instead.

## Results (historical - superseded by "Binary-level comparison" below, see D-34)

**Superseded 2026-07-22, see `docs/DECISIONS.md` D-34**: this whole section is in-process `criterion`
numbers - useful at the time for tracking each optimization's progress commit-by-commit, but no
longer this project's cross-implementation comparison method. Kept for the historical record of
what was tried and in what order (D-27 through D-30's incremental fixes), not deleted, but **"##
Binary-level (process) comparison" further below is now the single canonical comparison** - a
built CLI run as a real process, MB/s only, every implementation, every platform measured. Do not
cite the tables in this section as a current performance claim.

### Kalyna (single-block encrypt, nanoseconds — lower is better)

**Updated 2026-07-22 after D-28** (full S-box+shift+MDS fusion for encrypt, see below) — D-27
figures kept for the record. **All figures in this table: AMD Ryzen 5 PRO 4650U (dev machine) only**
— this is a historical optimization-progress snapshot predating the Raspberry Pi rig, see the
block-only table further below for the cross-CPU comparison:

| Variant | Before D-27 | After D-27 | **After D-28** | UAPKI |
|---|---|---|---|---|
| 128-128 | 4606 | 2354 | **1041** | 222 |
| 128-256 | 6284 | 2999 | **1283** | 261 |
| 256-256 | 11412 | 5443 | **1956** | 578 |
| 256-512 | 14031 | 6645 | **2296** | 663 |
| 512-512 | 27223 | 12735 | **4006** | 879 |

**After D-28: ~3.4-4.9x slower than UAPKI (was ~10.6-14.5x)** — decrypt (not fused this pass, see
below) improved too, ~36-40%, purely from the key schedule sharing the now-fused `encipher_round`.
Oliynykov's reference C is excluded from this and the other performance tables below — it's a
correctness oracle (auditability-first, not speed-optimized, see "Implementations compared" above),
not a relevant performance baseline.

**Updated again 2026-07-22 after D-29** (`ExpandedKey` — key schedule cached across calls instead
of redone every time). **All figures in this table: AMD Ryzen 5 PRO 4650U only** (also predates the
Pi rig):

| Variant, block-only (schedule cached) | This project | UAPKI |
|---|---|---|
| 128-128 encrypt | **133 ns** | 222 ns |
| 128-128 decrypt | 433 ns | 222 ns |
| 256-256 encrypt | **268 ns** | 578 ns |
| 256-256 decrypt | 1435 ns | 578 ns |
| 512-512 encrypt | **568 ns** | 879 ns |
| 512-512 decrypt | 3934 ns | 879 ns |

**Encrypt, with the schedule cached, is now *faster* than UAPKI across every variant measured** —
the raw `encrypt` function (schedule redone every call) is still the ~3.4-4.9x-slower number above;
`ExpandedKey` is the API a caller doing more than one block under the same key should use, and is
also the API any future mode of operation (D-05) will need regardless of speed, to avoid redoing
the schedule per block. Decrypt (not fused yet at this point) was 3.2-6.9x slower than
encrypt-block-only — see D-30, resolved below.

**Updated a third time 2026-07-22 after D-30** (decrypt round fused too — equivalent-inverse-cipher
restructuring, transformed interior round keys):

| Variant, block-only (schedule cached) | This project (Ryzen 5 4650U) | This project (Pi 5 / Cortex-A76) | UAPKI (Ryzen 5 4650U) | UAPKI (Pi 5 / Cortex-A76) |
|---|---|---|---|---|
| 128-128 encrypt | 132 ns | 241 ns | 222 ns | 233 ns |
| 128-128 decrypt | **144 ns** (was 433 ns) | 266 ns | 222 ns | 233 ns |
| 256-256 encrypt | 268 ns | 521 ns | 578 ns | 348 ns |
| 256-256 decrypt | **323 ns** (was 1435 ns) | 572 ns | 578 ns | 348 ns |
| 512-512 encrypt | 573 ns | 1185 ns | 879 ns | 632 ns |
| 512-512 decrypt | **691 ns** (was 3934 ns) | 1268 ns | 879 ns | 632 ns |

**Kalyna decrypt-block-only is now faster than UAPKI across every variant measured too (on the
Ryzen dev machine - see the Pi correction just below the table)** — combined
with D-29's encrypt result, this closes essentially the entire gap to UAPKI for `ExpandedKey`, the
API any real multi-block caller (or future mode of operation) would actually use. The raw one-shot
`decrypt` function (schedule *and* the new key-transform both recomputed every call) is a more
mixed picture: slightly slower for the two smallest variants (the extra `nr-1` key-transform calls
aren't offset by round fusion at low round counts) but substantially faster for the three largest —
an honest tradeoff of the one-shot convenience path, not a regression in the path that matters.
New baseline: `kalyna-decryptfusion-2026-07-22`.

**UAPKI (Pi 5) column added 2026-07-22, after building `library/uapkic` natively on the Pi**
(same pinned commit as the Ryzen build, plain `cmake`/`gcc`, no Windows-specific workaround
needed - see D-33) **specifically so the "beats UAPKI" claim above could be checked cross-
architecture, not just asserted from one machine.** It does not hold on the Pi: **UAPKI is faster
than this project's Kalyna there, by ~1.5-1.9x** (e.g. 512-512: 632 ns vs 1185 ns) - the reverse
of the Ryzen result, where this project wins by ~1.4-1.9x. Same code, same D-28 fusion, opposite
outcome depending on CPU architecture - see D-33 for the fuller writeup and the (untested)
hypotheses for why, since chasing the actual cause is future work, not done here.

### Kupyna (digest, MB/s — higher is better)

**Updated 2026-07-22 after D-28**:

| | 64 B | 1024 B | 65536 B |
|---|---|---|---|
| Before D-27 (256, Ryzen) | 2.17 | 5.26 | 5.85 |
| After D-27 (256, Ryzen) | 5.80 | 13.30 | 14.57 |
| **After D-28** (256, Ryzen) | **39.53** | **91.72** | **98.60** |
| After D-28 (256, Raspberry Pi 5) | 19.04 | 44.00 | 48.13 |
| UAPKI (256, Ryzen) | 29.93 | 88.88 | 95.48 |
| UAPKI (256, Raspberry Pi 5) | 22.94 | 63.94 | 72.61 |
| Before D-27 (512, Ryzen) | 1.26 | 3.44 | 4.10 |
| After D-27 (512, Ryzen) | 3.54 | 8.91 | 10.57 |
| **After D-28** (512, Ryzen) | **26.89** | **69.26** | **80.99** |
| After D-28 (512, Raspberry Pi 5) | 12.29 | 31.18 | 36.92 |
| UAPKI (512, Ryzen) | 18.50 | 74.46 | 85.92 |
| UAPKI (512, Raspberry Pi 5) | 16.82 | 49.53 | 60.53 |

**After D-28: Kupyna-256 is now 1.03-1.45x *faster* than UAPKI (crossed over from ~6.7x slower);
Kupyna-512 is at rough parity (0.93-1.45x, i.e. within ~7% either side)** — the full fusion plus a
correctness/performance fix (see D-28: a runtime `%` by `nb`/`columns` was replaced with a bitmask,
since both are always powers of two but not compile-time constants) closed essentially the entire
gap, far beyond this task's original "2-3x of UAPKI" expectation. **Raspberry Pi rows added
2026-07-22** — this project's own code is ~2.0-2.2x slower than the same code on the Ryzen dev
machine (consistent with Kalyna's ratio above), but **UAPKI's own Pi numbers don't slow down by
nearly as much (~1.2-1.4x vs its Ryzen numbers)** — so on the Pi, UAPKI is actually *faster* than
this project's Kupyna (~1.2-1.6x, e.g. 65536 B/256: 72.61 vs 48.13 MB/s), reversing the "we beat
UAPKI" result that holds on Ryzen. Same flip as Kalyna's, see D-33.

### Strumok (`apply_keystream`, MB/s — higher is better)

**Updated 2026-07-22 after D-26** (ring buffer + precomputed `T0..T7` tables, see below) — figures
before that change are kept for the record, not deleted, since they're the actual measurement the
optimization was checked against:

| | 64 B | 1024 B | 65536 B |
|---|---|---|---|
| This project, before D-26 (256, Ryzen) | 29.36 | 118.67 | 144.27 |
| This project, **after D-26** (256, Ryzen) | 195.86 | 553.58 | **639.47** |
| This project, after D-26 (256, Raspberry Pi 5) | 123.02 | 332.15 | 371.88 |
| outspace (256, Ryzen) | 198.89 | 1461.07 | 2055.05 |
| UAPKI (256, Ryzen) | 132.60 | 442.73 | 588.71 |
| UAPKI (256, Raspberry Pi 5) | 75.07 | 271.63 | 333.80 |
| This project, before D-26 (512, Ryzen) | 30.31 | 115.92 | 145.61 |
| This project, **after D-26** (512, Ryzen) | 198.70 | 545.19 | **639.83** |
| This project, after D-26 (512, Raspberry Pi 5) | 123.17 | 332.12 | 371.25 |
| outspace (512, Ryzen) | 230.29 | 1443.74 | 2131.68 |
| UAPKI (512, Ryzen) | 103.28 | 511.11 | 556.20 |
| UAPKI (512, Raspberry Pi 5) | 94.98 | 278.59 | 326.71 |

**After D-26: now *faster* than UAPKI's Strumok, ~3.2x slower than outspace** (was ~4-5x slower
than UAPKI, ~13-15x slower than outspace, before). **The "~3.2x slower than outspace" figure is
superseded 2026-07-27 by T-135's batched/fixed-index rewrite (`docs/DECISIONS.md` D-86) — the binary-
level gap is now ~1.19-1.25x, see the `strumok-crypt` section's "Updated 2026-07-27" block below.
This table's own in-process 64 B/1024 B/65536 B numbers above were not re-measured this pass, kept
here as the D-26-era historical record.** No naive/reference-grade Strumok implementation
exists to compare against for the "correctness-first" side of this story — see `docs/ORACLES.md`, no
official DSTU 8845 reference implementation is publicly known to exist. **Raspberry Pi rows added
2026-07-22** — this project's own code is ~1.6-1.7x slower than the same code on the Ryzen dev
machine (smaller gap than Kalyna/Kupyna's ~1.8-2.2x above). **Unlike Kalyna/Kupyna, this result
does *not* flip on the Pi**: this project still beats UAPKI there too, by ~1.1-1.6x (e.g. 64 B/256:
123.02 vs 75.07 MB/s) — a smaller margin than Ryzen's ~1.1-1.9x but the same direction. See D-33
for the full cross-architecture writeup, including why Strumok behaves differently from Kalyna/
Kupyna here.

## Binary-level (process) comparison — canonical, see D-34

**This is the only methodology this project uses for cross-implementation performance
comparisons, per `docs/DECISIONS.md` D-34** (added 2026-07-22, after a same-machine discrepancy between
the in-process and binary-level Kupyna numbers surfaced exactly why mixing methods is a problem —
see D-34): a built CLI — `uacrypt` for this project (renamed 2026-07-23 from `dstutool`, D-36 —
same binary, same numbers below, name only), an equivalent thin CLI wrapper with the same
file-based interface for each oracle — run as a real external process, on each machine measured.
**One metric only: MB/s.** No `ns`/op tables, no `wall_ns` tables — process-spawn overhead was
already confirmed negligible once amortized over `N` iterations (tens of milliseconds of one-time
startup vs. the seconds-long timed loop; not re-measured every time since it doesn't change).

Each tool takes `--iterations N` and repeats the same in-memory block/digest/keystream op `N` times
in one process invocation (`--raw-schedule`, where applicable, re-expands the key every iteration;
without it, the key schedule is expanded once before the loop, matching `ExpandedKey`/each C
library's own key-setup-once convention) — this amortizes the one-time process startup over many
operations rather than spawning a process per operation, which would measure OS process creation,
not crypto.

Since 0.5.0 (T-255) the everyday commands' `--help` no longer lists `--iterations`
(`sign`/`verify`/`box-seal`/`box-open`, either curve); the flag is still
accepted there and still prints `iterations=... total_ns=... per_op_ns=... ops_per_s=...` to stderr.
The lower-level `kalyna-*`/`kupyna-digest`/`strumok-crypt` help keeps documenting it.

**Machines**: both the Ryzen 5 PRO 4650U dev machine and the Raspberry Pi 5 (see "Methodology"
above) now have `uacrypt` plus a CLI wrapper for UAPKI built; outspace's Strumok wrapper is built
on both too. Oliynykov's reference C stays excluded from these tables — a deliberate, unchanged
decision (not revisited by moving to a single method): it's a correctness oracle, not a performance
baseline (see "Implementations compared" above).

### Kalyna (`kalyna-block encrypt`/`decrypt`)

MB/s = block size / per-op time (16 bytes for 128-128, 64 bytes for 512-512) — not a
message-length-dependent rate the way Kupyna/Strumok's is, but the same unit for a consistent
table shape. **N = 20000 iterations on both machines:**

| Variant | Direction | Schedule | uacrypt (Ryzen) | UAPKI (Ryzen) | uacrypt (Pi 5) | UAPKI (Pi 5) |
|---|---|---|---|---|---|---|
| 128-128 | encrypt | cached | **125.98** | 79.60 | 44.69 | **87.43** |
| 128-128 | encrypt | raw | **15.09** | 0.92 | **6.71** | 0.32 |
| 128-128 | decrypt | cached | **114.29** | 81.63 | 40.61 | **84.21** |
| 128-128 | decrypt | raw | **10.24** | 0.91 | **5.12** | 0.32 |
| 512-512 | encrypt | cached | 115.94 | **134.45** | 54.05 | **100.00** |
| 512-512 | encrypt | raw | **16.24** | 2.79 | **12.36** | 1.14 |
| 512-512 | decrypt | cached | 95.10 | **125.49** | 49.84 | **100.63** |
| 512-512 | decrypt | raw | **13.00** | 2.84 | **10.31** | 1.14 |

Confirms D-33's in-process finding via the canonical method too: **on the Pi, UAPKI wins the
cached (schedule-cached, real-usage) case** — this project trails by roughly 1.9-2.0x there
(e.g. 512-512 encrypt: 100.00 vs 54.05) — the reverse of the Ryzen result, where this project
leads by ~1.4-1.9x. The *raw* (schedule-redone-every-call) case doesn't flip on either machine:
UAPKI's raw numbers are dramatically worse everywhere (its per-call key setup is expensive), so
this project wins raw on both platforms regardless of the cached-case reversal.

**Reproducing**: `cargo build -p uacrypt --release`, then `target/release/uacrypt hazmat kalyna-block
encrypt --variant <variant> --key <path> --in <path> --out <path> --iterations <N>
[--raw-schedule]`. The UAPKI comparison CLI is a one-off C wrapper (same file interface and flags)
built the same way as this file's other C comparisons — not committed; built fresh on each machine
against `library/uapkic`'s pinned commit (`docs/ORACLES.md`).

**Updated 2026-07-26 (`docs/TASKS.md` T-121, `docs/DECISIONS.md` D-71)**: expanded to all 5 variants (was 2),
Ryzen dev machine only this pass — the Pi rig was out of scope. `N = 20000`. **UAPKI wrapper built
against the official prebuilt `uapkic-v2.0.12` Windows DLL** (`gendef`/`dlltool` import lib, no
CMake — see D-71) instead of a from-source build; cross-checked byte-identical against the real
`uacrypt` release binary before timing. UAPKI's *raw* (schedule-redone-per-call) numbers were not
re-measured for the 3 newly-added variants this pass — only cached-schedule, all 5:

| Variant | Direction | uacrypt cached (MB/s) | UAPKI cached (MB/s) | uacrypt raw (MB/s) |
|---|---|---|---|---|
| 128-128 | encrypt | **108.11** | 86.86 | 14.65 |
| 128-256 | encrypt | 78.05 | **78.20** | 12.05 |
| 256-256 | encrypt | **124.51** | 121.12 | 16.53 |
| 256-512 | encrypt | 97.26 | **107.20** | 14.05 |
| 512-512 | encrypt | 112.48 | **117.26** | 15.94 |

Roughly at parity across all 5 variants at the cached-schedule level (within ~1-10% either way,
narrower than the 2026-07-22 table's ~1.4-1.9x Kalyna lead) — a real, measured difference from the
original 2-variant table, not just more data points: 128-256/256-512/512-512 now show UAPKI
slightly ahead rather than this project leading everywhere. Not root-caused further this session.

**Updated 2026-07-26, `uacrypt`-only re-run after T-128** (const-generic round functions — no UAPKI
column, wrapper not rebuilt this session, T-131), cached schedule, both directions, N = 20000:

| Variant | uacrypt encrypt (MB/s) | uacrypt decrypt (MB/s) | vs. pre-T-128 encrypt row |
|---|---|---|---|
| 128-128 | **219.18** | 192.77 | +102.7% (was 108.11) |
| 128-256 | **160.00** | 142.86 | +105.0% (was 78.05) |
| 256-256 | **146.12** | 164.10 | +17.4% (was 124.51) |
| 256-512 | **113.88** | 125.49 | +17.1% (was 97.26) |
| 512-512 | **139.13** | 102.73 | +23.7% (was 112.48) |

Same `nb=2`-vs-`nb=4`/`nb=8` split T-128's own isolated criterion measurement predicted (~100%+
gain at `nb=2`, ~17-24% at `nb=4`/`nb=8`) — this CLI-level number (includes process/loop overhead
`criterion` doesn't) still tracks the mechanism cleanly.

**UAPKI column rebuilt same day (T-131/D-78 extension, `docs/DECISIONS.md` D-80)** — byte-for-byte
confirmed against the real `uacrypt` binary (both directions, all 5 variants) before timing;
`dstu7624_init_ecb`'s cost is excluded from the timed window here (same convention as GCM/KW/XTS
below, not the GMAC bug described above — this mode was written correctly from the start):

| Variant | uacrypt encrypt (MB/s) | UAPKI encrypt (MB/s) | uacrypt decrypt (MB/s) | UAPKI decrypt (MB/s) |
|---|---|---|---|---|
| 128-128 | **219.18** | 74.07 | **177.78** | 68.67 |
| 128-256 | **158.42** | 55.75 | **137.93** | 60.38 |
| 256-256 | **146.79** | 113.07 | **165.80** | 102.89 |
| 256-512 | **111.50** | 91.69 | **131.15** | 89.64 |
| 512-512 | **137.63** | 107.02 | 97.41 | **121.44** |

uacrypt leads on 9 of 10 cells (encrypt: every variant; decrypt: 4 of 5) — 512-512 decrypt is the
one cell where UAPKI now leads, consistent with the encrypt/decrypt asymmetry described below (this
run's own decrypt numbers differ from the encrypt-only table just above by ~5-8% run-to-run, normal
noise for this benchmark, not a regression). **Encrypt/decrypt asymmetry, same pattern
XTS shows above**: 256-256/256-512 decrypt now runs *faster* than encrypt, while 128-128/128-256/
512-512 keep encrypt ahead — `encipher_round_n`/`fused_inv_round_n` are different code paths
(T-128/D-77), so the two directions were never guaranteed to move by the same amount.

**`cppcrypto` 0.20 column added 2026-08-03** (`docs/DECISIONS.md` D-154, `docs/ORACLES.md` — an
oracle candidate, independence not established/not refuted). No CLI of its own matching this
convention (its `cryptor` tool is hardcoded to Serpent-256), so measured via a small harness calling
its library API directly, matching this table's own conventions exactly: key schedule (`init`)
excluded from the timed window, cached-schedule, N=20000. `uacrypt`'s own numbers re-measured fresh
in the same session (`cargo build -p uacrypt --release` reported no recompilation needed — already
current) rather than reused from the table above:

| Variant | uacrypt encrypt (MB/s) | cppcrypto encrypt (MB/s) | uacrypt decrypt (MB/s) | cppcrypto decrypt (MB/s) |
|---|---|---|---|---|
| 128-128 | 206.20 | **340.33** | 179.52 | **264.89** |
| 128-256 | 146.72 | **247.81** | 132.69 | **201.44** |
| 256-256 | 137.47 | **242.06** | 158.95 | **210.40** |
| 256-512 | 107.84 | **190.25** | 124.56 | **169.07** |
| 512-512 | 133.26 | **175.58** | 99.24 | **164.59** |

**cppcrypto wins all 10 cells**, by roughly 1.3-1.9x — unlike the UAPKI columns above, where the
Ryzen result usually favors `uacrypt`. Correctness confirmed first (`docs/DECISIONS.md` D-154): all
10 official `Kalyna.pdf` vectors matched byte-for-byte before any timing was trusted, per this
project's own standing practice. Not re-measured on the Raspberry Pi — `cppcrypto`'s upstream build
needs `yasm` (x86/x64-only, no ARM target) for the rest of the library even though Kalyna/Kupyna
themselves don't need it, and D-33 already shows a single-platform Kalyna number is not a general
claim, so this gap is stated rather than assumed either way.

**Re-measured 2026-08-04 after T-172's genuine-unroll landed (`docs/DECISIONS.md` D-161)** —
re-downloaded and rebuilt `cppcrypto` fresh (scratchpad doesn't persist across sessions; confirmed
byte-identical zip via sha256 against D-154's own pinned hash), N=300000, same machine, same-session
`uacrypt` on both sides of the before/after:

| Variant | Direction | Gap before T-172 | Gap after T-172 |
|---|---|---:|---:|
| 128-128 | encrypt | 1.61x | **1.34x** |
| 128-128 | decrypt | 1.49x | **1.07x** |
| 128-256 | encrypt | 1.64x | **1.33x** |
| 128-256 | decrypt | 1.52x | **1.13x** |
| 256-256 | encrypt | 1.72x | **1.42x** |
| 256-256 | decrypt | 1.42x | **1.06x** |
| 256-512 | encrypt | 1.69x | 1.61x |
| 256-512 | decrypt | 1.35x | 1.31x |
| 512-512 | encrypt | 1.32x | 1.34x |
| 512-512 | decrypt | 1.69x | **1.31x** |

Gap closed materially on 7 of 10 cells (128-128/256-256 decrypt now near parity, 1.06-1.07x); the 3
that didn't move (256-512 both directions, 512-512 encrypt) are exactly the cells D-161's own
`NB=8`-non-inlining/Stage-A-flat findings predicted wouldn't — the remaining gap tracks the
mechanism, not a random residual. Full numbers, methodology, and the before/after `uacrypt`
comparison: D-161.

### Kalyna-CCM (`kalyna-ccm encrypt`)

No binary-level table existed for CCM before this session — `kalyna-ccm` had no `--iterations` flag
at all until T-121 added one (D-71). **64 B message, N = 5000, all 5 variants, Ryzen only:**

| Variant | uacrypt (MB/s) | UAPKI (MB/s) |
|---|---|---|
| 128-128 | **29.77** | 2.48 |
| 128-256 | **21.18** | 3.27 |
| 256-256 | **27.73** | 3.16 |
| 256-512 | **19.49** | 2.39 |
| 512-512 | **15.04** | 1.94 |

**This project wins by a wide margin (~7-12x) on every variant** — the opposite pattern from
Kalyna-block/GCM above. Cause found by reading UAPKI's own source, not guessed: `hazmat::kalyna_ccm`
works entirely on fixed-size stack arrays (no heap allocation, by design — see its module doc
comment's no-alloc precedent), while UAPKI's `dstu7624_encrypt_ccm`/`ccm_padd` allocate multiple
`ByteArray`s per call (`CALLOC_CHECKED`/`ba_alloc_from_uint8` for the auth-data buffer, the
plaintext-length buffer, the CTR output, the join) — for a 64-byte message the allocation overhead
dominates the actual block-cipher work. **Not a byte-for-byte cross-tool-verified number** (D-71):
UAPKI's CCM `cipher_data` output bundles an extra CTR-encrypted tag block into the ciphertext rather
than returning tag separately (a different wire convention, not a bug), so this timing is
UAPKI-self-consistent (its own encrypt round-trips through its own decrypt) rather than compared
against our exact output shape the way the other modes below are.

**Reproducing**: `target/release/uacrypt hazmat kalyna-ccm encrypt --variant <v> --key <path> --nonce
<path> --in <path> --out <path> --tag <path> --iterations <N>`.

**Updated 2026-07-26, re-run after T-128**, 64 B, N = 5000, both directions:

| Variant | uacrypt encrypt (MB/s) | uacrypt decrypt (MB/s) | vs. pre-T-128 encrypt row |
|---|---|---|---|
| 128-128 | **50.24** | 49.57 | +68.8% (was 29.77) |
| 128-256 | **40.18** | 39.29 | +89.7% (was 21.18) |
| 256-256 | **32.87** | 32.24 | +18.6% (was 27.73) |
| 256-512 | **23.33** | 22.21 | +19.7% (was 19.49) |
| 512-512 | **18.70** | 16.98 | +24.3% (was 15.04) |

Same `nb=2`/`nb=4`/`nb=8` gain split as Kalyna-block above — CCM is a CTR-mode pass plus a CBC-MAC
over the same block cipher, so it inherits T-128's round-function speedup directly. Encrypt/decrypt
symmetric within normal noise (unlike XTS/block above), consistent with CCM's decrypt path being
essentially the same CTR+MAC work run in the same order.

**UAPKI column added same day (T-131/D-78 extension, `docs/DECISIONS.md` D-80) — still not byte-for-byte
comparable, same documented reason as before, now confirmed by reading the C source directly rather
than inferred**: `dstu7624_encrypt_ccm` (`dstu7624.c:2792`) returns `cipher_data` as
ciphertext-with-a-trailing-CTR-encrypted-checksum-suffix, but `dstu7624_decrypt_ccm` never actually
verifies against that suffix — it recomputes the checksum from the decrypted plaintext (`ccm_padd`)
and compares against a separately-supplied `h_ba` value instead, silently discarding the suffix it
just decrypted. There is no single "tag" file in UAPKI's own convention equivalent to `uacrypt`'s
separate ciphertext+tag files, so this wrapper preserves UAPKI's own two-value convention
(`--out` = full `cipher_data` blob, `--tag` = the real `h_ba` verification value) rather than forcing
a comparison that isn't meaningful. Timed self-consistently (UAPKI encrypts, UAPKI decrypts its own
output, round-trips confirmed), both directions, same 64 B scale:

| Variant | UAPKI encrypt (MB/s) | UAPKI decrypt (MB/s) |
|---|---|---|
| 128-128 | 2.71 | 3.50 |
| 128-256 | 3.28 | 3.31 |
| 256-256 | 3.17 | 2.30 |
| 256-512 | 2.48 | 2.46 |
| 512-512 | 2.24 | 2.40 |

Still the same ~7-20x uacrypt lead the earlier no-UAPKI-column table implied by comparison to the
historical pre-T-128 UAPKI row (2.48-3.27 MB/s) — this project's own per-call allocation-free design
(no heap allocation in `hazmat::kalyna_ccm`, by construction) remains the dominant reason, not
affected by the GMAC-class setup-timing bug found and fixed elsewhere this session (CCM's wrapper
was written fresh this turn with the timer already placed after `init_ccm`, matching block/GCM/KW).

### Kalyna-GCM (`kalyna-gcm encrypt`)

New command this session (T-121, D-71) — no message-length cap, unlike CCM. **All 5 variants, 64 B
and 1 MiB, Ryzen only:**

| Variant | uacrypt 64 B (MB/s) | UAPKI 64 B (MB/s) | uacrypt 1 MiB (MB/s) | UAPKI 1 MiB (MB/s) |
|---|---|---|---|---|
| 128-128 | 15.86 | **11.59**\* | 10.49 | **12.48** |
| 128-256 | 14.63 | **11.39**\* | 10.08 | **12.46** |
| 256-256 | 10.99 | **14.67** | 8.33 | **18.12** |
| 256-512 | 10.28 | **14.17** | 8.17 | **17.48** |
| 512-512 | **6.07** | 4.19 | **5.41** | 4.70 |

\* uacrypt wins the 64 B case for 128-128/128-256 specifically (15.86/14.63 vs. 11.59/11.39) despite
losing every other cell in this table — small-message overhead shape differs between the two
implementations, not investigated further. **UAPKI wins the 1 MiB case on 3 of 5 variants**,
sometimes by a wide margin (256-256: 18.12 vs. 8.33, ~2.2x) — the reverse of CCM's result above,
consistent with GCM/GHASH-style field-multiplication throughput being a different bottleneck than
CCM's per-call allocation cost. Byte-for-byte cross-checked against the real `uacrypt` binary before
timing (unlike CCM, GCM's wire format matches: same-length ciphertext, tag returned separately).

**Superseded 2026-09-26 (T-273, `docs/DECISIONS.md` D-223):** the comb below indexed its table with
the secret GHASH key and was replaced by a masked constant-time multiply, 1.2-1.4x slower on the
multiply alone (in-process diagnostic, D-223's table). No binary-level number: both measurement
machines have hardware clmul, so `uacrypt` never runs the software path there. The GCM numbers
below predate the clmul dispatch (T-198) and were measured on the comb: historical, they describe
no current configuration.

**Root-caused and fixed 2026-07-26, `docs/TASKS.md` T-125, `docs/DECISIONS.md` D-76**: an isolated timing
diagnostic (`hazmat::gf2m_wide`'s `field_axiom_tests::isolated_timing_*`, comparing
`Gf2m*::multiply` in isolation against a single `ExpandedKey::encrypt_block`) measured the field
multiply at **89.6% (m=128), 91.8% (m=256), and 94.3% (m=512) of GCM's total per-block cost** —
confirming, with a number instead of an inference, that `poly_mul_wide`'s O(m²) bit-serial multiply
was the actual bottleneck, not the block cipher (this *is* the profiling T-125 originally called
for, not a guess). Fixed by replacing `poly_mul_wide` with a 4-bit-window comb method (precompute
`T[i] = a*i` for all 16 nibble values, walk the other operand's nibbles most-significant-first) —
`m/4` accumulator iterations instead of `m`, verified against every existing GCM/GMAC/XTS official
vector and the field-axiom property tests (no new correctness test needed — a multiply
implementation swap is exactly what those already check). Measured ~1.8-2.3x faster on the multiply
itself (narrower than a pure iteration-count argument predicts; not chased further). **Re-measured,
same 64 B/1 MiB scale:**

| Variant | uacrypt 64 B (MB/s) | UAPKI 64 B (MB/s) | uacrypt 1 MiB (MB/s) | UAPKI 1 MiB (MB/s) |
|---|---|---|---|---|
| 128-128 | **18.48** | 11.60 | **18.20** | 12.67 |
| 128-256 | **15.79** | 11.39 | **16.99** | 12.63 |
| 256-256 | **16.19** | 14.61 | 16.60 | **18.10** |
| 256-512 | **14.84** | 13.53 | 15.99 | **17.71** |
| 512-512 | **10.21** | 4.27 | **12.60** | 4.75 |

**This project's own GCM throughput improved ~1.7-2.3x across every variant** (e.g. 512-512 at
1 MiB: 5.41 → 12.60 MB/s), UAPKI's numbers unchanged as expected. **T-125's original finding — the
256-256/256-512 variants losing by >2x at 1 MiB — is resolved**: the gap narrowed from ~2.14-2.18x
to **~1.09-1.11x**, safely under the 2x line that flagged it in the first place; 128-128/128-256
flip from trailing to *leading* (~1.35-1.44x), and 512-512's lead widens further (~2.65x, up from
~1.15x). Kalyna-GMAC (same field arithmetic, one multiply per block) improved by the same
mechanism — re-measured at the existing 1-block scale, this project's own throughput roughly
doubled on every variant (e.g. 512-512: 4.76 → 12.91 MB/s), widening an already-large lead further.

**Reproducing**: `target/release/uacrypt hazmat kalyna-gcm encrypt --variant <v> --key <path> --nonce
<path> --in <path> --out <path> --tag <path> --iterations <N>`.

**Updated 2026-07-26, 10 MiB, N = 50** (T-128's const-generic round-function fix,
not a new GCM-specific change — GCM's own field multiply still dominates per-block cost, so the
improvement here is smaller than T-128's own block-only numbers); do not compare these numbers
directly against the 1 MiB table above's UAPKI column (different message size).

| Variant | uacrypt encrypt (MB/s) | uacrypt decrypt (MB/s) |
|---|---|---|
| 128-128 | 19.85 | 19.85 |
| 128-256 | 19.47 | 19.45 |
| 256-256 | 17.09 | 17.09 |
| 256-512 | 16.59 | 16.60 |
| 512-512 | 12.84 | 12.84 |

**UAPKI column rebuilt same day (T-131/D-78 extension, `docs/DECISIONS.md` D-80)** — byte-for-byte
confirmed against `uacrypt` (both directions, all variants), same 10 MiB scale, before timing:

| Variant | uacrypt encrypt (MB/s) | UAPKI encrypt (MB/s) | uacrypt decrypt (MB/s) | UAPKI decrypt (MB/s) |
|---|---|---|---|---|
| 128-128 | **19.93** | 12.90 | **19.95** | 12.90 |
| 128-256 | **19.27** | 12.74 | **19.58** | 12.75 |
| 256-256 | 17.17 | **18.21** | 17.17 | **18.32** |
| 256-512 | 16.66 | **17.63** | 16.67 | 15.84 |
| 512-512 | **12.90** | 4.74 | **12.90** | 4.76 |

Mixed, same pattern the 1 MiB table already showed: uacrypt leads 128-128/128-256/512-512, UAPKI
leads 256-256/256-512 (barely, and only on encrypt for 256-512 — its own decrypt number dips below
uacrypt there, within the kind of run-to-run variance already seen elsewhere in this file). Encrypt
and decrypt are symmetric on both implementations here (unlike XTS/block/KW), consistent with GCM's
cost being field-multiply-dominated rather than round-function-direction-dependent.

Encrypt/decrypt symmetric within measurement noise (<0.1% apart on every variant), exactly as
expected — Kalyna-GCM's decrypt path is CTR-mode decryption plus the same GHASH-style tag
computation as encrypt, doing the same amount of work either direction.

Consistent with (slightly above) the post-T-125 1 MiB row above on every variant, as expected — GCM
was already steady-state at 1 MiB, and T-128 only speeds up the ~6-10% of per-block cost that isn't
the field multiply.

### Kupyna (`kupyna-digest`)

`Kupyna256`/`Kupyna512::digest` already take an arbitrary-length message, so `kupyna-digest
--variant <256|512> --in <path> --out <path> [--iterations N]` is a complete, real feature, not a
scoped-down benchmarking scaffold. No key, so no cached-vs-raw distinction. **64 KB message, N =
2000 iterations on both machines:**

| Variant | uacrypt (Ryzen) | UAPKI (Ryzen) | uacrypt (Pi 5) | UAPKI (Pi 5) |
|---|---|---|---|---|
| Kupyna-256 | 94.14 | **104.95** | 48.18 | **71.87** |
| Kupyna-512 | 75.35 | **88.48** | 36.64 | **60.56** |

**UAPKI wins on both machines here, at the binary level** — this is the discrepancy D-34
documents: the (now-superseded) in-process table above claimed this project was 1.03-1.45x
*faster* than UAPKI on Ryzen, but the binary-level numbers here (measured the same day, same
machine) put UAPKI ahead by a similar small margin instead (~10-17%). Kept as-is, not "corrected"
to agree with the in-process figure — this is exactly the kind of cross-method disagreement D-34
exists to stop producing, and the binary-level number is the one this project now treats as
authoritative. The Pi gap is larger and in the same direction (UAPKI ahead by ~1.5-1.7x there).

**Reproducing**: same pattern as Kalyna's.

**Updated 2026-07-26 (T-121/D-71)**: added a 1 MiB data point alongside the existing 64 KB one,
Ryzen only, same `N = 2000`/`N = 100` split as the Kupyna/Strumok convention below:

| Variant | Size | uacrypt (MB/s) | UAPKI (MB/s) |
|---|---|---|---|
| Kupyna-256 | 1 MiB | 99.35 | **136.39** |
| Kupyna-512 | 1 MiB | 81.68 | **118.19** |

Same direction as the existing 64 B/1 KB/64 KB rows (UAPKI ahead throughout), margin widens slightly
at 1 MiB (~1.37x/1.45x vs. ~1.05-1.12x at 65536 B) rather than converging — UAPKI's lead grows
somewhat with message size here, not shrinks.

**Updated 2026-07-27 (T-134, `docs/DECISIONS.md` D-85)**: `sub_shift_mix`/`compress` became const-generic
over `COLUMNS`, so all three rows above are superseded. Fresh Ryzen-only wrapper (`kupyna_bench.c`,
scratch-only per this section's methodology, same `dstu7564_init`/`update`/`final` calls repeated
*inside* the timed loop every iteration - matching `uacrypt`'s own `bench_in_memory!` macro, which
constructs a fresh `Kupyna*Hasher` every iteration too, so there is no schedule/setup cost to
exclude here the way Kalyna's key expansion needs excluding). Byte-identity verified against
`uacrypt hazmat kupyna-digest` at `--iterations 1` before trusting any timing, both variants:

| Variant | Size | uacrypt (MB/s) | UAPKI (MB/s) | vs. this table's own pre-T-134 row |
|---|---|---|---|---|
| Kupyna-256 | 64 KB | **137.92** | 126.87 | uacrypt +46.5% (was 94.14); UAPKI ahead by 1.17x pre-T-134, uacrypt now ahead by 1.09x |
| Kupyna-512 | 64 KB | 97.18 | **116.73** | uacrypt +29.0% (was 75.35); UAPKI still ahead, margin narrows to 1.20x (was 1.17x) |
| Kupyna-256 | 1 MiB | **139.35** | 137.61 | uacrypt +40.3% (was 99.35); UAPKI's 1.37x lead is gone, roughly at parity (1.01x) |
| Kupyna-512 | 1 MiB | 98.73 | **117.39** | uacrypt +20.9% (was 81.68); UAPKI still ahead, margin narrows to 1.19x (was 1.45x) |
| Kupyna-256 | 10 MiB | 139.52 | **149.66** | uacrypt +41.7% (was 98.44); UAPKI still ahead, margin narrows to 1.07x (was ~1.45x) |
| Kupyna-512 | 10 MiB | 98.65 | **117.77** | uacrypt +21.4% (was 81.29); UAPKI still ahead, margin holds at ~1.19x (was ~1.45x) |

`uacrypt`'s own throughput gain (+41-47% for Kupyna-256, +21-29% for Kupyna-512, consistent across
all three sizes) cross-validates the `criterion` numbers in the "Regression baseline" section below
(-29 to -31% time / -17 to -19% time respectively) via an independent measurement method, per D-34's
own reasoning for keeping the two separate. **Kupyna-256 has closed essentially all of UAPKI's
former lead** (from ~1.1-1.5x down to ~1.0-1.1x, briefly ahead at 64 KB) - consistent with T-134's
own prediction that Kupyna-256 (half-width, 8 of 16 columns) had the larger fix to gain from.
**Kupyna-512's gap to UAPKI narrows but doesn't close** (still ~1.19-1.20x UAPKI-ahead at every
size) - also as predicted, since Kupyna-512 was already full-width and only gained from bounds-check
elimination/loop unrolling, not buffer-reuse. UAPKI's own absolute numbers moved somewhat between
sessions too (e.g. 88.48→116.73 MB/s for Kupyna-512/64 KB) - ordinary run-to-run machine variance,
not a UAPKI code change (UAPKI was not rebuilt or modified between measurements).

**`cppcrypto` 0.20 column added 2026-08-03** (`docs/DECISIONS.md` D-154, `docs/ORACLES.md`), same
harness/convention as its Kalyna column above — fresh `init()`/`update()`/`final()` called *inside*
the timed loop every iteration (D-80, matching `uacrypt`'s own `bench_in_memory!`), 64 KB/1 MiB/
10 MiB, `uacrypt`'s own numbers re-measured fresh the same session:

| Variant | Size | uacrypt (MB/s) | cppcrypto (MB/s) |
|---|---|---|---|
| Kupyna-256 | 64 KB | 138.94 | **147.10** |
| Kupyna-512 | 64 KB | 98.97 | **107.09** |
| Kupyna-256 | 1 MiB | 139.44 | **147.82** |
| Kupyna-512 | 1 MiB | 98.88 | **105.00** |
| Kupyna-256 | 10 MiB | 138.20 | **144.27** |
| Kupyna-512 | 10 MiB | 97.58 | **105.33** |

**cppcrypto leads at every size, but only by ~5-9%** — near parity, a much smaller gap than its
Kalyna column's ~1.3-1.9x lead above. Not root-caused further (no profiling done to isolate why
cppcrypto's Kalyna specifically pulls further ahead than its Kupyna does) - a possible future task.
Correctness confirmed first: all 10 byte-aligned official `Kupyna.pdf` vectors matched byte-for-byte
before any timing was trusted. Not re-measured on the Raspberry Pi, same `yasm`/D-33 caveat as the
Kalyna column above.

### Strumok (`strumok-crypt`)

`Strumok256`/`Strumok512::apply_keystream` already XOR an arbitrary-length buffer, so
`strumok-crypt --variant <256|512> --key <path> --iv <path> --in <path> --out <path>
[--iterations N] [--raw-schedule]` is a complete feature. `--raw-schedule` re-initializes the
cipher fresh before every iteration; the default continues one cipher's state across all
`iterations` calls instead (a real continuous stream, cheaper — no repeated init). **64 KB
message, N = 2000 iterations on both machines:**

| Variant | Schedule | uacrypt (Ryzen) | outspace (Ryzen) | UAPKI (Ryzen) | uacrypt (Pi 5) | outspace (Pi 5) | UAPKI (Pi 5) |
|---|---|---|---|---|---|---|---|
| Strumok-256 | cached | 516.32 | **1957.65** | 624.44 | 372.95 | **1164.99** | 326.66 |
| Strumok-256 | raw | 545.73 | **1975.15** | 627.41 | 367.15 | **1117.29** | 321.21 |
| Strumok-512 | cached | 534.30 | **2001.26** | 584.87 | 372.11 | **1165.81** | 327.93 |
| Strumok-512 | raw | 529.50 | **1892.23** | 608.52 | 367.04 | **1117.74** | 321.15 |

Unlike Kalyna/Kupyna, this project beats UAPKI on **both** machines here (Ryzen: ~1.1-1.9x; Pi:
~1.1-1.6x, a smaller margin but the same direction) — outspace remains fastest everywhere by a
wide margin on both platforms. Consistent with D-33's in-process finding that Strumok's advantage,
unlike Kalyna/Kupyna's, doesn't depend on which CPU architecture is running it.

**Reproducing**: same pattern as Kalyna's; the outspace/UAPKI comparison CLIs are one-off C
wrappers with the same file interface, not committed — built fresh on each machine.

**Updated 2026-07-26 (T-121/D-71)**: added a 1 MiB data point, Ryzen only, uacrypt-vs-UAPKI only
(outspace not re-measured this pass):

| Variant | Size | uacrypt (MB/s) | UAPKI (MB/s) |
|---|---|---|---|
| Strumok-256 | 1 MiB | **656.82** | 722.66 |
| Strumok-512 | 1 MiB | **655.35** | 723.75 |

Reverses at 1 MiB specifically: UAPKI edges ahead here (~1.10x both variants), unlike every smaller
size in the existing 64 B/1 KB/64 KB table above where this project wins. A real crossover, not
noise — worth re-checking at intermediate sizes (e.g. 256 KB) in a future pass to see where exactly
it flips, not done here.

**Updated 2026-07-27 (`docs/TASKS.md` T-135, `docs/DECISIONS.md` D-86)**: `apply_keystream`'s batched/
fixed-index bulk path re-measured against outspace directly at 10 MiB, `--iterations 50` (this
project's established 10 MiB convention, matching the 10 MiB re-measurement pass below). Timer
placement mirrors `uacrypt hazmat strumok-crypt`'s own cached-schedule convention exactly (one-time
`dstu8845_init` inside the timed window, amortized over iterations), so the two numbers are
directly comparable. Two runs each, Ryzen only (outspace wrapper is scratch-only per the
"Reproducing" note above, not re-run on the Pi this pass):

| Variant | uacrypt (MB/s) | outspace (MB/s) | Gap |
|---|---|---|---|
| Strumok-256 | ~1823-1919 | ~2270-2329 | **~1.19-1.25x** (was ~3.2-3.9x pre-T-135) |
| Strumok-512 | ~1869-1877 | ~2270-2278 | **~1.21-1.22x** |

`uacrypt`'s own throughput at this message size roughly tripled (was 648.67/636.16 MB/s at the last
10 MiB measurement, T-128's pass below) — the gap to outspace closes from ~3.2-3.9x down to
roughly 1.2x, though it does not fully close (D-86 has the reasoning: the FSM's serial dependency
chain is unchanged and inherently sequential, so some scheduling-level edge for outspace's
hand-unrolled C likely remains). Correctness cross-checked independently the same session: the
existing 4000-case `tests/oracle-harness/strumok-differential/diff_against_outspace.c` harness,
re-run against the rewritten implementation, reported 0 mismatches.

**Full three-way re-measurement, 2026-07-27, same day, on request** (uacrypt/outspace/UAPKI
together, both message sizes this table already tracks — UAPKI added to the 10 MiB point for the
first time, closing the gap the earlier T-128-era pass left with only a `uacrypt`-vs-UAPKI column).
Same three binaries as above and as the original 64 B/1 KB/64 KB table at the top of this section;
`--iterations 2000` at 64 KB (this table's own established convention), `--iterations 50` at
10 MiB (the project-wide 10 MiB convention). All cached-schedule, Ryzen only:

| Variant | Size | uacrypt (MB/s) | outspace (MB/s) | UAPKI (MB/s) |
|---|---|---|---|---|
| Strumok-256 | 64 KB | **1958.35** | 2372.64 | 708.67 |
| Strumok-512 | 64 KB | **1870.64** | 2310.24 | 699.94 |
| Strumok-256 | 10 MiB | **~1870** (avg of the two runs above) | ~2300 (avg) | 628.95 |
| Strumok-512 | 10 MiB | **~1873** (avg) | ~2274 (avg) | 554.97 |

**`uacrypt` now clearly beats UAPKI at both sizes** (~2.6-2.8x at 64 KB, ~2.9-3.4x at 10 MiB) — a
reversal from every earlier UAPKI comparison in this section (64 B/1 KB/64 KB: ~1.1-1.9x; the
1 MiB point: UAPKI briefly ahead ~1.10x). The gap to outspace narrows from ~1.2-1.3x at 64 KB to
much the same at 10 MiB — consistent, not size-dependent, unlike the old byte-at-a-time
implementation's behavior. Not re-run on the Pi 5 this pass (all three wrappers here are
scratch-only, not committed, per this section's own "Reproducing" note).

New command this session (T-121, D-71) — MAC-only, no encryption, fixed 16-byte tag regardless of
variant. **All 5 variants, 64 B and 1 MiB, Ryzen only:**

| Variant | uacrypt 64 B (MB/s) | UAPKI 64 B (MB/s) | uacrypt 1 MiB (MB/s) | UAPKI 1 MiB (MB/s) |
|---|---|---|---|---|
| 128-128 | **29.92** | 3.69 | 106.85 | **235.47** |
| 128-256 | **23.65** | 3.51 | 77.19 | **182.48** |
| 256-256 | **21.66** | 3.37 | 123.36 | **265.00** |
| 256-512 | **18.14** | 3.02 | 97.26 | **215.42** |
| 512-512 | **11.84** | 2.75 | 111.03 | **156.35** |

**Sharp crossover by message size, on every variant**: this project wins small messages by a wide
margin (~6-8x at 64 B — same per-call-overhead cause as CCM above, `hazmat::kalyna_cmac` has no
allocation, UAPKI's `dstu7624_init_cmac`/`update_mac`/`final_mac` path does), but UAPKI wins large
messages by ~1.4-2.2x at 1 MiB — the inverse of the small-message picture. Consistent with a fixed
per-call setup cost dominating small inputs and raw per-byte throughput dominating large ones,
though the exact per-byte cause (table layout, compiler codegen, etc.) isn't isolated further here.

**Reproducing**: `target/release/uacrypt kalyna-cmac compute --variant <v> --key <path> --in <path>
--out <path> --iterations <N>` - with a uacrypt 0.6 or earlier binary: the command was removed in
0.7 (T-298, D-247; `hazmat::kalyna_cmac` itself is unchanged, so the numbers still describe it).

**Updated 2026-07-26, 10 MiB, N = 50** (T-128's const-generic round-function fix —
CMAC is pure block-cipher chaining with no other bottleneck diluting it, unlike GCM's field
multiply, so this is the mode where T-128's gain should show most directly).

**UAPKI column added same day (`docs/TASKS.md` T-131, `docs/DECISIONS.md` D-78)**: a small C wrapper
(scratch-only, not committed) calling UAPKI's prebuilt `uapkic.dll` v2.0.12 directly, matching this
project's own `uacrypt` file-based CLI shape. Byte-for-byte cross-checked against the real
`uacrypt` binary before trusting any timing (same key/message, all 5 variants, both compute and
verify) — every pair matched exactly, so both columns below measure the identical CMAC
construction, not two different behaviors.

| Variant | uacrypt compute (MB/s) | UAPKI compute (MB/s) | uacrypt verify (MB/s) | UAPKI verify (MB/s) |
|---|---|---|---|---|
| 128-128 | 199.82 | **235.86** | 198.86 | **236.21** |
| 128-256 | 147.41 | **182.88** | 147.51 | **182.66** |
| 256-256 | 142.44 | **263.40** | 142.30 | **265.15** |
| 256-512 | 111.54 | **214.74** | 111.66 | **214.17** |
| 512-512 | 137.14 | **150.83** | 137.12 | **151.06** |

**UAPKI still wins CMAC at this message size, by ~1.1-1.9x depending on variant** — T-128 closed
most of CMAC's gap (compare against the 1 MiB table above, where UAPKI led by ~1.4-2.2x) but not
all of it. Originally attributed to T-129's byte-wise-gather-vs-word-wide-`BT_xor*` difference as
the residual class of cost T-128 didn't touch — **T-129 was investigated 2026-07-27 and closed
without a code change** (`docs/DECISIONS.md` D-88): a measured spike showed the gather is already
near-optimal at small block sizes and a real regression to "fix" at larger ones, so this residual
gap's actual cause is still open, not a known-fixable byte-vs-word difference as originally framed.
Compute/verify symmetric within noise on both implementations, as expected.

Real, substantial improvement over the 1 MiB row above on every variant (e.g. 512-512: 111.03 →
137.16, ~+23.5%, roughly matching T-128's own `nb=8` block-only gain). **128-128's own jump (106.85
→ 199.08, ~+86%) is larger than T-128's isolated `nb=2` block-only measurement (~53-54%) predicts**
— flagged honestly, not smoothed over: some of the gap could be inter-session machine-load variance
(this table and T-128's own `criterion` numbers were measured in different sessions the same day),
some could be CMAC-specific effects T-128's isolated round-function benchmark doesn't capture (e.g.
per-block overhead outside the round function itself scaling differently at 10 MiB than at 1 MiB).
Not root-caused further here — noted for whoever next touches this table, not assumed settled.

**Re-measured 2026-07-26 at 64 B, N = 500000 (T-138, `docs/DECISIONS.md` D-82)** — a direct follow-up to
D-80's GMAC timer-placement finding: the original 64 B/1 MiB table above was measured by an earlier,
uncommitted wrapper this session never inherited, so there was no way to confirm it placed its timer
correctly. Rebuilt a fresh wrapper with the timer explicitly placed after `dstu7624_alloc`/
`dstu7624_init_cmac` (matching every other mode's convention, D-80's fix). **Byte-identity verified
first, at `--iterations 1`** (a fresh, correctly-initialized `ctx` for each of the 5 variants) — all
5 tags matched `uacrypt`'s own byte-for-byte. **A real correctness quirk found and confirmed by a
standalone probe before trusting any multi-iteration timing**: `dstu7624_final_mac` never resets
its CMAC chaining state (`ctx->state`) or buffered-tail length, so calling `update_mac`/`final_mac`
repeatedly on the same `ctx` without re-`init_cmac` produces a *different* tag on every iteration
past the first (confirmed directly: 4 repeated calls on the same message each returned a distinct
tag). **This does not invalidate the timing** — `crypt_basic_transform`'s block cipher is
constant-time/constant-work regardless of the garbage state flowing in (no secret- or
length-dependent branching), so every iteration still performs the identical amount of arithmetic;
only the *value* computed past iteration 1 is not independently meaningful, which is fine for a
pure throughput measurement (correctness is what `--iterations 1`'s byte-identity check above
already confirms). Documented in the wrapper's own source rather than assumed silently.

| Variant | uacrypt compute (MB/s) | UAPKI compute (MB/s) | uacrypt verify (MB/s) | Ratio (compute) |
|---|---|---|---|---|
| 128-128 | **161.21** | 120.98 | 131.96 | 1.33x |
| 128-256 | **119.40** | 99.53 | 101.75 | 1.20x |
| 256-256 | **95.10** | 87.19 | 83.44 | 1.09x |
| 256-512 | **74.33**\* | 72.98 | 67.16 | 1.02x |
| 512-512 | **67.80** | 46.65 | 62.02 | 1.45x |

\*Effectively tied — within normal run-to-run noise at this message size, not a decisive lead
either way.
UAPKI has no separate `verify` entry point (a MAC verify is a compute + `memcmp`, negligibly
different cost, matching the already-established "compute/verify symmetric within noise on both
implementations" finding above) — only `uacrypt`'s own verify column is shown.

**The real small-message lead is ~1.0-1.45x, not the previously-published ~6-8x.** Same corrective
shape as D-80's GMAC finding, and larger in relative terms: this project no longer has a wide
small-message advantage over UAPKI for CMAC, just a modest one, on the same T-128-improved code the
10 MiB table above already reflects. **`uacrypt`'s own 64 B number also jumped far more than T-128's
isolated round-function measurement alone would predict** (29.92 → 161.21 MB/s at 128-128, ~5.4x,
versus T-128's own `nb=2` block-only ~51-54% i.e. ~2x) — flagged, not root-caused: the original 64 B
row's exact `--iterations` count and wrapper vintage are unknown (predates this session's fixed
wrapper and this file's own "N=" annotation convention), so whether it carried a comparable
timer-placement or low-iteration-count noise issue on `uacrypt`'s own side cannot be ruled out from
here. Consistent with the already-flagged pattern two paragraphs above (128-128's 10 MiB jump also
exceeded prediction) - not an isolated one-off.

**Reproducing**: same `uacrypt` command as above at `--iterations 500000`; the UAPKI-side wrapper is
now committed at `tests/oracle-harness/uapki-cmac-bench/cmac_bench.c` (`docs/DECISIONS.md` D-83 - build
recipe in the file's own doc comment), taking `<variant> <key_path> <in_path> <out_path>
<iterations>` and printing `iterations=.. total_ns=.. per_op_ns=..` to stderr, matching `uacrypt`'s
own convention.

### Kalyna-GMAC (`kalyna-gmac compute`)

New command this session (T-121, D-71) — same shape as CMAC but no nonce, tag is the variant's full
block length. **All 5 variants, exactly one block of message (see D-71 for why: sidesteps a known
UAPKI-side multi-block streaming bug, D-57), N = 5000, Ryzen only:**

| Variant | uacrypt (MB/s) | UAPKI (MB/s) |
|---|---|---|
| 128-128 | **6.50** | 0.84 |
| 128-256 | **5.94** | 0.83 |
| 256-256 | **6.35** | 1.55 |
| 256-512 | **6.01** | 1.40 |
| 512-512 | **4.76** | 1.72 |

This project wins by ~4-8x on every variant, same cause as CMAC's small-message case (UAPKI's
per-call `ByteArray`/ctx setup cost, not a per-byte throughput difference — the message here is only
one block, so setup cost is nearly the whole cost).

**Re-measured 2026-07-26 after the `gf2m_wide` comb-multiply fix (see Kalyna-GCM's section above,
`docs/TASKS.md` T-125, `docs/DECISIONS.md` D-76)** — same shape (one field multiply per block), same win
mechanism as GCM, at the existing 1-block scale:

| Variant | uacrypt (MB/s) | UAPKI (MB/s) |
|---|---|---|
| 128-128 | **16.84** | 0.87 |
| 128-256 | **16.90** | 0.82 |
| 256-256 | **16.71** | 1.55 |
| 256-512 | **16.14** | 1.34 |
| 512-512 | **12.91** | 1.70 |

This project's own throughput roughly doubled or better on every variant (e.g. 512-512: 4.76 →
12.91 MB/s), widening an already-large lead (~10-19x now, up from ~4-8x) — UAPKI's own numbers held
steady, as expected (nothing changed on its side).

**Reproducing**: `target/release/uacrypt hazmat kalyna-gmac compute --variant <v> --key <path> --in <path>
--out <path> --iterations <N>`.

**Updated 2026-07-26, re-run after T-128**, 1 block, N = 5000, both directions:

| Variant | uacrypt compute (MB/s) | uacrypt verify (MB/s) | vs. pre-T-128 compute row |
|---|---|---|---|
| 128-128 | 21.16 | 18.87 | +25.7% (was 16.84) |
| 128-256 | 22.38 | 18.63 | +32.4% (was 16.90) |
| 256-256 | 18.51 | 16.53 | +10.8% (was 16.71) |
| 256-512 | 15.38 | 15.47 | -4.7% (was 16.14) |
| 512-512 | 12.93 | 12.37 | +0.2% (was 12.91) |

**Small and non-monotonic, unlike CMAC/CCM/block above — this tracks GCM's own modest gain, not
CMAC's large one, and that's expected**: GMAC's per-block cost is dominated by the field multiply
(same mechanism as GCM, ~90%+ per T-125/D-76's isolated timing), not the block-cipher round
function T-128 sped up, so only a small fraction of GMAC's cost is even reachable by this fix.
256-512/512-512's flat-to-slightly-down cells are within normal single-run noise for a
single-block, N=5000 operation (less averaging than CMAC/CCM's larger workloads), not a real
regression — flagged honestly rather than smoothed into a false trend.

**UAPKI column rebuilt same day (T-131/D-78 extension, `docs/DECISIONS.md` D-80) — and every UAPKI
number above this line is now understood to be an overstated gap, not a fresh finding to build on.**
Building the UAPKI-side wrapper for GMAC surfaced a real timing-methodology bug in the wrapper
itself: `dstu7624_alloc`/`dstu7624_init_gmac` were timed *inside* the same window as
`update_mac`/`final_mac`, while `uacrypt`'s own GMAC command (like every mode above) expands its
schedule once outside the timed loop. For a one-block message, `init_gmac`'s cost swamps the actual
one-block MAC computation - exactly the "setup cost is nearly the whole cost" explanation already
given above for the *old* ~4-24x numbers, except that explanation was describing an artifact of
*how the comparison was built*, not a genuine property of UAPKI's GMAC. Fixed by moving the timer
start to after `init_gmac` (matching every other mode's convention) and re-measured, same 1-block
scale, byte-identity re-confirmed unaffected by the fix (the bug was timing-only, not a correctness
bug):

| Variant | uacrypt compute (MB/s) | UAPKI compute (MB/s) | Ratio (uacrypt/UAPKI) |
|---|---|---|---|
| 128-128 | **21.30** | 11.15 | 1.91x |
| 128-256 | **22.38** | 11.17 | 2.00x |
| 256-256 | **18.65** | 16.49 | 1.13x |
| 256-512 | **17.09** | 15.86 | 1.08x |
| 512-512 | **13.22** | 4.64 | 2.85x |

**The real gap is ~1.1-2.9x, not ~4-24x** - uacrypt still leads on every variant (GMAC's field
multiply, T-125/D-76's fix, plus T-128's block-cipher gain both help it), but the margin the
project believed existed for over a year of this table's history was substantially inflated by a
benchmark bug, not by GMAC's actual design. **CMAC was checked against the same bug and is not
materially affected** - re-measuring CMAC's 10 MiB table with the identical fix produced numbers
within <1% of the already-published ones (bulk 10 MiB work dwarfs a few microseconds of per-call
setup, unlike GMAC's single block) - so CMAC's existing ~1.1-1.9x UAPKI-leads-here conclusion
stands unchanged. **Flagged, not re-measured here**: this class of bug could equally affect
historical small-message CMAC (64 B) and CCM numbers measured by an earlier, uncommitted wrapper
this session didn't inherit or inspect - those rows should be treated as unverified against this
specific failure mode until someone re-measures them with a wrapper that is confirmed to exclude
setup cost, not assumed correct by precedent.

### Kalyna-KW (`kalyna-kw wrap`)

New command this session (T-121, D-71) — wraps block-aligned key material, output is one block
longer than the input. **All 5 variants, 2 blocks of key material, N = 5000, Ryzen only:**

| Variant | uacrypt (MB/s) | UAPKI (MB/s) |
|---|---|---|
| 128-128 | 5.38 | **12.80** |
| 128-256 | 4.07 | **10.93** |
| 256-256 | 6.33 | **16.39** |
| 256-512 | 5.12 | **10.54** |
| 512-512 | 5.83 | **10.49** |

**UAPKI wins by ~1.8-2.7x on every variant** — the opposite of CMAC/GMAC/CCM's small-message
pattern above, despite KW's input here being similarly small (32-128 bytes). Not root-caused this
session; `hazmat::kalyna_kw`'s Feistel-like network runs many more block-cipher calls per byte of
key material than a CMAC/GCM pass over the same length would (proportional to `v = (n-1)*6` rounds,
`docs/DECISIONS.md` D-55), which may explain the reversal, but this wasn't confirmed by profiling.

**Root-caused and partially fixed 2026-07-26, `docs/TASKS.md` T-127, `docs/DECISIONS.md` D-76**: reading the
UAPKI benchmark harness directly (`bench.c`'s `cmd_kw`) confirmed `dstu7624_init_kw` is called once,
*outside* its `--iterations` loop - while `uacrypt`'s own `kalyna-kw wrap`/`unwrap` called
`hazmat::kalyna_kw::wrap`/`unwrap`, which re-expand the full Kalyna key schedule *every* call
(`kalyna_kw.rs`'s `wrap` used to build a fresh `ExpandedKey` internally, with no way for a caller to
avoid it). Fixed by adding `wrap_with_cipher`/`unwrap_with_cipher` (take an already-expanded cipher)
and wiring `run_kw_command`'s benchmark loop to build the schedule once, same as
`kalyna-block`/`kalyna-gcm`/`kalyna-xts` already did. **Re-measured, same 2-block-key-material
scale, N = 5000, Ryzen only:**

| Variant | uacrypt (MB/s) | UAPKI (MB/s) | uacrypt before (MB/s) | Gap before | Gap after |
|---|---|---|---|---|---|
| 128-128 | 7.06 | **12.91** | 5.38 | 2.38x | 1.83x |
| 128-256 | 4.99 | **10.50** | 4.07 | 2.69x | 2.10x |
| 256-256 | 7.23 | **16.22** | 6.33 | 2.59x | 2.24x |
| 256-512 | 6.14 | **10.85** | 5.12 | 2.06x | 1.77x |
| 512-512 | 7.34 | **10.34** | 5.83 | 1.80x | 1.41x |

UAPKI's own numbers didn't move (noise-level differences only, as expected - nothing changed on
its side). This project's own throughput improved 14-31% on every variant purely from removing the
redundant per-call schedule expansion, narrowing UAPKI's lead on every variant but not eliminating
it - confirming the schedule-redo cost was a real, measurable, partial contributor to this gap, not
the sole cause. The residual gap (~1.4-2.2x) is consistent with D-76's finding #1 (a genuine
core-round-function speed difference, ~1.3-2.7x depending on variant) - not investigated further
as a KW-specific cause beyond that.

**Reproducing**: `target/release/uacrypt hazmat kalyna-kw wrap --variant <v> --key <path> --in <path> --out
<path> --iterations <N>`.

**Updated 2026-07-26, re-run after T-128**, 2 blocks of key material, N = 5000, both directions:

| Variant | uacrypt wrap (MB/s) | uacrypt unwrap (MB/s) | vs. pre-T-128 wrap row |
|---|---|---|---|
| 128-128 | **13.84** | 11.51 | +96.0% (was 7.06) |
| 128-256 | **10.32** | 8.59 | +106.8% (was 4.99) |
| 256-256 | **9.27** | 10.34 | +28.2% (was 7.23) |
| 256-512 | 7.34 | **8.28** | +19.5% (was 6.14) |
| 512-512 | **9.02** | 6.62 | +22.9% (was 7.34) |

Same `nb=2`/`nb=4`/`nb=8` split as Kalyna-block/CCM above — KW's Feistel-like network is pure
block-cipher chaining (`v = (n-1)*6` rounds, D-55), so it inherits T-128's gain the same way.
Wrap/unwrap show the same encrypt/decrypt-direction asymmetry XTS and Kalyna-block do (256-256/
256-512 favor the reverse direction, the others favor the forward one) — consistent with
`encipher_round_n`/`fused_inv_round_n` being genuinely different code paths (T-128/D-77), not
measurement error.

**UAPKI column rebuilt same day (T-131/D-78 extension, `docs/DECISIONS.md` D-80)** — byte-for-byte
confirmed (wrap output, and unwrap round-tripping back to the original key material, both
implementations), same 2-block scale:

| Variant | uacrypt wrap (MB/s) | UAPKI wrap (MB/s) | uacrypt unwrap (MB/s) | UAPKI unwrap (MB/s) |
|---|---|---|---|---|
| 128-128 | **14.18** | 13.14 | **11.56** | 9.64 |
| 128-256 | 10.16 | **10.58** | **8.89** | 7.68 |
| 256-256 | 9.23 | **16.52** | 10.39 | **12.73** |
| 256-512 | 7.32 | **10.91** | 8.28 | **10.57** |
| 512-512 | 9.03 | **10.54** | 6.64 | **12.43** |

This resolves the "fresh UAPKI-side re-measurement needed" note this section previously carried:
KW's residual gap did **not** close as far as CMAC/XTS's did — UAPKI still leads on 8 of 10 cells
(uacrypt wins only 128-128 wrap and 128-256/256-256 unwrap), roughly the same ~1.1-1.9x range D-76's
finding #1 (a genuine round-function speed difference, separate from T-128's own gain) already
predicted as the expected residual. Consistent with T-128's own docs elsewhere in this file: KW
inherits the round-function speedup but was never expected to fully close UAPKI's remaining lead by
itself.

### Kalyna-XTS (`kalyna-xts encrypt`)

New command this session (T-121, D-71) — confidentiality-only disk-sector mode. **All 5 variants,
512 B and 4096 B sectors, Ryzen only:**

| Variant | uacrypt 512 B (MB/s) | UAPKI 512 B (MB/s) | uacrypt 4096 B (MB/s) | UAPKI 4096 B (MB/s) |
|---|---|---|---|---|
| 128-128 | **27.78** | 12.84 | **27.41** | 13.12 |
| 128-256 | **25.15** | 12.56 | **25.01** | 12.79 |
| 256-256 | 16.89 | **18.30** | 16.90 | **18.67** |
| 256-512 | 16.43 | **17.97** | 16.54 | **18.16** |
| 512-512 | **8.28** | 36.35 | **8.32** | 38.24 |

**Real finding, flagged for follow-up, not root-caused here**: the 512-512 variant is a dramatic
outlier — UAPKI runs **4.4-4.6x faster** than this project's own implementation there (36.35/38.24
vs. 8.28/8.32 MB/s), a much wider gap than any other variant/mode measured in this entire session
(every other cell in every table above is within ~2.7x, most within 2x). 128-128/128-256 show the
opposite pattern (this project ~2x ahead), and 256-256/256-512 are roughly at parity — so this isn't
a uniform "UAPKI's XTS is just faster" result, it's specific to the largest key/block variant. Not
investigated further this session (`hazmat::kalyna_xts` itself was not touched — only a new CLI
wrapper around the existing implementation was added) — see `docs/TASKS.md` T-121 for the standing note.

**Root-caused and fixed 2026-07-26, `docs/TASKS.md` T-126, `docs/DECISIONS.md` D-76**: `hazmat::gf2m_wide.rs`
had no fast path for "multiply by the fixed generator `x`" (the `two` constant XTS's tweak-doubling
uses every block) - every call paid the fully general O(m²) schoolbook `multiply` for what is
mathematically an O(m/64) shift-plus-conditional-XOR. Added `double()` (verified byte-identical to
`multiply(two)` by a property test over all three field widths before being wired in) and switched
`kalyna_xts.rs`'s tweak update to call it. **Re-measured at the exact same 512 B/4096 B scale as the
original finding above, Ryzen only:**

| Variant | uacrypt 512 B (MB/s) | UAPKI 512 B (MB/s) | uacrypt 4096 B (MB/s) | UAPKI 4096 B (MB/s) |
|---|---|---|---|---|
| 128-128 | **100.12** | 12.75 | **106.18** | 12.77 |
| 128-256 | **73.54** | 12.55 | **76.30** | 12.34 |
| 256-256 | **110.82** | 17.93 | **112.15** | 16.10 |
| 256-512 | **88.63** | 17.80 | **87.76** | 18.17 |
| 512-512 | **97.92** | 39.27 | **104.19** | 43.97 |

**Every variant improved substantially, not just 512-512** - the wasted general-multiply work exists
at every field width, just less visibly before this fix pushed it past the "dramatic outlier"
threshold at m=512 (D-76's O(m) total waste per message reasoning: `poly_mul_wide`'s cost is O(m²)
per multiply, so even at m=128 it was real, avoidable work). **The 512-512 anomaly itself is fully
reversed**: previously ~4.4-4.6x *slower* than UAPKI, now **~2.4-2.5x faster** (97.92/104.19 vs.
39.27/43.97 MB/s) - UAPKI's own numbers barely moved (39.27/43.97 vs. the original 36.35/38.24,
noise-level, as expected since nothing changed on its side). Confirmed again independently at 10 MiB
(`--iterations 50`, well past any per-call setup-cost noise): 512-512 lands at 104.60 MB/s, squarely
in the middle of the other four variants' 74-115 MB/s band, not an outlier at all anymore -
UAPKI's own 10 MiB numbers (12.70-43.11 MB/s) drop sharply with block size shrinking (128-128's
655,360 16-byte blocks vs. 512-512's 163,840 64-byte blocks for the same 10 MiB) - consistent with
the per-field-multiply heap allocation cost found in `gf2m_mul` (`dstu7624.c:2963-3001`, 3 allocations
per call) dominating UAPKI's own XTS throughput at scale, worse for smaller blocks (more of them per
message), the opposite direction from this project's now-fixed per-multiply cost (which no longer
depends on block count at all, only on `m`).

**Reproducing**: `target/release/uacrypt hazmat kalyna-xts encrypt --variant <v> --key <path> --tweak
<path> --in <path> --out <path> --iterations <N>`.

**T-282 (2026-09-26): `double()`'s reduction moved from `if top_bit == 1` to a mask.** A
constant-time hygiene change, not a speed change. Release `uacrypt` before and after (the only
difference is this change), 100 MiB random input, `--iterations 3`, runs interleaved
before/after, 3 rounds. Machine: Ryzen 5 PRO 4650U, on AC, Windows "Balanced" plan, 1.7 GHz
reported, the same state as the 2026-09-25 review (absolute numbers sit below this section's
older baselines, so compare only within these rows). MB/s per round:

| Variant, direction | before | after |
|---|---|---|
| 128-128 encrypt | 105.8 / 192.9 / 182.1 | 103.6 / 215.3 / 200.0 |
| 128-128 decrypt | 104.6 / 197.7 / 180.8 | 161.7 / 196.2 / 186.7 |
| 256-256 encrypt | 146.2 / 145.2 / 149.3 | 148.9 / 144.2 / 154.5 |
| 256-256 decrypt | 138.8 / 130.4 / 134.4 | 134.9 / 128.1 / 114.5 |
| 512-512 encrypt | 120.0 / 112.6 / 96.1 | 123.8 / 112.9 / 83.8 |
| 512-512 decrypt | 117.1 / 105.7 / 84.3 | 116.0 / 99.7 / 90.4 |

No difference beyond the run-to-run spread, and it goes in both directions (round 1 of 128-128 is a
warm-up outlier in both binaries). That matches the asm (`--emit=asm`, `Kalyna*Xts::{en,de}crypt_in_place`):
both before and after are branch-free at the reduction. x86_64 uses `xorq` + `testq` + `cmovns`/`cmovs`. thumbv7em-none-eabihf
uses `it mi` + `eormi`. After the change LLVM folds the `x^0` term into the shift itself: the top bit
is rotated into bit 0, so the immediates become 134/1060/292 instead of 135/1061/293. The change
makes the property hold in the source, so it no longer depends on the backend (a target without
`cmov` or predication could have branched on the old `if`). No criterion bench exists for XTS; none
was added.

### 10 MiB re-measurement pass (T-125 follow-up, requested 2026-07-26)

Every mode whose input length isn't inherently capped was re-measured at 10 MiB (`--iterations 50`)
specifically to push past any remaining per-call setup-cost noise and confirm the numbers above are
steady-state throughput, not an artifact of the message sizes measured so far. **Modes with an
inherent length cap are excluded, and why**: `kalyna-block` (single block only, no arbitrary-length
mode exists for it), `kalyna-kw` (`MAX_R = 20` blocks, `docs/DECISIONS.md` D-55), `kalyna-gmac` (measured
at exactly one block by design, D-57's UAPKI multi-block streaming bug workaround), `kalyna-ccm`
(`MAX_PLAINTEXT_LEN = 255` bytes, a property of the DSTU CCM construction as implemented here, not a
benchmark choice).

| Mode | Variant | uacrypt (MB/s) | UAPKI (MB/s) | Matches 1 MiB number? |
|---|---|---|---|---|
| Kalyna-XTS | 128-128 | **102.59** | 12.70 | No - improved ~3.7x by T-126's fix (no prior 1 MiB point existed) |
| Kalyna-XTS | 128-256 | **74.05** | 12.50 | No - improved ~2.9x (T-126) |
| Kalyna-XTS | 256-256 | **115.16** | 18.46 | No - improved ~6.6x (T-126) |
| Kalyna-XTS | 256-512 | **90.50** | 18.01 | No - improved ~5.4x (T-126) |
| Kalyna-XTS | 512-512 | **104.60** | 43.11 | No - improved ~12.6x (T-126), no longer an outlier |
| Kalyna-CMAC | 128-128 | 102.46 | **232.46** | Yes - within 4% of the 1 MiB row above |
| Kalyna-CMAC | 128-256 | 75.23 | **178.01** | Yes - within 2% |
| Kalyna-CMAC | 256-256 | 119.26 | **254.70** | Yes - within 4% |
| Kalyna-CMAC | 256-512 | 92.84 | **205.47** | Yes - within 5% |
| Kalyna-CMAC | 512-512 | 108.68 | **152.77** | Yes - within 2% |
| Kalyna-GCM (pre-comb-multiply-fix) | 128-128 | 10.51 | **12.60** | Yes - within 1% |
| Kalyna-GCM (pre-comb-multiply-fix) | 128-256 | 10.16 | **12.25** | Yes - within 2% |
| Kalyna-GCM (pre-comb-multiply-fix) | 256-256 | 8.31 | **15.87** | Roughly - ~12% lower than the 1 MiB row's 18.12, within this methodology's noise band |
| Kalyna-GCM (pre-comb-multiply-fix) | 256-512 | 8.10 | **17.45** | Yes - within 1% |
| Kalyna-GCM (pre-comb-multiply-fix) | 512-512 | **5.50** | 4.77 | Yes - within 2%, still leads |
| Kupyna-256 | - | 95.52 | **143.03** | Roughly - UAPKI's lead widens slightly (was ~1.37x at 1 MiB, ~1.50x at 10 MiB) |
| Kupyna-512 | - | 77.94 | **114.49** | Roughly - same widening pattern (~1.45x to ~1.47x) |
| Strumok-256 | - | **648.67** | 581.13 | No - this project now leads at 10 MiB (was UAPKI ahead ~1.10x at 1 MiB) |
| Strumok-512 | - | **636.16** | 631.02 | Roughly at parity (was UAPKI ahead ~1.10x at 1 MiB) |

**CMAC confirms D-76's finding #1 directly**: its 10 MiB ratios track the already-published 1 MiB
ratios closely (within ~5%), meaning nothing about T-127's schedule-caching fix changed CMAC's
numbers at this scale (expected - the schedule cost was already amortized over tens of thousands of
block-cipher calls). Kupyna/Strumok are also within noise of their existing 1 MiB numbers, as
expected (neither fix touches either primitive). XTS is the one mode whose numbers moved at the
time this pass was run, by exactly the margin T-126's root cause predicts.

**GCM's row above is superseded, same day, by the comb-multiply fix (`docs/TASKS.md` T-125,
`docs/DECISIONS.md` D-76)** - it was measured *before* that fix landed, kept here only as the historical
"was this a message-size artifact" check it was run for (answer: no, the 1 MiB and 10 MiB numbers
agreed, so the >2x gap this pass investigated was real steady-state throughput, not overhead noise
- exactly what justified treating it as a genuine bottleneck worth root-causing rather than a
measurement quirk). The Kalyna-GCM section above has the post-fix numbers; a fresh 10 MiB GCM point
wasn't re-run this session (the 1 MiB numbers already reproduce cleanly against 64 B and against the
isolated field-multiply timing, so a third confirmation at 10 MiB wasn't judged necessary here) -
flagged for whoever next touches this table, not silently assumed unchanged.

**Reproducing**: same commands as each mode's own section above, with `--iterations 50` and a
10 MiB (`10485760`-byte) `--in` file.

**Updated 2026-07-26, same day, re-run after T-128** (const-generic Kalyna round functions):

| Mode | Variant | uacrypt 10 MiB (MB/s) | vs. this table's own pre-T-128 row |
|---|---|---|---|
| Kalyna-XTS | 128-128 | **193.73** | +88.9% (was 102.59) |
| Kalyna-XTS | 128-256 | **144.50** | +95.2% (was 74.05) |
| Kalyna-XTS | 256-256 | **135.91** | +18.0% (was 115.16) |
| Kalyna-XTS | 256-512 | **107.53** | +18.8% (was 90.50) |
| Kalyna-XTS | 512-512 | **132.41** | +26.6% (was 104.60) |
| Kupyna-256 | - | 98.44 | +3.1% (was 95.52, within noise — T-128 doesn't touch Kupyna) |
| Kupyna-512 | - | 81.29 | +4.3% (was 77.94, same reason) |
| Strumok-256 | - | 653.08 | +0.7% (was 648.67, within noise — T-128 doesn't touch Strumok) |
| Strumok-512 | - | 654.80 | +2.9% (was 636.16, same reason) |

**Updated 2026-07-27, re-run after T-134** (const-generic Kupyna round functions, `docs/DECISIONS.md`
D-85) — supersedes this table's own Kupyna rows above, with a UAPKI column added the same pass
(fresh `kupyna_bench.c` wrapper, byte-identity verified, same as the Kupyna section's own
"Updated 2026-07-27" block has the full detail):

| Mode | Variant | uacrypt 10 MiB (MB/s) | UAPKI 10 MiB (MB/s) | vs. this table's own pre-T-134 row |
|---|---|---|---|---|
| Kupyna-256 | - | **139.52** | 149.66 | +41.7% (was 98.44) |
| Kupyna-512 | - | 98.65 | **117.77** | +21.4% (was 81.29) |

**UAPKI column for Kalyna-XTS added same day (`docs/TASKS.md` T-131, `docs/DECISIONS.md` D-78)**, same
wrapper/verification as CMAC's table above (byte-for-byte identical to `uacrypt` on all 5 variants,
both directions, confirmed before timing):

| Variant | uacrypt encrypt (MB/s) | UAPKI encrypt (MB/s) | Ratio |
|---|---|---|---|
| 128-128 | **194.50** | 12.91 | 15.1x |
| 128-256 | **144.71** | 12.67 | 11.4x |
| 256-256 | **136.31** | 18.57 | 7.3x |
| 256-512 | **107.72** | 18.16 | 5.9x |
| 512-512 | **132.53** | 40.99 | 3.2x |

**This project leads UAPKI's XTS by 3.2-15.1x at 10 MiB — a far larger margin than any other mode
in this file, and root-caused, not just observed.** UAPKI's `encrypt_xts` (`dstu7624.c:3003-3067`)
calls the fully generic `gf2m_mul` (`dstu7624.c:2963-3001`) to compute the tweak's "multiply by 2"
every block — `gf2m_mul` heap-allocates three `WordArray`s (`wa_alloc_from_uint8` x2, `wa_alloc` x1)
and runs the full O(m²) modular multiply, for a step that is mathematically just a one-bit shift
plus a conditional reduction. This project's `Gf2m*::double()` (T-126/D-76) does exactly that O(m)
operation with no heap allocation at all — the same asymmetry the 1 MiB table above already flagged
for 512-512 specifically (line ~739's "3 allocations per call... dominating UAPKI's own XTS
throughput at scale") is confirmed here to hold, and to widen, across every variant now that T-128
also sped up this project's own block-cipher path. **This is not a bug on UAPKI's side** — it is
correct, just written generically (the same `gf2m_mul` is shared with GCM/GMAC's own field
multiply, where a full multiply actually is needed) rather than specialized for the one fixed
multiplicand XTS's tweak update always uses.

The wrapper re-runs `dstu7624_alloc`/`dstu7624_init_xts` every iteration but times only the
`dstu7624_encrypt`/`_decrypt` call itself, matching `uacrypt`'s own XTS benchmark path (cached
`ExpandedKey` built once outside the loop) - schedule/init cost is excluded on both sides, so the
ratio above reflects bulk per-block work, not setup. Disclosed because CMAC's table above uses the
same exclusion but shows a much smaller ratio (~1.1-1.9x) - a reader shouldn't assume the two tables
amortize setup differently just because the ratios differ that much; they don't, the difference is
the genuine per-block cost gap described above.

**XTS improves substantially on every variant, on top of T-126's already-landed fix** — XTS calls
the Kalyna block cipher directly (via `ExpandedKey::encrypt_block`) for every data unit, so it
benefits from T-128's round-function speedup the same way Kalyna-block/CMAC do, independently of
T-126's separate tweak-doubling fix; the two are additive, not overlapping causes. Kupyna/Strumok
move only within measurement noise, exactly as expected — T-128 is a `hazmat::kalyna.rs`-only
change. **T-134 (Kupyna's own analogous const-generic rewrite) and T-135 (Strumok's batched/fixed-
index rewrite) both landed 2026-07-27** - see the "Regression baseline" section below for their
measured before/after numbers. CMAC/GCM's own post-T-128 numbers are in their own sections above,
not repeated here.

**Decrypt direction added 2026-07-26, same session** (previously this table, like most of this
file, only measured the forward direction — corrected going forward, see "Methodology"):

| Variant | uacrypt XTS encrypt (MB/s) | uacrypt XTS decrypt (MB/s) |
|---|---|---|
| 128-128 | 193.73 | 173.58 |
| 128-256 | 144.50 | 131.71 |
| 256-256 | 135.91 | **153.10** |
| 256-512 | 107.53 | 122.04 |
| 512-512 | 132.41 | 98.89 |

**Not symmetric, unlike GCM/CMAC above** — encrypt and decrypt use different round-function paths
internally (`encipher_round_n` vs `fused_inv_round_n`, T-128/D-77), which already showed a real
encrypt/decrypt asymmetry in T-128's own block-only criterion numbers (e.g. `nb=8` decrypt gained
less than encrypt, ~15% vs ~22%). 256-256 decrypt actually running *faster* than its own encrypt is
a real, measured result here, not a typo — consistent direction with (though larger in magnitude
than) T-128's own block-only finding that the two directions don't scale identically across block
sizes. Not root-caused further than "the two round functions are genuinely different code paths."

**UAPKI decrypt column added same day (T-131/D-78)**, same wrapper, byte-for-byte confirmed to
round-trip back to the original 10 MiB plaintext for both implementations before timing:

| Variant | uacrypt decrypt (MB/s) | UAPKI decrypt (MB/s) | Ratio |
|---|---|---|---|
| 128-128 | **172.81** | 12.59 | 13.7x |
| 128-256 | **128.22** | 12.23 | 10.5x |
| 256-256 | **153.43** | 18.21 | 8.4x |
| 256-512 | **122.91** | 17.85 | 6.9x |
| 512-512 | **99.96** | 42.48 | 2.4x |

Same lead pattern and same root cause as the encrypt table above — `decrypt_xts` (`dstu7624.c:3069`
onward) calls the identical generic `gf2m_mul` for the same tweak-doubling step, so the per-block
allocation cost is symmetric between UAPKI's own encrypt/decrypt too (its two columns move together
within noise, same as this project's).

## What the gap is, honestly

This project's MVP deliberately chose correctness and `no_std`/embedded-portability first
(`CLAUDE.md` MVP scope) over speed. The gap to UAPKI/outspace is real and has concrete, confirmed
causes — read directly from the other implementations' source, not guessed at (`docs/TASKS.md` has the
sketched-not-scheduled task for closing this):

- **Kalyna/Kupyna, D-27 then D-28, both 2026-07-22**: `hazmat::tables`' shared `apply_matrix` used
  to compute every `GF(2^8)` multiplication via `gf_mul` at call time (up to 64 per column) — D-27
  switched it to a precomputed `MDS_TABLE`/`MDS_INV_TABLE` (8 lookups + 7 XORs instead), roughly
  halving the gap to UAPKI. D-27 assumed the remaining gap (UAPKI's `p_boxrowcol` combining S-box
  *and* the row/column permutation into one lookup) couldn't be closed without per-`nb` tables,
  since Kalyna's row-shift offset depends on block size — **this assumption was wrong**, corrected
  in D-28: `sub_bytes` is row-indexed and `shift_rows`/Kupyna's `shift_bytes` preserve row (only
  permute columns), so they commute, and the combined `SBOX_MDS` table doesn't depend on `nb` at
  all — only the *gather index* does, which is cheap arithmetic, not a table. D-28 fused Kalyna's
  encrypt round (and Kupyna's, which shares the table) this way, closing Kupyna's gap to UAPKI
  almost entirely and Kalyna's encrypt gap substantially. D-29 then added `ExpandedKey` (schedule
  cached once, reused across calls) — with the schedule cached, Kalyna encrypt is now *faster* than
  UAPKI for every variant measured. D-30 fused the decrypt round too, via an equivalent-inverse-
  cipher restructuring (interior round keys transformed once — `DK[j] = apply_matrix(K[j],
  MDS_INV_TABLE)` — so `inv_sub_bytes` effectively moves to the front of each interior round,
  mirroring `encipher_round`'s shape). **With that, `ExpandedKey`'s encrypt *and* decrypt are both
  faster than UAPKI across every variant measured** — the gap this section used to describe is, as
  of D-30, closed for the schedule-cached API. What remains is honest, not hidden: the *raw*
  one-shot `encrypt`/`decrypt` functions (which redo the schedule, and now decrypt's key transform
  too, on every call) are still slower than UAPKI's own one-shot calls for the reasons above — that
  gap is inherent to the one-shot API shape, not something further table fusion closes, and
  `ExpandedKey` exists specifically for callers who want the schedule-cached numbers instead.
  **Scope correction, 2026-07-22, after building UAPKI on the Raspberry Pi too (D-33) and moving to
  a single binary-level testing method (D-34)**: the "faster than UAPKI" claim above was based on
  in-process `criterion` numbers on the Ryzen dev machine, and does not hold as broadly as it
  reads. On the Pi's ARM core, UAPKI is faster than this project's Kalyna and Kupyna (reversed).
  **For Kupyna specifically, it doesn't even hold at the binary level on Ryzen** - D-34 found
  UAPKI slightly ahead there too (~10-17%) once measured as a real built-binary process instead of
  an in-process function call, a discrepancy that's exactly why this project no longer treats
  in-process numbers as the comparison of record. Strumok's "faster than UAPKI" result is the one
  that holds everywhere - both platforms, both methods. See D-33/D-34 for the numbers and D-33's
  (untested) hypotheses for why Kalyna/Kupyna's ratio is architecture-sensitive but Strumok's isn't.
- **Strumok, two distinct, additive causes — both fixed 2026-07-22, see D-26**: (1)
  `oracles/strumok-dstu8845/strumok.c`'s `next_stream()` is one fully-unrolled function that
  updates each state word in place via modular indexing — it never physically moves the 16-word
  state array. This project's `next_step` used to call `s.copy_within(1..16, 0)` once per step (a
  real 120-byte move), 16 times per 16-word output block — the literal-shift-vs-ring-buffer trade
  documented in D-18 — now replaced with a `head`-indexed ring buffer, no data movement. (2)
  Separately, outspace's `T(w)` is 8 precomputed combined tables (`T0[byte0]^...^T7[byte7]`, S-box
  + MDS folded per byte position — 8 lookups total for the whole function); this project's
  `t_function` used to do 8 S-box lookups *then* a full MDS matrix-multiply via
  `apply_matrix`/`gf_mul` (up to 64 `GF(2^8)` multiplications) as a separate step — now the same 8
  precomputed tables, transcribed from outspace directly. The remaining ~3.2x gap to outspace after
  both fixes was root-caused 2026-07-26 and fixed 2026-07-27 (T-135, `docs/DECISIONS.md` D-86): batched,
  fixed-index 128-byte block generation with the input XOR fused in at `u64` granularity, matching
  `next_stream_full_crypt`'s own shape — closed the gap to ~1.19-1.25x, not further chased since
  the remainder is the LFSR/FSM's inherently serial dependency chain.
- **Kalyna-XTS, T-126, 2026-07-26**: `hazmat::gf2m_wide`'s field-element `multiply` had no fast path
  for the fixed-constant case XTS's tweak-doubling always needs (multiply by the generator `x`) -
  every tweak update paid a full general O(m²) schoolbook multiply for what is mathematically an
  O(m/64) shift-plus-conditional-XOR. Fixed by adding `double()`. Closed the 512-512 variant's
  4.4-4.6x-slower anomaly entirely (now ~2.4-2.5x *faster* than UAPKI at the same message sizes) and
  substantially improved the other four variants too (this waste existed at every field width, just
  less visibly before m=512 pushed it past "dramatic outlier"). See the Kalyna-XTS section above for
  the full before/after numbers.
- **The block-level "rough parity with UAPKI" claim (the very first table in this file, "Kalyna
  (single-block encrypt, nanoseconds")) is itself a measurement artifact, found 2026-07-26
  (`docs/DECISIONS.md` D-76)**: UAPKI's `encrypt_ecb`/`decrypt_ecb` allocate twice and free once per call
  (`dstu7624.c:2916,2922`), which dominates the timing of a single 16-64 byte block. Proven from
  numbers already in this file, no new measurement needed: UAPKI's own CMAC-at-1-MiB throughput
  (allocation-free `cmac_update`/`cmac_final`) is 1.33-2.71x *faster* than UAPKI's own block-cached
  number for the same variant - impossible unless the block number under-measures UAPKI's true
  per-block speed. This project's own CMAC-at-1-MiB tracks its own block-cached number within ~1.5%
  on every variant, confirming *this project's* block-level numbers needed no such correction. **The
  true core-round-function gap, with allocation removed from both sides, is larger than the
  block-level table implies** - UAPKI's round function is genuinely faster, ~2.7x at 128-128
  narrowing to ~1.3x at 512-512 - a core Kalyna-cipher-level gap, not specific to any mode. This is
  why Kalyna-CMAC's own gap (this file's CMAC section) needs no CMAC-specific explanation: it's
  simply exposing the real round-function gap directly, without the block-level table's allocation
  contamination.
- **Kalyna-CMAC/KW's `hazmat` API re-expanded the full key schedule on every call, T-127,
  2026-07-26**: `kalyna_cmac.rs`'s `mac`/`kalyna_kw.rs`'s `wrap`/`unwrap` took raw key bytes and
  built a fresh `ExpandedKey` internally every call, unlike `kalyna-block`/`gcm`/`xts`. Confirmed
  UAPKI's own benchmark harness (`bench.c`'s `cmd_kw`) caches its schedule once outside its own
  iteration loop - so this was a genuine asymmetry, not just an assumption. Fixed by adding
  `mac_with_cipher`/`wrap_with_cipher`/`unwrap_with_cipher` (take an already-expanded cipher) and
  wiring `uacrypt`'s benchmark loops to use them. For CMAC's own large-message benchmarks this cost
  was already amortized to nothing (confirmed unchanged after the fix); for KW's much smaller
  2-block-of-key-material benchmark it wasn't, and removing it narrowed UAPKI's lead by roughly
  14-31% across all five variants (see the Kalyna-KW section above) without eliminating it - the
  residual matches the core-round-function gap described in the point above.
- **Kalyna-GCM/GMAC, T-125, 2026-07-26**: an isolated timing diagnostic measured
  `hazmat::gf2m_wide`'s field multiply at 89.6% (m=128) to 94.3% (m=512) of GCM's per-block cost -
  the O(m²) bit-serial `poly_mul_wide`, not the block cipher, was the actual bottleneck (this is the
  profiling T-125's own text asked for, not an inference from aggregate numbers). Fixed with a
  4-bit-window comb multiply (same technique class as real-world GF(2^m) implementations, verified
  against every existing GCM/GMAC/XTS vector and property test, no new correctness test needed).
  This project's own GCM throughput improved ~1.7-2.3x across every variant; the 256-256/256-512
  cells that originally triggered T-125 (>2x slower at 1 MiB) narrowed to ~1.09-1.11x, and
  128-128/128-256/512-512 flipped from trailing or roughly-tied to clearly leading. GMAC (same field
  arithmetic) improved by the same mechanism, roughly doubling an already-large lead. **What this
  does not answer**: why UAPKI specifically wins the mid-size (256-*) variants and loses at the
  extremes (128-*/512-512) - the working hypothesis (not measured, from reading `gf2m_mul`,
  `dstu7624.c:2963-3001`) is that UAPKI's own Karatsuba multiply pays 3 heap allocations per call,
  amortized differently across the fewer-but-larger blocks a bigger `m` produces - flagged as the
  open remainder, not settled.
- **Neither gap is a correctness or `no_std` concern** — all of it is pure throughput, addressable later
  without touching the already-verified algorithm logic (confirmed for Strumok's fix: all existing
  tests, including the 4000-case outspace differential harness, still pass unchanged).

None of this changes any implementation's standing as a correctness oracle (`docs/ORACLES.md`) — a
reference implementation's whole reason for existing is auditable clarity, not speed, and UAPKI's
speed doesn't make it "more correct," just faster.

## Regression baseline

A named `criterion` baseline was saved the same day these numbers were recorded:

```
cargo bench -p dstu-core --bench kalyna --bench kupyna --bench strumok -- --save-baseline initial-2026-07-22
```

To check a future change against it:

```
cargo bench -p dstu-core --bench kalyna --bench kupyna --bench strumok -- --baseline initial-2026-07-22
```

**Updated 2026-07-22, same day**: once Strumok's ring-buffer/T-table change (D-26) landed, a second
baseline was saved specifically for Strumok, so future Strumok changes are checked against the
*optimized* form rather than the old, since-fixed one:

```
cargo bench -p dstu-core --bench strumok -- --save-baseline strumok-optimized-2026-07-22
cargo bench -p dstu-core --bench strumok -- --baseline strumok-optimized-2026-07-22  # to check
```

**Updated again 2026-07-22, same day**: Kalyna/Kupyna's `MDS_TABLE` change (D-27) landed too, so a
third baseline was saved for them:

```
cargo bench -p dstu-core --bench kalyna --bench kupyna -- --save-baseline kalyna-kupyna-optimized-2026-07-22
cargo bench -p dstu-core --bench kalyna --bench kupyna -- --baseline kalyna-kupyna-optimized-2026-07-22  # to check
```

**Updated again 2026-07-22, same day**: D-28's full fusion landed, so a fourth baseline was saved:

```
cargo bench -p dstu-core --bench kalyna --bench kupyna -- --save-baseline kalyna-kupyna-fused-2026-07-22
cargo bench -p dstu-core --bench kalyna --bench kupyna -- --baseline kalyna-kupyna-fused-2026-07-22  # to check
```

**Updated a third time 2026-07-22, same day**: D-29's `ExpandedKey` added new bench functions
(`*_encrypt_block_only`/`*_decrypt_block_only` in `benches/kalyna.rs`), so a fifth baseline covers
those too (Kupyna is unaffected by D-29, no new baseline needed there):

```
cargo bench -p dstu-core --bench kalyna -- --save-baseline kalyna-expandedkey-2026-07-22
cargo bench -p dstu-core --bench kalyna -- --baseline kalyna-expandedkey-2026-07-22  # to check
```

**Updated a fourth time 2026-07-22, same day**: D-30's decrypt fusion landed, so a sixth baseline
supersedes `kalyna-expandedkey-2026-07-22` for Kalyna:

```
cargo bench -p dstu-core --bench kalyna -- --save-baseline kalyna-decryptfusion-2026-07-22
cargo bench -p dstu-core --bench kalyna -- --baseline kalyna-decryptfusion-2026-07-22  # to check
```

`initial-2026-07-22`, `kalyna-kupyna-optimized-2026-07-22`, and `kalyna-expandedkey-2026-07-22` are
now all superseded for Kalyna (by `kalyna-decryptfusion-2026-07-22`, or `kalyna-kupyna-fused-2026-
07-22` for the two benches shared with Kupyna) and Strumok is still tracked against
`strumok-optimized-2026-07-22` — kept only as historical records, not what new changes should be
checked against.

**Updated 2026-07-26 (`docs/TASKS.md` T-128, `docs/DECISIONS.md` D-77)**: `encipher_round`/`fused_inv_round`
became const-generic over block size (see D-77 for the full mechanism), superseding
`kalyna-decryptfusion-2026-07-22` as the Kalyna baseline:

```
cargo bench -p dstu-core --bench kalyna -- --save-baseline pre-unroll-2026-07-26  # captured before the change
cargo bench -p dstu-core --bench kalyna -- --baseline pre-unroll-2026-07-26  # to check
```

**Before/after comparison, one clean run** (no other CPU-heavy process running concurrently — an
earlier attempt at this same comparison, taken while a background Miri run was active, produced a
spurious +4.9% "regression" reading on one cell purely from CPU contention, discarded rather than
published):

| Variant | Direction | Mode-level (Δ, key-expansion-dominated) | Block-only cached-schedule (Δ, isolates the round function) |
|---|---|---|---|
| 128-128 | encrypt | −11.8% | **−53.6%** |
| 128-128 | decrypt | −6.9% | **−51.9%** |
| 128-256 | encrypt | −12.3% | **−54.3%** |
| 128-256 | decrypt | −8.5% | **−51.3%** |
| 256-256 | encrypt | −5.7% | **−20.2%** |
| 256-256 | decrypt | −7.1% | **−40.9%** |
| 256-512 | encrypt | −5.8% | **−19.0%** |
| 256-512 | decrypt | −7.8% | **−36.5%** |
| 512-512 | encrypt | −3.2% | **−21.5%** |
| 512-512 | decrypt | −2.4% | **−15.3%** |

"Mode-level" is the full `encrypt_generic`/`decrypt_generic` call (key expansion + rounds +
zeroize) — small, sometimes noisy improvement, exactly as expected since key expansion still runs
through the unchanged runtime-`nb` round functions (the `kalyna_variant!` doc comment's own
"~60-79% of single-call time is key schedule" note). "Block-only" (`ExpandedKey::encrypt_block`/
`decrypt_block`, cached schedule) isolates the round function itself — the fair before/after metric
for this specific change — and shows the real win: largest at `nb=2` (the size that paid the worst
of the old bounds-check/oversized-buffer waste), smaller but still substantial at `nb=8` (contrary
to an initial prediction that the largest variant, already using the full buffer width, "might not
move at all" — bounds-check elimination and full loop unrolling help every size, not only the one
with wasted buffer space). Per D-34, this is criterion-based internal regression tracking only, not
a cross-implementation claim against UAPKI — the binary-level Kalyna-block table above was not
re-measured this session (see D-77/T-128).

**Updated 2026-07-27 (`docs/TASKS.md` T-134, `docs/DECISIONS.md` D-85)**: `sub_shift_mix`/`compress` became
const-generic over `COLUMNS` (Kupyna's own analogue of T-128's Kalyna rewrite), superseding
`kalyna-kupyna-fused-2026-07-22` as the Kupyna baseline:

```
cargo bench -p dstu-core --bench kupyna -- --save-baseline kupyna-pre-t134-2026-07-27  # captured before the change
cargo bench -p dstu-core --bench kupyna -- --baseline kupyna-pre-t134-2026-07-27  # to check
```

| Benchmark | Before | After | Change |
|---|---|---|---|
| Kupyna-256 / 64 B | 1.676 µs | 1.207 µs | −28.9% |
| Kupyna-512 / 64 B | 2.443 µs | 2.029 µs | −17.0% |
| Kupyna-256 / 1024 B | 11.396 µs | 8.163 µs | −30.7% |
| Kupyna-512 / 1024 B | 15.086 µs | 12.425 µs | −18.9% |
| Kupyna-256 / 65536 B | 660.20 µs | 474.13 µs | −30.4% |
| Kupyna-512 / 65536 B | 815.52 µs | 667.59 µs | −18.7% |

Per D-34, this is `criterion`-based internal regression tracking only, not a cross-implementation
claim against UAPKI — Kupyna's binary-level UAPKI comparison table (in its own section above,
"Updated 2026-07-27") has the independent binary-level re-measurement, which cross-validates these
numbers via a separate method rather than duplicating them here.

`target/criterion/` is gitignored (as usual for `target/`), so this baseline lives only on whatever
machine last ran the save command above — it is **not** a portable, cross-machine regression gate
(a laptop today vs. a CI runner tomorrow will disagree on absolute numbers regardless of any code
change). Its value is catching a *relative* regression on the same machine across commits, not
establishing a portable performance contract. Re-run the save command to refresh the baseline after
an intentional performance change.

**Updated 2026-07-27 (`docs/TASKS.md` T-135, `docs/DECISIONS.md` D-86)**: `apply_keystream` became a
batched/fixed-index bulk path over 128-byte blocks (Strumok's own analogue of T-128/T-134's
unrolling, though via a one-time array rotation rather than const-generic dispatch — see D-86 for
why), superseding `strumok-optimized-2026-07-22` as the Strumok baseline:

```
cargo bench -p dstu-core --bench strumok -- --save-baseline strumok-pre-t135-2026-07-27  # captured before the change
cargo bench -p dstu-core --bench strumok -- --baseline strumok-pre-t135-2026-07-27  # to check
```

| Benchmark | Change |
|---|---|
| Strumok-256 / 64 B | no change (−0.04%, within noise — 64 B never reaches the new 128 B bulk threshold) |
| Strumok-512 / 64 B | +2.3% (small, real — phase-boundary check overhead with no bulk path to amortize it) |
| Strumok-256 / 1024 B | **−53.5%** |
| Strumok-512 / 1024 B | **−53.7%** |
| Strumok-256 / 65536 B | **−64.7%** |
| Strumok-512 / 65536 B | **−64.7%** |

Per D-34, this is `criterion`-based internal regression tracking only — the Strumok binary-level
comparison table below has the independent, cross-implementation re-measurement.

**Updated 2026-08-03 (`docs/TASKS.md` T-172, `docs/DECISIONS.md` D-161)**: Kalyna's interior round
sequence became a genuine macro-generated unroll (`unroll_rounds!`, no `for` loop at all, `fused`
profile only — `small-tables` keeps the old runtime loop, see D-161 for the size trade-off this
split resolves), superseding `pre-unroll-2026-07-26` as the Kalyna baseline for the `fused` default
profile:

```
cargo bench -p dstu-core --bench kalyna -- --save-baseline t172-stage-b  # already saved, this pass
cargo bench -p dstu-core --bench kalyna -- --baseline t172-stage-b  # to check
```

| Variant | Direction | Block-only cached-schedule (Δ) |
|---|---|---|
| 128-128 | encrypt | **−26.4%** |
| 128-128 | decrypt | **−26.2%** |
| 128-256 | encrypt | **−25.0%** |
| 128-256 | decrypt | **−26.7%** |
| 256-256 | encrypt | **−31.4%** |
| 256-256 | decrypt | **−23.6%** |
| 256-512 | encrypt | **−23.0%** |
| 256-512 | decrypt | −2.2% |
| 512-512 | encrypt | +2.8% (near/at CI overlap — see D-161 for why `NB=8` encrypt specifically doesn't benefit) |
| 512-512 | decrypt | **−23.0%** |

Cross-checked binary-level (`uacrypt hazmat kalyna-block`, D-34's mandatory methodology, not just
in-process `criterion`): 128-128 encrypt −16.7%, 512-512 encrypt +2.0%, 512-512 decrypt −24.0% —
same direction and rough magnitude as the criterion numbers above. `small-tables`'s own numbers are
unaffected (it never reaches the unrolled code path) — its `.text` size grew independently by
+3.4%, an `NR`-const-generic side effect unrelated to unrolling, see D-161.

## Reproducing the C comparisons

Not committed to this repo by default (one-off, and pulling in a full UAPKI build is a lot of
scaffolding for something that isn't run again regularly) — but fully reproducible. **Exception:
the Kalyna-CMAC vs. UAPKI wrapper is committed** (`tests/oracle-harness/uapki-cmac-bench/
cmac_bench.c`, `docs/DECISIONS.md` D-83) since it had been rebuilt from scratch repeatedly in one week
(T-131/T-133/T-138) — promote another mode's wrapper the same way if it starts recurring, rather
than committing all of them preemptively.

1. **Oliynykov reference C**: build `oracles/kalyna-reference`/`oracles/kupyna-reference` directly
   (`gcc -O2 -I oracles/kalyna-reference <bench.c> oracles/kalyna-reference/{kalyna,tables}.c`),
   time `KalynaEncipher`/`KupynaHash` in a loop (context/key schedule set up once, outside the
   timed loop).
2. **UAPKI**: build `oracles/uapki/library/uapkic` via its own `CMakeLists.txt`
   (`-DUAPKI_LIBS_TYPE=STATIC -DUAPKI_DISABLE_COPY=ON`; on Windows/MinGW, the vendored
   `resource.rc` is UTF-16 and `windres` chokes on it — set `RESOURCE_RC` to empty in a working
   copy of the CMakeLists, not needed for a benchmark), then time `dstu7624_encrypt` /
   `dstu7564_init`+`update`+`final` / `dstu8845_crypt` through the public `ByteArray`-based API.
   **Faster alternative on Windows, found 2026-07-26 (T-121/D-71)**: the official
   `specinfo-ua/UAPKI` GitHub repo publishes a signed prebuilt `uapkic.dll` as a release asset
   (confirmed via `gh api repos/specinfo-ua/UAPKI/releases`) — exports every symbol needed, no
   VC++ redistributable dependency. `gendef uapkic.dll && dlltool -d uapkic.def -l libuapkic.a -D
   uapkic.dll` (both already on this machine via the WinLibs MinGW install, `.claude.local.md`)
   produces a plain import lib, so a C wrapper links with bare `gcc -luapkic` — skips CMake and the
   `resource.rc` workaround entirely. Use the vendored headers in `oracles/uapki/library/uapkic/
   include/` for exact signatures regardless of which build path is used; if in doubt whether a
   prebuilt DLL's ABI matches the vendored headers, `dstu7624_self_test()`/`dstu7564_self_test()`/
   `dstu8845_self_test()` (all exported) are a fast sanity check before trusting any numbers from
   it.
3. **outspace**: build `oracles/strumok-dstu8845` the same way as the existing
   `tests/oracle-harness/strumok-differential/` harness does, time `dstu8845_crypt` in a loop.

All timing done with `clock_gettime(CLOCK_MONOTONIC, ...)`, mean over many iterations (thousands
for small buffers, hundreds for the 64 KB case) to average out timer-resolution noise.

## vs. international-standard analogs (OpenSSL) — T-149, D-106

Every table above compares this project against other *DSTU* implementations (UAPKI, Oliynykov's
own reference, outspace) — the right comparison for "is this a competent implementation of the
standard," but not the question most first-time visitors actually have, which is closer to "how
does this compare to the algorithm I already know." This section answers that second question,
against the same three role-analogs the GitHub Pages landing page and `docs/dstu-crypto-project.md`
already name: **AES** for Kalyna, **Whirlpool** for Kupyna, **ChaCha20** for Strumok. This is a
speed baseline against familiar names, not a correctness oracle — `docs/ORACLES.md`'s trust matrix
is unchanged, OpenSSL is not added to it.

**Methodology deviation, stated plainly**: unlike every table above (a `gcc -O2` file-in/file-out
wrapper timed the D-34 way), these OpenSSL numbers come from OpenSSL's own `openssl speed`
subcommand — a different harness, not a wrapper this project wrote. `-elapsed` makes it use
wall-clock time (matching `uacrypt`'s own timing) instead of its default CPU-user-time divisor, and
`-bytes N` fixes its buffer size to match `uacrypt`'s. Both sides report **decimal** MB/s (10⁶
bytes/s — OpenSSL's own "1000s of bytes/s" output, `uacrypt`'s `bytes / seconds / 1e6`), so the
ratios below are apples-to-apples even though the two programs' internal timing loops differ. No
byte-identity check is meaningful here (unlike the UAPKI tables) — AES, Whirlpool, and ChaCha20 are
different algorithms from Kalyna/Kupyna/Strumok by design, there is nothing to byte-diff against.

**Machine/build**: same Ryzen 5 PRO 4650U dev machine as every table above, measured 2026-07-31.
OpenSSL 3.5.5 (27 Jan 2026), MinGW64 build (`gcc -m64 -O3`), the copy already on this machine's
`PATH` — nothing downloaded for this section, since it already covers AES, Whirlpool (via
`-provider legacy -provider default`), and ChaCha20 without needing libsodium as well.

**AES-NI/AVX2 caveat — read before the tables, not after**: OpenSSL's AES and ChaCha20 use CPU
instruction-set extensions (AES-NI, AVX2) that `dstu-core` has no equivalent to by design (no SIMD,
`CLAUDE.md` MVP scope). For AES, `OPENSSL_ia32cap="~0x200000200000000"` is OpenSSL's own documented
mechanism for disabling AES-NI/PCLMULQDQ, so both an AES-NI-on *and* an AES-NI-off column are
reported below — the off column is the one that actually answers "how good is this project's
Kalyna," the on column shows what hardware acceleration this project cannot claim. No equivalently
narrow, well-documented single flag was found to disable just ChaCha20's AVX2 path without risking
disabling unrelated optimizations too (an all-capabilities-zero test dropped AES itself to *below*
its own AES-NI-off number, suggesting it disables more than one extension at a time) — so ChaCha20
below is hardware-accelerated only, flagged the same way rather than presented as if it were a
clean software-vs-software comparison. **Whirlpool has no such caveat** — OpenSSL's implementation
is plain table-driven C with no ISA-specific fast path, so it's a genuinely clean comparison to
Kupyna's own software-only design.

### Kalyna vs. AES (single block, schedule cached, MB/s — higher is better)

| Variant | uacrypt | AES (AES-NI) | AES (AES-NI off) | vs. AES-NI-off |
|---|---|---|---|---|
| 128-128 | **222.22** | 1127.55 | 380.07 | 0.58x (AES software ~1.71x faster) |
| 128-256 | **158.42** | 900.35 | 272.69 | 0.58x (AES software ~1.72x faster) |

**256-256, 256-512, 512-512 have no AES row, and won't ever** — AES has one fixed 128-bit block
size; only Kalyna's two 128-bit-block variants share anything to compare against. Against
AES-NI (hardware), the gap is ~5.1-5.7x — that number describes ISA support, not this project's
Kalyna code, per the caveat above.

### Kupyna vs. Whirlpool (digest, MB/s — higher is better)

| Variant | Size | uacrypt | Whirlpool | Ratio |
|---|---|---|---|---|
| Kupyna-256 | 16 KiB | **134.36** | 201.51 | 0.67x (Whirlpool ~1.50x faster) |
| Kupyna-256 | 10 MiB | **136.46** | 198.57 | 0.69x (Whirlpool ~1.46x faster) |
| Kupyna-512 | 16 KiB | **95.86** | 201.51 | 0.48x (Whirlpool ~2.10x faster) |
| Kupyna-512 | 10 MiB | **97.24** | 198.57 | 0.49x (Whirlpool ~2.04x faster) |

Whirlpool's output is fixed at 512 bits regardless of input size, so Kupyna-256's comparison is
throughput-only (no matching output-size counterpart) — still valid, since both are hashing the
same input bytes at the same buffer size. This is the one clean, no-asterisk table in this section:
same optimization tier (table-driven software, no ISA extensions) on both sides, so a genuine ~1.5-
2.1x gap is the actual finding, not a hardware artifact.

### Strumok vs. ChaCha20 (keystream, MB/s — higher is better)

| Variant | Size | uacrypt | ChaCha20 (AVX2) | Ratio |
|---|---|---|---|---|
| Strumok-256 | 16 KiB | **1959.92** | 3266.65 | 0.60x (ChaCha20 ~1.67x faster) |
| Strumok-256 | 10 MiB | **1891.73** | 3169.75 | 0.60x (ChaCha20 ~1.68x faster) |
| Strumok-512 | 16 KiB | **1904.58** | 3266.65 | 0.58x (ChaCha20 ~1.72x faster) |
| Strumok-512 | 10 MiB | **1879.27** | 3169.75 | 0.59x (ChaCha20 ~1.69x faster) |

ChaCha20's key is fixed at 256 bits (XChaCha20 extends the *nonce*, not the key), so Strumok-512's
row has no size-matched counterpart either — shown anyway since it's the same role comparison, just
without a key-size match. **Given ChaCha20's AVX2 acceleration and Strumok's pure-software design,
~1.6-1.7x is a genuinely competitive result**, not the ~5x-class gap AES-NI produces — closer in
spirit to the Whirlpool comparison than the AES one, even though a clean AVX2-off number wasn't
produced for it.

**Reproducing**: `openssl speed -elapsed -evp <aes-128-ecb|aes-256-ecb> -bytes 16 -seconds 3` (add
`OPENSSL_ia32cap="~0x200000200000000"` for the AES-NI-off column); `openssl speed -provider legacy
-provider default -elapsed -evp whirlpool -bytes <16384|10485760> -seconds 3`; `openssl speed
-elapsed -evp chacha20 -bytes <16384|10485760> -seconds 2`. `uacrypt` side: `kalyna-block encrypt
--variant <v> --key <16-or-32-byte key> --in <16-byte block> --out ... --iterations 3000000`,
`kupyna-digest --variant <256|512> --in <16 KiB|10 MiB file> --out ... --iterations <2000|20>`,
`strumok-crypt --variant <256|512> --key <32-or-64-byte key> --iv <32-byte IV> --in <16 KiB|10 MiB
file> --out ... --iterations <3000|30>`.

### DSTU 4145 vs. ECDSA (sign/verify, ops/s — higher is better) — T-150

**The `verify/s` numbers below predate T-245b (2026-09-23).** Since T-245b, `m=163` `verify` also
checks `n*Q == O` (one extra scalar multiplication, D-203), so these numbers are optimistic until
they are re-measured.

`sign`/`verify` had no `--iterations` flag before this pass (unlike every other benchmarkable
command) - added for exactly this comparison (D-34's own policy: use the actual built binary, not
an internal `criterion` number, for any cross-implementation claim). The message is hashed once
before the timed loop starts (confirmed negligible: 255.98 ops/s on a 5-byte message vs. 254.51
ops/s on a 64 KiB message, within 0.6% - hashing cost genuinely doesn't move the number), and only
`sign_digest`/`verify_digest` itself is timed, key/signature parsed once outside the loop (same
D-80 discipline as every other table here). OpenSSL's own `openssl speed ecdsab163`/`ecdsap256`
already report `sign/s`/`verify/s` directly - no unit conversion needed, unlike the MB/s tables
above.

| | uacrypt (DSTU 4145) | OpenSSL nistb163 | OpenSSL nistp256 |
|---|---|---|---|
| sign/s | 255.98 (original, pre-D-108) | 5292.6 | 48059.1 |
| verify/s | 120.80 (original, pre-D-108) | 2732.6 | 16404.3 |
| vs. uacrypt (original) | — | ~20.7x faster (sign), ~22.6x faster (verify) | ~187.7x faster (sign), ~135.8x faster (verify) |

**This table's own conclusion is now reversed - superseded by T-198's hardware-`clmul` landing
(`docs/DECISIONS.md` D-184), kept above only as the historical starting point.** Current numbers
(`docs/PERFORMANCE.md`'s own T-198 section): `uacrypt` `sign` ~17,250-17,680 ops/s, `verify`
(fast path) ~16,745-17,000 ops/s.

| | uacrypt (DSTU 4145), current | vs. OpenSSL nistb163 | vs. OpenSSL nistp256 |
|---|---|---|---|
| sign/s | **~17,250-17,680** | **~3.3x faster** | ~2.7-2.8x slower |
| verify/s (fast path) | **~16,745-17,000** | **~6.1-6.2x faster** | **~roughly at parity** (~2-3.5% faster) |

**Two different comparisons, and the security-level caveat below still fully applies to how to
read them - only the direction of the `nistb163` comparison changed:**

- **`nistb163`** (a NIST/SECG binary curve, also over `GF(2^163)`) is the field-size-matched row -
  same underlying arithmetic cost class as this project's `gf2m163`, though **not the same curve**
  (different `b`, base point, order - this project's curve has `a = 1` per `curve163.rs`). This is
  the row that isolates "how good is this project's EC implementation" - **the answer used to be
  "not very, by a wide margin"; as of T-198 it's "faster," by a real margin, on both operations.**
  Read this as "the algorithmic gap (no windowing, see below) was real and is still there, but the
  hardware-`clmul` win was larger" - not as "the implementation quality gap reversed."
- **`nistp256`** (P-256, a prime-field curve) is the "ECDSA" most readers actually mean when they
  read that name, included because the landing page's own analog table just says "ECDSA" with no
  curve specified. **Security levels are not matched between any two rows here**: a 163-bit binary
  curve is roughly an 80-bit security level (legacy/deprecated in modern practice - OpenSSL still
  ships it, NIST no longer recommends new use), while P-256 is the current ~128-bit-security
  baseline. **Do not read the near-parity `verify` number as "DSTU 4145 matches modern ECDSA
  quality"** - a large part of P-256's own cost is OpenSSL doing genuinely more expensive math for a
  materially stronger security guarantee; landing within ~3.5% of it on `verify` reflects DSTU 4145
  operating at a weaker security level as much as it reflects this implementation's own speed. The
  `sign` gap to `nistp256` (still ~2.7-2.8x) is the more honest read of remaining algorithmic
  headroom, since `sign`'s scalar multiplication (both curves) is the operation neither side gets to
  shortcut via precomputed public points.

**Root cause, read from the code, not guessed**: `curve163.rs`'s own doc comment states its scalar
multiplication "always runs the full 163 iterations" - a plain constant-time double-and-add ladder,
deliberately not windowed/wNAF and with no precomputed multiples of the base point. OpenSSL's binary-
curve implementation uses windowed scalar multiplication with precomputation. This is the *dominant*
part of the gap - an algorithmic difference (iteration count and precomputation strategy), consistent
with this project's own MVP priority (`CLAUDE.md`: correctness first) and its documented constant-time
posture - a naive-but-constant-time ladder is the safe default this project chose over a
potentially-faster-but-harder-to-verify windowed implementation, not an oversight. **Corrected,
T-196, same session as the CLMUL work above**: there *is* now a CPU instruction-set asterisk to
disclose after all, just a secondary one, not the primary cause - see below.

**T-196, owner-requested ("Ми можем ще десь застосувати апаратні команди... розшири покриття"):
`hazmat::dstu4145::gf2m163` is `gf2m_wide`'s own T-195 question asked again, on the one other
algorithm in this project that does GF(2^m) binary-field carry-less multiplication.** Two real
findings, one abandoned mid-session for a security reason worth recording, not just a null result:

- **A 4-bit-window comb-method software rewrite of `poly_mul_wide`** (`gf2m163`'s `poly_mul_wide`
  was *still* the original right-to-left shift-and-add method - it never got `gf2m_wide`'s own
  T-125 comb-method upgrade) **was implemented, fully tested (proptest + two fixed edge cases for
  the m=163-is-not-a-multiple-of-4 top-nibble boundary), and then reverted before being kept as
  production code.** Reason: the comb method needs a secret-indexed `T[nibble]` table lookup - an
  acceptable trade for `gf2m_wide`'s GCM/GMAC tag (`H` is key-derived, not fresh secret data every
  call, `docs/DECISIONS.md` D-76 already accepted this there) but not here: `gf2m163::multiply`
  runs on `curve163::scalar_multiply`'s own secret-scalar intermediates (the signing nonce, the
  private key) - exactly the case this module's own module-doc-comment design principle
  ("**Branchless by construction**", no array indexing at all) exists to rule out, and exactly what
  `docs/SECURITY.md`'s D-19 secret-indexing carve-out requires specific justification for, not a
  default. Caught before landing, not after - the code and its tests were written, all green
  (including the two `advisor()`-flagged edge cases), then discarded on review rather than shipped
  with a side-channel regression on the highest-value secret in the whole project.
- **The hardware-`clmul` spike (chosen instead, for exactly the reason above: no secret-indexed
  memory access at all - `clmul64` is called for a fixed 9 `(i, j)` pairs unconditionally,
  independent of operand bits, matching the module's own branchless design rather than trading
  against it)**: measured, both architectures, same methodology as T-195's `gf2m_wide` spike
  (schoolbook, correctness-proptested against the existing `poly_mul_wide` first, then timed
  feeding the same production `reduce`):

| Machine | `FieldElement::multiply()` software | hardware-`clmul` | Speedup |
|---|---|---|---|
| Dev machine (Ryzen 5 PRO 4650U, `PCLMULQDQ`) | 1264.6-1269.0 ns/op | 19.4-19.9 ns/op | **~64-65x** |
| Raspberry Pi 5 (Cortex-A76, `PMULL`) | 1013.3 ns/op | 24.1-24.3 ns/op | **~42x** |

  Both reproduced stably across repeated runs. The speedup is far larger than `gf2m_wide`'s own
  6.35x/4.16x (T-195) because `gf2m163`'s *software* baseline never received the comb-method
  upgrade in the first place (see above) - this number is hardware-vs-original-bit-serial, not
  hardware-vs-already-optimized-software the way the GCM comparison was.

  **What this does *not* tell you: the real sign/verify speedup, which is not measured this
  session.** `curve163::scalar_multiply`'s own per-iteration ladder is genuinely multiply-heavy (8
  `multiply()` calls vs. 7 `square()` calls per iteration, counted directly from `curve163.rs` -
  the check `advisor()` asked for before writing any code, since a square-dominated function would
  have made this lever small the way it is for `invert()`'s own 9-multiply/~162-square addition
  chain) - so this is a real, usable lever, not a dead end. But `scalar_multiply` also calls
  `invert()` two to three times for its own affine y-recovery step, and `invert()` is
  square-dominated and does not go through `poly_mul_wide` at all (`square` uses the separate
  `square_wide`/`spread32to64` bit-spread, unaffected by any of this). The real `sign`/`verify`
  ops/s speedup this would produce is therefore meaningfully smaller than the raw ~64x/42x
  `multiply()` number - genuinely between "negligible" and "large," not pinned down without either
  wiring the hardware path into production (not done this session, same posture as T-195) or
  building a dedicated `scalar_multiply`-level timing harness (also not done). **Not picked up as
  production code** - lives in `gf2m163.rs`'s own `#[cfg(test)] mod clmul_spike`, reusing
  `gf2m_wide`'s `clmul_native` module directly (widened from `pub(super)` to `pub(crate)` for this
  reuse, the only production-visible change from this investigation) rather than a third
  reimplementation of the same two architecture-specific intrinsics. A real landing needs the same
  target-feature-detection/`no_std`/fallback design decision T-195 already scoped and left with the
  owner - this doesn't resolve that, it just confirms the same lever exists here too, with an even
  larger raw number and a real reason (not just caution) to have skipped the cheaper software
  alternative.

**Reproducing**: `openssl speed -elapsed -seconds 3 ecdsab163` / `ecdsap256` (no legacy provider or
`ia32cap` tricks needed - both curves are in the default provider on this build). `uacrypt` side:
`sign-keygen163 --out signing.key` (`sign-keygen` before T-332), `sign-pubkey --key signing.key --out verifying.key`, a tiny
(few-byte) `--in` file, then `sign --key signing.key --in msg.bin --out msg.sig --iterations 5000`
and `verify --key verifying.key --in msg.bin --sig msg.sig --iterations 2000`. T-196's own spike:
`cargo test --release --lib dstu4145::gf2m163::clmul_spike::isolated_timing_clmul_vs_software_multiply -- --ignored --nocapture`
(dev machine); same command over SSH on the Raspberry Pi, `~/cipher_ua` re-synced first.

### T-197: MULX/ADCX/ADOX for `dstu9041::{fp256,fp512}` — a negative result, portable code already wins

**Owner-requested, same "extend hardware coverage" thread as T-195/T-196, explicitly scoped this
time to require a genuinely cross-architecture answer** ("МULX/ADCX/ADOX теж досліди але врахуй щоб
працювало і на арм... треба щось спільне"). Unlike GF(2^m) carry-less multiplication (T-195/T-196,
where stable Rust has no portable primitive at all and hardware access genuinely requires
architecture-specific intrinsics), `fp256`/`fp512`'s `wide_mul`/`reduce_wide` (DSTU 9041's `F_p`
schoolbook multiply, the `crypto_box`/`crypto_box512` and DSTU 9041 signature hot path) is already
plain portable `u128`-based Rust (`sum = u128::from(a[i]) * u128::from(b[j]) + carry`, widening
multiply-accumulate, no per-limb branching). MULX/ADCX/ADOX are the x86 BMI2/ADX instructions that
target exactly this shape (`MULX`: 64x64→128 without touching flags, so two independent carry
chains can run through `ADCX`/`ADOX` in parallel) - the natural next question is whether the
existing portable code already gets that codegen, or is leaving it on the table.

**Asm check first** (`RUSTFLAGS="--emit=asm -C debuginfo=0"`, this project's own "spike before
rewrite" rule, `CLAUDE.md`): at this project's baseline `x86_64` target (no `target-feature`
assumed), `FieldElement::multiply()` compiles to the legacy `mulq`/`adcq`/`addq` idiom (20 `mulq`,
37 `adcq`, 26 `addq`, 101 `movq`). Rebuilding with `-C target-feature=+bmi2,+adx` swaps every `mulq`
for `mulxq` and drops the `movq` count to 48 (no `RAX`/`RDX` clobber to shuffle around) - **but the
`adcq`/`addq` counts don't change at all**: LLVM never emits `adcx`/`adox`, even with the feature
enabled. The dual-carry-chain half of ADX needs a source shape (two independent even/odd
accumulators) this generic `u128`-carry code doesn't have, and LLVM's instruction selection doesn't
restructure it automatically - so only half of the intended win is even reachable without a
hand-restructured multiply.

**Whole-function timing settles it either way**: a chained `acc = acc.multiply(x)` loop (200k
iterations, matching this project's own T-195/T-196 timing-spike shape,
`hazmat::dstu9041::fp256::bmi2_adx_timing::isolated_timing_multiply_chain`), built twice with
different `RUSTFLAGS` so there's no target-feature/inlining boundary inside one binary to confound
the number:

| Build | Dev machine (Ryzen 5 PRO 4650U) | Raspberry Pi 5 (Cortex-A76) |
|---|---|---|
| Baseline (no `target-feature` assumed) | 21.3-23.6 ns/op | 72.2-72.5 ns/op |
| `-C target-feature=+bmi2,+adx` (x86) / `-C target-cpu=native` (ARM) | 24.4-27.0 ns/op (**slower**) | 75.3 ns/op (no real change) |

Three repeated runs per row, both machines - the x86 regression is small but consistent in the same
direction every time, not noise. **Root cause**: `wide_mul`'s per-row carry propagation is a genuine
data dependency chain (`acc = acc.multiply(x)` waits on the previous result's every limb before the
next multiply can start), so it's latency-bound, not throughput-bound - `MULX`'s actual advantage
(freeing execution ports by not serializing through `RAX`/`RDX`) only pays off when there's
independent work to overlap with. There isn't any here, and the different register allocation/
scheduling `+bmi2,+adx` triggers came out a net loss on this specific chain.

**The ARM side turns out to already be the answer to "what's common"**: `FieldElement::multiply()`'s
baseline `aarch64` asm (`mul`+`umulh` for the 64x64→128 widening multiply, `adds`/`adcs`/`adc` for
the carry chain) is already AArch64's own idiomatic bignum pattern - `mul`/`umulh` and `adds`/`adcs`
are **base ISA, not an optional extension** to opt into (unlike BMI2/ADX on x86), so the same
portable `u128` Rust source produces it automatically, no `target-feature`/`target-cpu` flag
required. There is no ARM-side equivalent of "did we leave a lever unpulled" to check - the
lever doesn't exist as a separate opt-in on that architecture, it's just what the ISA always does.

**Conclusion: no production change.** Unlike T-195/T-196, this is a clean negative result, not a
spike parked pending a future landing decision - the existing single portable `wide_mul`/
`reduce_wide` implementation already is the best available code on both architectures, measured, not
assumed. Forcing BMI2/ADX would only be applicable to `x86_64` (never to the project's ARM/embedded
targets, breaking the "no build assumption may quietly assume a specific CPU family" rule,
`CLAUDE.md` MVP scope, for zero measured benefit on the one architecture it would apply to. `fp512`
was not separately re-measured - it shares the exact same `wide_mul`/`reduce_wide` shape as `fp256`
(schoolbook `u128`-accumulate, `docs/DECISIONS.md` D-176), just 8 limbs instead of 4, so the same
conclusion applies structurally rather than by a second measurement pass.

**Reproducing**: `RUSTFLAGS="-C target-feature=+bmi2,+adx" cargo test --release --lib
hazmat::dstu9041::fp256::bmi2_adx_timing::isolated_timing_multiply_chain -- --ignored --nocapture`
vs. the same command with `RUSTFLAGS` unset, on the dev machine; `RUSTFLAGS="-C target-cpu=native"`
vs. unset, same command, over SSH on the Raspberry Pi (`~/cipher_ua` re-synced first). Asm
inspection: `RUSTFLAGS="--emit=asm -C debuginfo=0" cargo build --release -p dstu-core --lib`, then
grep the `.s` file under `target/release/deps/` for the mangled `fp256::FieldElement::multiply`
symbol.

### T-198: hardware `clmul` landed - `gf2m_wide`/`gf2m163`, real end-to-end numbers, not projections

Owner-requested landing of the two levers T-195/T-196 measured but left as `#[cfg(test)]`-only
spikes ("імплементуй попередні дослідження з апаратним прискоренням які працюють" - explicitly
excludes T-197's negative MULX/ADCX/ADOX result). Full design/`advisor()`-review detail is in
`docs/DECISIONS.md` D-184 - this section is the measured numbers.

**Method**: same built-binary-only discipline as every table above (`docs/DECISIONS.md` D-34/D-170).
Kalyna-GCM 256-256 at 100 MiB, same command/methodology as T-195's own post-`reduce` table; DSTU
4145 `sign`/`verify` at the default (fast-path) `uacrypt` build, same command as T-153's table.
Every number below is a fresh measurement this task, repeated 2-3 times per row for stability
(ranges given where runs varied), not a single sample.

**Kalyna-GCM 256-256, 100 MiB (MB/s, higher is better)**:

| | Dev machine (Ryzen 5 PRO 4650U) | Raspberry Pi 5 (Cortex-A76) |
|---|---|---|
| Encrypt, post-T-195 (`reduce` fix only) | 34.96 | 37.33 |
| Encrypt, post-T-198 (`clmul` landed) | **~132-134** | **82.39** |
| Decrypt, post-T-195 | 30.16 | 37.04 |
| Decrypt, post-T-198 | **~135-139** | **85.75** |
| Speedup (encrypt / decrypt) | **~3.8x / ~4.6x** | **~2.21x / ~2.31x** |

Sanity-checked against each machine's own bare-cipher (Kalyna-XTS, no tag) ceiling before being
trusted, same discipline as the earlier CLMUL spike's own `KALYNA_XTS_256_256_CEILING_MB_S`
constant: dev machine 163.82/155.55 MB/s (pre-existing number, table above), Raspberry Pi
**93.78 MB/s** (measured this task, `kalyna-xts encrypt --variant 256-256`, same 100 MiB payload -
no prior Pi XTS number existed to reuse). Neither new GCM number exceeds its machine's ceiling
(dev: ~81-85% of it; Pi: ~88-91% of it) - both land close enough to the bare cipher that GCM's own
tag-multiply cost, T-125/T-195's original bottleneck, is now a minority of the total rather than
the dominant term it was before either fix.

**DSTU 4145 `sign`/`verify`, default (fast-path) build (ops/s, higher is better)**:

| | Dev machine | Raspberry Pi 5 |
|---|---|---|
| `sign`, pre-T-198 (T-153 baseline) | 667.39 | *(no prior Pi baseline - new data point)* |
| `sign`, post-T-198 | **~17,250-17,680** | **~14,290-14,400** |
| `verify` (fast path), pre-T-198 | 524.01 | *(no prior Pi baseline)* |
| `verify` (fast path), post-T-198 | **~16,745-17,000** | **~14,930-16,040** |
| Speedup (dev machine only, no prior Pi row to compare against) | **~26x / ~32x** | — |

**Larger than T-196's own "expect modest" caveat anticipated, and here's why that caveat was
wrong**: `invert()`'s addition chain is squaring-dominated and never touches `poly_mul_wide` at all
(T-196 already knew this), but `scalar_multiply`'s own ladder - the actual bulk of `sign`'s cost,
one full 163-iteration constant-time double-and-add - is multiply-heavy (8 `multiply()` vs. 7
`square()` per iteration, T-196's own gating check). What the pre-landing caveat missed:
`square_wide`'s bit-spread was already known to be far cheaper than a full schoolbook carry-less
multiply (T-153/D-109 built its own ~2.6-4.4x speedup on exactly that asymmetry), so once
`multiply()` itself got ~64x cheaper, the *previously-hidden* multiply cost dominating each ladder
iteration came fully off the table, not just partially - a large end-to-end win in hindsight, not a
surprising one.

**Reproducing**: `cargo build --release -p uacrypt`, then (100 MiB payload, `openssl rand -out
payload.bin 104857600`): `kalyna-gcm encrypt/decrypt --variant 256-256 --key ... --nonce ... --in
payload.bin --out ... --tag ... --iterations 5` (same as the T-195 table's own command);
`kalyna-xts encrypt --variant 256-256 --key ... --tweak ... --in payload.bin --out ... --iterations
5` for the ceiling row (32-byte tweak, not 16 - `l(p)`-sized key material, distinct from GCM's
nonce); `sign-keygen163`/`sign-pubkey`/`sign --iterations 5000`/`verify --iterations 5000` as T-153's
table. Correctness spot-checked before timing (`cmp` on the GCM round trip) on every run.

### `verify`: classic vs. fast path (ops/s — higher is better) — T-151/D-108

**The `verify/s` numbers below predate T-245b (2026-09-23).** Since T-245b, `m=163` `verify` also
checks `n*Q == O` (one extra scalar multiplication, D-203), so these numbers are optimistic until
they are re-measured.

**Absolute numbers in this section and the next (T-153) are superseded by T-198's hardware-`clmul`
landing** (see that section above) - `FieldElement::multiply()` got ~64x cheaper on capable CPUs
independently of which `verify_combine` algorithm wraps it, so both the "fast path" and
"`small-tables`/classic" absolute figures below are stale; the **relative** ~1.9-2.0x gap between
them held (`docs/resource-profiles.md` has the current absolute numbers). Kept as the historical
record of what D-108/D-109 measured at the time, not corrected in place.

Following the root cause above, `verify`'s own `s*G + r*Q` combine step (both scalars public,
unlike `sign`'s secret-nonce multiplication) got a second, faster implementation - projective
(López-Dahab) coordinates + Shamir's trick, deferring every field inversion in the computation to
one at the end, instead of the classic path's two full constant-time ladders plus their own final
inversions. Gated behind the **existing** `small-tables` Cargo feature (same one Kalyna/Kupyna/
Strumok already use for their own big-table/small-table split, same polarity: default = fast,
`small-tables` = classic, unchanged) - see `docs/DECISIONS.md` D-108 for the full design and why
this reuses that flag for a code-size/audit-surface tradeoff rather than a flash-table one.
`sign`/`verifying_key()` (secret-scalar operations) are completely unaffected - `scalar_multiply`
itself was not touched.

| Profile | verify ops/s |
|---|---|
| Default (fast path) | **239.31** |
| `small-tables` (classic, unchanged) | 120.06 |
| Speedup | **~1.99x** |

Fresh release builds this session, same key/signature/message across both binaries, both confirmed
to actually verify successfully before timing. This narrows T-150's `nistb163` gap (still ~21-23x
slower there) from the `verify` side alone by roughly half - `sign` is unaffected by this change,
so the `sign/s` numbers in the table above still reflect the classic (only) implementation.

**Reproducing**: build once with `cargo build --release -p uacrypt` (default profile) and once
with `cargo build --release -p uacrypt --features dstu-core/small-tables`, running each binary's
`verify --key ... --in ... --sig ... --iterations 5000` in turn (same `sign-keygen163`/`sign-pubkey`/
`sign` setup as the table above - `sign`'s own output is unaffected by either feature, so one
signature/key pair works for both `verify` runs).

### GF(2^163) field arithmetic: bit-interleave `square` + Itoh-Tsujii `invert` — T-153/D-109

**Absolute numbers in this section's table are superseded by T-198's hardware-`clmul` landing**
(see that section above and `docs/resource-profiles.md` for current numbers) - kept as the
historical record of what this entry measured at the time, not corrected in place. The 667.39/
524.01/328.20 row below is exactly the "pre-T-198" baseline T-198's own writeup compares against.

Following an owner request for a bigger win than D-108's ~1.99x (the two options originally floated
- table-based squaring and windowing `verify_combine` - were found, via an advisor-reviewed cost
analysis, to either reintroduce D-19's secret-indexing question or have a low ~1.1-1.2x ceiling; see
`docs/DECISIONS.md` D-109 for the full analysis), `gf2m163::square()` (previously
`self.multiply(self)`, zero shortcut) and `invert()` (previously a direct 162-multiply Fermat
exponentiation, despite its own doc comment naming Itoh-Tsujii as the intended approach) were
replaced with a bit-interleave squaring identity and a 9-multiply addition-chain inversion,
respectively - both **unconditional**, every build profile, including `sign`/`verifying_key()` for
the first time (D-108 explicitly left `scalar_multiply`, `sign`'s only scalar-multiplication path,
untouched).

| | `sign` ops/s | `verify` ops/s (default/fast path) | `verify` ops/s (`small-tables`/classic) |
|---|---|---|---|
| Pre-D-108 baseline (T-150) | 255.98 | 120.06 | 120.06 |
| Post-D-108 (T-151) | 255.98 (unaffected) | 239.31 | 120.06 (unaffected) |
| Post-D-109 (this entry) | **667.39** | **524.01** | **328.20** |
| Speedup vs. immediately-prior row | **~2.61x** | **~2.19x** | **~2.73x** |
| Cumulative speedup vs. pre-D-108 baseline | **~2.61x** | **~4.37x** | **~2.73x** |

Cumulatively, this narrows the `nistb163` gap from the table above to **~7.9x slower** (`sign`, was
~20.7x) and **~5.2x slower** (`verify`, was ~22.6x). The plan's own pre-committed threshold for
pursuing a further windowed `verify_combine` (Phase D) was "only if cumulative `verify` gain lands
below ~3.5x" - at ~4.37x, that threshold is already exceeded, so windowing was explicitly not
pursued this pass (see D-109's own "Phase D decision" section for the full reasoning, not repeated
here).

**Reproducing**: same binaries/setup as the table above (`cargo build --release -p uacrypt` and
`--features dstu-core/small-tables`), `sign --key signing.key --in msg.bin --out msg.sig
--iterations 5000` and `verify --key verifying.key --in msg.bin --sig msg.sig --iterations 5000` on
each binary in turn.

### DSTU 9041 / `crypto_box` + `crypto_box512` (`box-seal`/`box-open`, `box-seal512`/`box-open512`) — T-179/T-194

Two tables, at two different levels, per owner feedback 2026-08-06 that a "similar-regime" binary
comparison is required, not just a primitive-level one: the ops/s table below measures the *raw
scalar multiplication* only (mirroring `openssl speed ecdh`'s own scope), the MB/s table further
down measures the *full sealed-box operation* against OpenSSL's own closest full-envelope
equivalent (`openssl cms`). Neither replaces the other — they answer different questions ("how fast
is our EC math" vs. "how fast is a real seal/open call").

**The full-operation numbers below predate T-248 (2026-09-23).** Since T-248, `open` recomputes the
recipient's public key (one extra scalar multiplication), so the `box-open`/`box-open512` rows are
optimistic until they are re-measured. The raw scalar-multiplication table is unaffected.

**All numbers in this section also predate T-290 (2026-09-26, `docs/DECISIONS.md` D-225).** The
`fp256`/`fp512` masks now pass through `black_box` so that they cannot compile to branches. That
costs about 1.57x (`crypto_box`) and 1.19x (`crypto_box512`) per seal/open, in an in-process
diagnostic on the dev machine. Every table here, the raw scalar-multiplication one included, is
optimistic until re-measured. **T-291 (D-227) adds about 2x more on x86_64** (bitwise carries in
`hazmat::limb`): about 3.1x (`crypto_box`) and 2.3x (`crypto_box512`) against these tables in total.

**T-194 (2026-08-08) extends both tables to `crypto_box512`/`l(p)=512` (E512/1, T-193) alongside the
original `crypto_box`/`l(p)=256` numbers, and both curve sizes were re-measured fresh in the same
sitting** — the `l(p)=256` numbers below are *not* T-179's original figures spliced in; several
commits landed since (T-192/T-193 and others), so reusing stale numbers next to fresh 512 ones
would not have been a valid same-session comparison. Platform scope: the Ryzen dev machine and the
Raspberry Pi (`[[raspberry-pi-uacipher]]`), both fresh-built (`cargo build --release -p uacrypt`,
verified via `--help | grep 512` that both `*512` subcommands are actually present before trusting
any Pi number — the Pi's repo copy is `tar`+`ssh`-synced, not a git remote, so it is stale by
construction until re-synced).

**Not a D-34 MB/s cross-implementation comparison at the primitive level** — that methodology is for
symmetric primitives being compared against a second implementation of the *same* construction; no
second DSTU 9041 implementation exists anywhere (`docs/ORACLES.md`), and MB/s is meaningless for a
fixed-size asymmetric operation regardless. Instead, following `sign`/`verify`'s own T-150 precedent
(compare ops/s against OpenSSL doing the closest equivalent job, on the actual built binary — D-34's
"use the real binary, not an internal `criterion` number" policy still applies), this measures
`uacrypt box-seal`/`box-open`/`box-seal512`/`box-open512` against `openssl speed ecdh`, since
`hazmat::dstu9041::curve{256,512}::Point::scalar_multiply` is what dominates both operations' cost,
and `openssl speed ecdh` measures exactly one scalar multiplication per reported op.

**`box-seal`/`box-open` are not directly comparable 1:1 to one `ecdh` op, at either curve size —
read the ratio with this in mind, not as a raw "X times faster/slower" claim**: `seal` performs
*two* scalar multiplications per call (`encryption{,512}.rs::encrypt`'s `R = epsilon*P` and
`T = epsilon*Q`), and `open` also performs two (`curve{256,512}::point_from_x`'s
subgroup-membership check `scalar_multiply(&order())`, plus `encryption{,512}.rs::decrypt`'s
`T' = e*R'`) — both genuinely necessary, not incidental overhead (the subgroup check specifically is
T-177's own cofactor-4 security fix for `l(p)=256`, independently re-derived and re-confirmed
applicable for `l(p)=512` in D-176/D-178, not skippable at either size). Re-checked directly against
`encryption512.rs`/`curve512.rs` for T-194, not assumed to carry over from the `l(p)=256` write-up —
same two-scalar-mult shape confirmed at `l(p)=512` too. OpenSSL's `ecdh` benchmark was not
independently re-derived to confirm it measures only one scalar multiplication per op with no other
included overhead, so no further per-scalar-mult normalization is attempted here — the raw ops/s
numbers are reported as measured, with this caveat stated plainly rather than a precise-looking
ratio that isn't actually verified.

**Primitive-level ops/s**

| | `uacrypt` `crypto_box` (l(p)=256) | OpenSSL brainpoolP256r1 | OpenSSL X25519 | `uacrypt` `crypto_box512` (l(p)=512) | OpenSSL brainpoolP512r1 | OpenSSL X448 |
|---|---|---|---|---|---|---|
| ops/s — dev machine | seal **3355.93** / open **2833.72** | 2906.0 | 30941.2 | seal **417.78** / open **355.48** | 851.3 | 6665.3 |
| ops/s — Raspberry Pi | seal **909.71** / open **776.20** | 1283.0 | 5995.0 | seal **140.07** / open **119.03** | 221.0 | 1611.0 |

- **`brainpoolP{256,512}r1`** are the field-size-matched rows — same prime-modulus bit-length class
  as E256/1's/E512/1's own `p`, though not the same curve (different `a`/`b`, base point, order).
  `box-seal`/`box-open` land in the same order of magnitude as their matched row at both sizes,
  despite each performing two scalar multiplications where `ecdh` performs one — a genuinely
  competitive result for a from-scratch, non-vectorized implementation with a generic
  (non-Montgomery-ladder) complete addition law, not a red flag to investigate further.
- **`X25519`/`X448`** are the "modern ECDH most readers actually mean" rows (448-bit `X448` is the
  closest standard Montgomery curve to E512/1's 512-bit field — there is no 512-bit member of the
  Curve25519/Curve448 family). The gap is expected at both sizes, not a sign of a correctness or
  quality problem: both fields/scalar multiplications were specifically designed for software speed,
  unlike E256/1's/E512/1's general-purpose fields and complete (branch-free but not ladder-shaped)
  twisted-Edwards addition law. Do not read this ratio as "DSTU 9041 is worse than modern ECC" for
  the same reason T-150's own p256 caveat applies: part of this gap is OpenSSL using a curve/field
  genuinely optimized for this exact operation, not purely an implementation-quality gap.
- **`l(p)=512` drops substantially from `l(p)=256`** (dev machine: seal ~8.0x, open ~8.0x; Pi:
  seal ~6.5x, open ~6.5x) — expected from a 512-bit field multiply and a longer scalar ladder, and
  the discriminating sanity check that these numbers are actually measuring what they claim to (a
  512 row landing close to the 256 row would mean the KEM work was hoisted out of the timed loop,
  D-80's exact failure shape — re-checked against `box_seal512`/`box_open512`'s own `--iterations`
  runners in `crates/uacrypt/src/lib.rs`, written fresh for T-193, not copy-paste-stale).

**Reproducing (primitive-level)**: `cargo build -p uacrypt --release`, then
`target/release/uacrypt box-keygen[512] --out box.key`, `box-pubkey[512] --key box.key --out
box.pub`, `box-seal[512] --key box.pub --in msg.txt --out msg.box --iterations 5000` (2000/500 on
the Pi — the l(p)=512 loop is slow enough there that a smaller N is more practical), `box-open[512]
--key box.key --in msg.box --out msg.out --iterations <same N>` (a short `msg.txt`, well under
either curve's KEM seed size — `seal`'s cost is dominated by the EC operations regardless of message
length). OpenSSL side: `openssl speed -seconds 2 ecdh`, reading the **stdout** summary table (the
`Doing … ops in Ts` progress lines are on stderr, not stdout — D-170's own gotcha, easy to miss in a
merged `2>&1` capture) for the `brainpoolP256r1`/`X25519`/`brainpoolP512r1`/`X448` rows.

#### Same-regime comparison: full sealed-box vs. OpenSSL CMS (`crypto_box`/`crypto_box512`, 10 MiB, MB/s) — T-179/T-194 addendum

The table above only measures the EC scalar multiplication, not a full seal/open call over a real
message. `box-seal`/`box-open` (both curve sizes) do a full hybrid operation — KEM wrap, KDF, then a
`crypto_secretstream`-chunked symmetric encrypt/decrypt of the actual message (D-169/D-182) — so the
closest matching OpenSSL *regime* is its own hybrid-envelope construction, `openssl cms
-encrypt`/`-decrypt` with an EC recipient (ephemeral ECDH via `dhSinglePass-stdDH-sha1kdf-scheme` +
AES-256-CBC bulk encryption) — not `openssl speed ecdh`, which never touches a message at all. D-34's
10 MiB-mandatory rule for variable-length messages applies here for the same reason it applies to
every symmetric mode's table: at 10 MiB, one-time setup (key schedule, X.509 cert parse, the KEM's
two scalar multiplications) is negligible next to the bulk-encryption work that actually dominates a
real call.

**Setup**: two OpenSSL EC self-signed certificates as the CMS recipient — `prime256v1` for the
`l(p)=256` row (unchanged from T-179), `brainpoolP512r1` for the new `l(p)=512` row (the
field-size-matched curve confirmed present in `openssl speed ecdh`'s own table above; verified it
actually round-trips through `openssl cms` before timing anything, per T-194's own explicit
"don't assume" instruction — a small payload encrypt→decrypt→`cmp` cycle passed cleanly, no fallback
to `secp521r1` needed):
```
openssl ecparam -name prime256v1 -genkey -noout -out ec256.key
openssl ecparam -name brainpoolP512r1 -genkey -noout -out ec512.key
MSYS_NO_PATHCONV=1 openssl req -new -x509 -key ec256.key -out ec256.crt -days 1 -subj "/CN=test"
MSYS_NO_PATHCONV=1 openssl req -new -x509 -key ec512.key -out ec512.crt -days 1 -subj "/CN=test"
```
plus a `uacrypt` keypair via `box-keygen[512]`/`box-pubkey[512]` at each size, and a shared payload
round-tripped through all four combinations.

**`openssl cms -encrypt`/`-decrypt` silently truncate binary input at the first `0x1A` byte unless
called with `-binary`** — without it, OpenSSL's default S/MIME-oriented text-mode content handling
stops at what it reads as a text EOF marker (T-179's own finding, re-applied here rather than
rediscovered). `-binary` on both `-encrypt` and `-decrypt`; every number below was preceded by a
byte-for-byte `cmp` round trip at both curve sizes.

**Payload size: 1 GiB, not D-34's usual 10 MiB — a deliberate deviation for this one comparison,
found necessary this session, not a general change to the 10 MiB rule.** `openssl cms` has no
internal iteration flag, so each measured call is a fresh `openssl.exe`/`openssl` process; a first
pass at 10 MiB found process-spawn overhead (~40 ms/spawn on the Windows dev machine, `openssl
version` N=20) was roughly **half** of each CMS call's own ~83-91 ms total at that size — enough to
materially understate OpenSSL's real throughput and understate the true gap to `uacrypt`. At 1 GiB
(102.4x the payload, 3 iterations), the same ~40 ms spawn cost is under 1% of each multi-second call
— confirmed by re-measuring: OpenSSL's reported MB/s roughly **doubled** between the 10 MiB and 1 GiB
passes while `uacrypt`'s own numbers stayed flat (expected, since `--iterations` runs in one process
and was never affected by this). The table below is the corrected, spawn-neutralized 1 GiB version;
the intermediate 10 MiB figures are not kept as a second table since they're a strictly worse
measurement of the same thing, not a different one worth publishing alongside. **On the Raspberry
Pi, this confound was already negligible at 10 MiB** (~3.6 ms/spawn, N=20, against multi-second CMS
calls) — the Pi row below is a separate 1 GiB re-run for size-parity with the dev-machine row, not
because its 10 MiB number needed correcting.

| | `uacrypt` `crypto_box` (l(p)=256) | OpenSSL CMS `prime256v1` + AES-256-CBC | `uacrypt` `crypto_box512` (l(p)=512) | OpenSSL CMS `brainpoolP512r1` + AES-256-CBC |
|---|---|---|---|---|
| seal/encrypt MB/s — dev machine (1 GiB) | **16.32** | **205.59** | **15.01** | **205.27** |
| open/decrypt MB/s — dev machine (1 GiB) | **16.98** | **296.45** | **15.95** | **317.12** |
| seal/encrypt MB/s — Raspberry Pi (100 MiB) | **12.37** | **19.09** | **12.35** | **19.19** |
| open/decrypt MB/s — Raspberry Pi (100 MiB) | **12.44** | **12.47** | **12.41** | **18.49** |

- **MB/s is essentially flat between `l(p)=256` and `l(p)=512` on `uacrypt`'s side, and close on
  OpenSSL's** — the expected and discriminating result: `crypto_box512` reuses the identical bulk
  path (D-182 deliberately fixed the KEM seed at 32 bytes/256 bits, not `l(p)=512`'s full 424-bit
  capacity, precisely so `Kupyna256Kdf` → `crypto_secretstream` carries over unchanged), and the two
  KEM scalar multiplications are sub-millisecond and negligible against a gigabyte-scale bulk
  operation. `uacrypt`'s own ~6-9% spread between the two sizes here (vs. ~1-2% at 10 MiB, N=10) is
  attributable to the smaller N=3 sample at this payload size, not a size-dependent cost — not chased
  further, out of scope for a measurement table.
- **Dev machine: OpenSSL is substantially faster at both sizes** — ~12.6-13.7x sealing, ~17.5-19.9x
  opening. This is the corrected, true gap: the 10 MiB pass previously published here (~7.5-8.7x) was
  itself an underestimate caused by process-spawn overhead dominating OpenSSL's short per-call time,
  not a separate finding to reconcile. For context: `hazmat::kalyna_gcm::Kalyna256_256Gcm` alone
  reaches 17.09 MB/s at 10 MiB (this doc's own Kalyna-GCM 256-256 row) — `crypto_box`/`crypto_box512`
  sit right at that ceiling, meaning `crypto_secretstream`/`crypto_box`'s own per-call framing and
  allocation overhead adds little on top of the underlying cipher; essentially all of the gap to
  OpenSSL traces to the symmetric bulk-encryption layer, not the KEM. See the algorithmic
  investigation below for where that gap actually comes from.
- **Raspberry Pi: OpenSSL is faster but by a much smaller margin than on the dev machine** —
  roughly 1.0-1.55x across the four cells (as close as a near-tie on `prime256v1` decrypt: 12.47 vs.
  `uacrypt`'s own 12.44), not the dev machine's ~12.6-19.9x. Measured at 100 MiB (not 1 GiB — the Pi's
  `/dev/mmcblk0p2` is a 28G card that hit 100% full mid-run at 1 GiB, freed by deleting the scratch
  payloads before re-running smaller; 100 MiB is still ~2500x the Pi's own ~3.6 ms spawn-overhead
  floor found in T-194, so this confound stays neutralized at this size too) — the dev-machine and
  Pi rows are at different payload sizes for this reason, both individually spawn-overhead-clean,
  not a hidden regime mismatch. This is the same qualitative platform reversal already documented for
  Kalyna/Kupyna vs. UAPKI on this Pi (`[[raspberry-pi-uacipher]]`, D-33) and already noted in T-194's
  own 10 MiB pass — not root-caused further here either, see the symmetric-layer decomposition below
  for where the dev-machine gap traces to (the same ISA-level argument likely applies on the Pi too,
  though ARM has its own separate AES hardware instruction, AES-256 encryption/decryption, which
  would make this comparison a smaller ISA gap there than on x86-64 — not independently confirmed
  this session).

**Reproducing (same-regime, 1 GiB)**:
```
openssl ecparam -name prime256v1 -genkey -noout -out ec256.key
openssl ecparam -name brainpoolP512r1 -genkey -noout -out ec512.key
MSYS_NO_PATHCONV=1 openssl req -new -x509 -key ec256.key -out ec256.crt -days 1 -subj "/CN=test"
MSYS_NO_PATHCONV=1 openssl req -new -x509 -key ec512.key -out ec512.crt -days 1 -subj "/CN=test"
openssl rand -out payload.bin 1073741824
# time N iterations of each, e.g. N=3 (openssl cms has no internal iteration flag):
openssl cms -encrypt -binary -recip ec256.crt -aes-256-cbc -in payload.bin -out payload256.p7 -outform DER
openssl cms -decrypt -binary -inkey ec256.key -recip ec256.crt -in payload256.p7 -inform DER -out payload256.dec
openssl cms -encrypt -binary -recip ec512.crt -aes-256-cbc -in payload.bin -out payload512.p7 -outform DER
openssl cms -decrypt -binary -inkey ec512.key -recip ec512.crt -in payload512.p7 -inform DER -out payload512.dec
# uacrypt side, same payload, one process, N iterations built in:
target/release/uacrypt box-keygen256 --out box256.key && target/release/uacrypt box-pubkey --key box256.key --out box256.pub
target/release/uacrypt box-keygen512 --out box512.key && target/release/uacrypt box-pubkey --key box512.key --out box512.pub
target/release/uacrypt box-seal --key box256.pub --in payload.bin --out payload256.box --iterations 3
target/release/uacrypt box-open --key box256.key --in payload256.box --out payload256.unbox --iterations 3
target/release/uacrypt box-seal --key box512.pub --in payload.bin --out payload512.box --iterations 3
target/release/uacrypt box-open --key box512.key --in payload512.box --out payload512.unbox --iterations 3
# (recorded with 0.4's `box-pubkey512`/`box-seal512`/`box-open512`; since 0.5.0, T-257, the plain
# commands read the curve from the key and run the same code)
```

#### Where the gap actually comes from: symmetric-layer decomposition — T-194 follow-up (owner-requested)

The two tables above answer "how much slower" but not "at which layer" — owner-requested follow-up,
`advisor()` consulted first and gave the actual redirect that shaped this section: an EC-layer
investigation was the wrong axis, because at bulk-message scale the two KEM scalar multiplications
are ~0.3 ms each against a multi-second call (~0.001% of total time) — cheap enough that *any*
EC-side optimization (windowing, a fixed-base precomputed table) is structurally incapable of moving
the MB/s number in the table above, regardless of how much faster it made the EC math. The real
question is which of `crypto_box`'s three composed layers (KEM, `crypto_secretstream` framing,
Kalyna-GCM itself) actually accounts for the gap to OpenSSL, mirrored against CMS's own layers
(ASN.1/cert envelope, AES-256-CBC itself) — settled by measuring each layer in isolation rather than
reasoning about it.

**Method**: dev machine, 100 MiB payload (not 1 GiB — light enough to avoid the Raspberry Pi's own
disk-space ceiling hit while collecting these numbers, still ≥250x the ~40 ms spawn-overhead floor
established above, so still fully spawn-neutralized), same `-binary`/`cmp`-round-trip discipline.
`uacrypt encrypt`/`decrypt` is `crypto_secretstream` alone, no KEM at all (D-68); `uacrypt hazmat kalyna-gcm
... --variant 256-256` is Kalyna-GCM alone, no streaming framing (D-56); `openssl enc -aes-256-cbc
-K <hex> -iv <hex>` is raw AES-256-CBC alone, no CMS/ASN.1/certificate envelope.

| Layer | Encrypt/seal MB/s | Decrypt/open MB/s | Payload |
|---|---|---|---|
| `crypto_box` (full: KEM + KDF + `crypto_secretstream`) | 16.32 | 16.98 | 1 GiB |
| `crypto_secretstream` alone (no KEM) | 15.30 | 11.37 | 100 MiB |
| Kalyna-GCM 256-256 alone (raw cipher **+ AEAD tag**, no streaming framing) | 14.25 | 15.90 | 100 MiB |
| Kalyna-XTS 256-256 alone (raw cipher, **no tag/MAC at all**) | 163.82 | 155.55 | 100 MiB |
| OpenSSL CMS (full: ASN.1 + cert + ECDH-KDF + AES-256-CBC) | 205.59 | 296.45 | 1 GiB |
| OpenSSL raw AES-256-CBC alone (`openssl enc`, no envelope) | 261.78 | 402.44 | 100 MiB |

**Correction, same session, owner pushback ("в нас калина була сотні мегабайт на секунду")**: the
first version of this table stopped at Kalyna-GCM and concluded "Kalyna itself is the ceiling,"
attributing the ~14-16 MB/s figure to the block cipher and framing it as an AES-NI-vs-no-hardware-
instruction ISA gap. **That attribution was wrong, and the owner's memory was right** — this
project's own Kalyna cipher reaches ~155-164 MB/s at bulk scale (confirmed via `kalyna-xts`, which
has no authentication tag at all — pure block-cipher throughput, `--variant 256-256`, same 100 MiB
payload, same machine). Adding `kalyna-xts` to this table the moment the owner's number didn't match
the writeup's own claim is what caught the error — the ~14-16 MB/s figure was Kalyna-GCM specifically,
and this project already has a fully root-caused, on-the-record explanation for why GCM is ~10x
slower than the bare cipher, found independently in an earlier session and not reconnected to this
investigation until now: **`hazmat::gf2m_wide`'s GF(2^m) field multiply — the DSTU 7624 GCM/GMAC
tag's own accumulator, `docs/DECISIONS.md` D-56 divergence 3, one real multiply per block against
the actual field element `H`, not a fixed sparse constant like XTS's tweak-doubling — was isolated-
timing-measured at 89.6% (m=128) to 94.3% (m=512) of GCM's entire per-block cost** (T-125/D-76,
2026-07-26; already improved once there, ~1.8-2.3x, by replacing a bit-serial schoolbook multiply
with a 4-bit-window comb method — the published post-fix 256-256 GCM number, 17.09-17.17 MB/s at
10 MiB, is what this session's own 14.25-15.90 MB/s number matches, within normal N=5-vs-N=50/
payload-size noise, not a new regression). **This session's error was framing, not a new bug**: it
correctly measured Kalyna-GCM, but mis-attributed GCM's own known, separately-documented tag-multiply
bottleneck to "the cipher" and then to "an ISA gap with no lever available" — exactly backwards, since
T-125/D-76 already found and partially fixed a real, non-ISA, algorithmic lever in this exact spot,
and the doc comment in `gf2m_wide.rs` itself says so.
- **Kalyna-GCM's own GF(2^256) tag multiply, not the block cipher and not the KEM/framing, is the
  ceiling on our side.** `crypto_box`'s full stack (16.32/16.98 MB/s from the main table above) is
  not measurably slower than bare Kalyna-GCM (14.25/15.90) — confirming the ~0.001%-of-call-time KEM
  estimate empirically — but bare Kalyna-GCM is itself ~10x slower than the bare cipher with no tag
  (163.82/155.55 via XTS). The one real framing cost found on top of GCM: `crypto_secretstream`'s own
  decrypt path runs ~28% slower than raw Kalyna-GCM's own decrypt (11.37 vs 15.90 MB/s) — reproduced
  independently at both 1 GiB and 100 MiB, so a real, repeatable asymmetry, not noise — a genuine
  small finding for a future `crypto_secretstream` decrypt-path investigation, but far too small to
  explain the overall gap to OpenSSL on its own.

**T-195's word-wise `reduce` lever, implemented same session (not just planned)**: before touching
`poly_mul_wide`, a chained timing split (`gf2m_wide.rs`'s own `isolated_timing_gf2m256_
poly_mul_wide_vs_reduce_split` diagnostic) found `reduce` — the bit-at-a-time top-down fold-down,
untouched since before T-125 — was actually **~62-64% of `Gf2m256::multiply()`'s total**, the
*larger* term, not `poly_mul_wide`; a hardware carry-less-multiply rewrite of `poly_mul_wide` alone
would have reached at most ~38% of the total. `reduce` was rewritten test-first as a word-wise
closed form (every pentanomial term for m=128/256/512 is `< 64`, so a whole word folds down in one
step instead of 64) — correctness gated by a proptest cross-check against the retained old bit-
serial implementation (kept as `reduce_bit_serial_reference`, `#[cfg(any(test, kani))]`) plus
exhaustive `#[cfg(kani)]` proofs for all three field sizes (Windows cannot run Kani at all, D-102 —
CI is the actual verification venue for those). All 41 test binaries, doctests, and the official
Kalyna-GCM/GMAC/XTS vectors for every variant still pass unchanged.

| Layer | Encrypt/seal MB/s | Decrypt/open MB/s | Payload |
|---|---|---|---|
| Kalyna-GCM 256-256 alone, **post-T-195 word-wise `reduce`** | **34.96** | **30.16** | 100 MiB |
| Kalyna-GCM 256-256 alone, pre-T-195 (bit-serial `reduce`, table above) | 14.25 | 15.90 | 100 MiB |

A real, measured **~2.45x encrypt / ~1.90x decrypt** speedup on Kalyna-GCM alone, built binary,
same machine/variant/payload/iteration count as the pre-fix row — not a projection.
`reduce`'s own isolated cost dropped from ~62-64% of `multiply()`'s total to ~2.7% (17.6 ns/op vs.
~832-838 ns/op, m=256, chained measurement), which also **reopens** the hardware
carry-less-multiply question: with `reduce` no longer competing for the larger share,
`poly_mul_wide` is back to being ~97%+ of `multiply()`'s remaining cost — closer to the ~89.6-94.3%
T-125 originally measured against the *whole* per-block cost than the "at most 38%" this session's
earlier spike estimated, since that estimate was made before `reduce` itself got fixed. A
`PCLMULQDQ`/`PMULL` rewrite of `poly_mul_wide` is therefore back to being the single largest
remaining lever on this layer, not a diminished one — still not picked up as code this session, see
`docs/TASKS.md` T-195 for the scoping constraints (target-feature detection, `no_std` compatibility,
fallback path, `--emit=asm` spike) that still apply.

**T-195 Tier 1 hardware-`clmul` spike, same session, `advisor()`-directed design, measured on both
architectures this project targets** — a real question needing a real answer before committing to a
rewrite, not estimated: does `PCLMULQDQ` (x86-64) / `PMULL` (AArch64, via Rust's `aes` target
feature — confirmed by this project's own `rustc --print target-features` output on the Pi, "CPU
fuses AES/PMULL and EOR operations") actually move `Gf2m256::multiply()`'s throughput, not just
`poly_mul_wide` in isolation? A schoolbook (not Karatsuba — checkable limb-by-limb) combination of
16 pairwise hardware 64x64->128-bit carry-less multiplies, correctness-proptested against the
existing software `poly_mul_wide` first (`clmul_poly_mul_wide_matches_software_reference`, all
three field sizes, both architectures, all green), then timed feeding the *same production*
word-wise `reduce` this session's earlier fix landed — not a second reduce implementation, and not
`poly_mul_wide` alone (this session's own earlier "at most 38%" estimate is exactly the mistake
shape a `poly_mul_wide`-only number would repeat).

| Machine | `Gf2m256::multiply()` software | `Gf2m256::multiply()` hardware-`clmul` | Speedup |
|---|---|---|---|
| Dev machine (Ryzen 5 PRO 4650U, `PCLMULQDQ`) | 505.8 ns/op | 79.7 ns/op | **6.35x** |
| Raspberry Pi 5 (Cortex-A76, `PMULL`) | 487.2 ns/op | 117.2 ns/op | **4.16x** |

Both reproduced stably across repeated runs (dev: 6.12-6.35x across two runs; Pi: 4.16x identical
across two runs). m=128/512 measured too (dev: 1.84x/11.61x; Pi: 1.90x/5.35x) — m=512's much larger
speedup (schoolbook scales as `limbs²`, so 64 pairwise clmuls vs. m=256's 16) is the strongest
result of the three, but m=256 is what `crypto_secretstream`/`crypto_box` actually run through, so
it's the one that matters for the bulk-throughput number in the tables above.

**What this means for real Kalyna-GCM throughput — a back-of-envelope projection, not an end-to-end
measurement** (the spike is diagnostic-only, feature-gating/`no_std`/fallback design not resolved,
`poly_mul_wide` itself untouched in production): swapping `multiply()`'s measured software-vs-
hardware delta into each machine's *real, measured* Kalyna-GCM 256-256 per-block time (100 MiB,
same methodology as the table above) and holding the cipher-block/framing cost fixed:

| Machine | Real GCM now (post-T-195 `reduce` fix) | Projected with hardware `clmul` | Kalyna-XTS ceiling |
|---|---|---|---|
| Dev machine, encrypt | 34.96 MB/s | ~68 MB/s | 163.82 MB/s |
| Dev machine, decrypt | 30.16 MB/s | ~52 MB/s | 155.55 MB/s |
| Raspberry Pi 5, encrypt | 37.33 MB/s | ~68 MB/s | *(not separately measured on Pi)* |
| Raspberry Pi 5, decrypt | 37.04 MB/s | ~67 MB/s | *(not separately measured on Pi)* |

(Pi's own real Kalyna-GCM 256-256 number is new this session too — 100 MiB, same `kalyna-gcm`
CLI/methodology, re-synced repo since the Pi's copy predated the word-wise `reduce` fix: **12.35 ->
37.33 MB/s encrypt, 12.41 -> 37.04 MB/s decrypt, ~3.0x**, a real measured T-195 result on the second
architecture, not projected — bigger than the dev machine's own ~2.45x/1.90x, consistent with the
old bit-serial `reduce` costing proportionally more on this CPU.) Both projected numbers land
comfortably under their respective XTS (bare-cipher) ceilings, and the projection is *smaller* than
the raw `multiply()` speedup (6.35x/4.16x) would suggest on its own, because Kalyna256-256's own
`encrypt_block` (201.4 ns dev / 323.4 ns Pi) stops shrinking and becomes the new floor once the tag
multiply gets small enough — the expected diminishing-returns shape once a two-term sum stops being
dominated by one term. **Not picked up as code this session** — the spike lives in
`hazmat::gf2m_wide.rs`'s own `#[cfg(test)] mod clmul_spike` (and `clmul_native`, one module per
architecture), correctness-proptested, timed, and left there; a real landing still needs the
feature-detection/`no_std`/fallback design `docs/TASKS.md` T-195 already scoped as a separate,
un-started decision.

- **AES-256, not CMS's envelope, is the ceiling on OpenSSL's side, and by a wide margin.** Raw
  `openssl enc` (261.78/402.44 MB/s) is *faster* than full CMS (205.59/296.45 MB/s) — CMS's own
  ASN.1/certificate/ECDH-KDF envelope costs OpenSSL real throughput too (~21-27%), proportionally
  similar to `crypto_secretstream`'s own framing tax on us. This also answers the I/O-vs-crypto-bound
  question `advisor()` raised about the CMS numbers above: if 205-296 MB/s were an I/O ceiling rather
  than a crypto one, raw `openssl enc` on the same disk/OS would have hit the same ceiling — instead
  it goes materially faster, so CMS's own envelope overhead (not disk I/O) explains the difference.
- **The dominant term is Kalyna-GCM's software GF(2^256) tag multiply (~10x slower than the bare
  cipher) vs. AES-GCM's own GHASH — which, on any x86-64 CPU built since ~2010, runs on a dedicated
  hardware instruction (`PCLMULQDQ`, carry-less multiply), not software.** This is a genuine ISA gap,
  but at the *authentication-tag* layer specifically, not the block cipher: `hazmat::kalyna`'s own
  cipher (`fused` profile, D-38/D-39) is already competitive — Kalyna-XTS's ~155-164 MB/s sits in the
  same order of magnitude as AES-NI-off software AES (272-380 MB/s, this doc's own "Kalyna vs. AES"
  table above) rather than the ~18-27x gap the first version of this section claimed. This project has
  already spiked and closed two Kalyna round-function rewrite investigations with no code change
  (T-129/D-88, T-139/D-87) — the cipher itself is not the open question. **The tag multiply is a
  different, more promising target that T-125/D-76 already validated as real and already partially
  fixed once**: `hazmat::gf2m_wide::poly_mul_wide`'s 4-bit-window comb method was never compared
  against a hardware carry-less-multiply instruction (`PCLMULQDQ` on x86-64, `PMULL` on AArch64) —
  unlike the Kalyna-cipher case, this is not a closed investigation, it is an unexplored lever with a
  precedent (AES-GCM's own GHASH uses exactly this instruction for exactly this reason) — see
  `docs/TASKS.md` T-195 "Tier 1" for the corrected recommendation.

**Reproducing**:
```
openssl rand -out payload.bin 104857600
KEY=$(openssl rand -hex 32); IV=$(openssl rand -hex 16)
# raw AES-256-CBC, no envelope:
openssl enc -aes-256-cbc -K $KEY -iv $IV -in payload.bin -out payload.aesenc
openssl enc -d -aes-256-cbc -K $KEY -iv $IV -in payload.aesenc -out payload.aesdec
# Kalyna-GCM alone, no streaming framing:
target/release/uacrypt hazmat kalyna-gcm encrypt --variant 256-256 --key gcmkey.bin --nonce nonce.bin --in payload.bin --out payload.enc --tag tag.bin --iterations 5
target/release/uacrypt hazmat kalyna-gcm decrypt --variant 256-256 --key gcmkey.bin --nonce nonce.bin --in payload.enc --out payload.dec --tag tag.bin --iterations 5
# Kalyna-XTS alone, no tag/MAC at all - isolates the bare cipher from GCM's own tag-multiply cost:
target/release/uacrypt hazmat kalyna-xts encrypt --variant 256-256 --key xtskey.bin --tweak tweak.bin --in payload.bin --out payload.xtsenc --iterations 5
target/release/uacrypt hazmat kalyna-xts decrypt --variant 256-256 --key xtskey.bin --tweak tweak.bin --in payload.xtsenc --out payload.xtsdec --iterations 5
# crypto_secretstream alone, no KEM:
target/release/uacrypt keygen --out sym.key
target/release/uacrypt encrypt --key sym.key --in payload.bin --out payload.enc
target/release/uacrypt decrypt --key sym.key --in payload.enc --out payload.dec
```

### `uacrypt encrypt`/`decrypt` buffered file I/O — T-286 (2026-10-19)

Since T-284 the records are written whole (one `write` per 8 KiB record, not four), so T-286's
original +20% in-process estimate no longer applied; re-measured as the built binary before
changing anything (D-34). Change: a 64 KiB `BufWriter` in the file `--out` (flushed and checked in
`Output::finish` before `sync_all`), a 64 KiB `BufReader` under every file `--in`, and the
read-ahead chunk buffer reused instead of allocated per record. 256 MiB random input, key file,
file `--in`/`--out`, MB/s, base and buffered binaries interleaved (2 x 4 rounds each).

| Machine | encrypt base | encrypt buffered | decrypt base | decrypt buffered |
|---|---|---|---|---|
| Windows 11, Ryzen (dev machine) | 80-94 (median ~91) | 89.8-103.3 (median ~101) | 85-107 (median ~105) | 112.5-117.8 (median ~117) |
| Raspberry Pi 5, Debian 12 aarch64 | 44.7-54.0 (median ~53.5) | 54.2-55.1 (median ~54.8) | 52.8-53.6 (median ~53.4) | 54.6-55.5 (median ~55.0) |

About +11% on Windows (every buffered round beat every base round of its pair), +2-3% on the Pi,
where the cipher, not the syscall count, is the limit. Windows numbers move a lot between rounds
(`sync_all` and the on-access scanner); read the ranges, not single rounds.

### `crypto_box`/`crypto_box512` `open` with the public key cached in `SecretKey` — T-287 (2026-10-19)

`SecretKey` now computes `e * P` once (`from_bytes`/`generate`) instead of on every `open`
(the D-201 KDF binds it), and `point_from_x` uses a precomputed `a * d^-1` instead of one
`invert` per call. `uacrypt box-open --iterations` (key loaded once, 1 KiB message), Windows dev
machine, release binary, 3 rounds each:

| Curve | before (ms/op) | after (ms/op) | ops/s before -> after |
|---|---|---|---|
| E256/1 (`crypto_box`) | 1.63-1.73 | 1.12-1.19 | 578-612 -> 837-896 |
| E512/1 (`crypto_box512`) | 9.64-10.53 | 6.59-6.99 | 95-104 -> 143-152 |

About a third off `open` on both curves. `from_bytes`/`generate` are one ladder slower; that is a
wash for a caller that rebuilds the key for every call (the Python, Node.js, Ruby, PHP and Java
bindings take the secret key as bytes per call), and a gain for one that keeps it (the C ABI
handle, so .NET, Go and C++).

### `crypto_box384` next to the other two curves — T-297 (2026-10-20)

`uacrypt box-seal`/`box-open --iterations` (keys loaded once, 1 KiB message), release binary, 3
interleaved rounds per curve; Windows dev machine (200 iterations) and the Raspberry Pi 5 (aarch64,
100 iterations). ms/op:

| Curve | Windows seal | Windows open | Pi seal | Pi open |
|---|---|---|---|---|
| E256/1 (`crypto_box`) | 0.96 | 1.10-1.11 | 1.64 | 1.89 |
| E384/1 (`crypto_box384`) | 2.63-2.68 | 3.04-3.05 | 4.47 | 5.11-5.12 |
| E512/1 (`crypto_box512`) | 5.64-5.68 | 6.48-6.57 | 9.53 | 10.87-11.14 |

E384/1 sits where its field size puts it: about 2.8x E256/1 and half of E512/1 on both machines
(a 6-limb field multiply over a 384-step ladder). The KW-p step (one 128-byte wrap) does not show
at this scale.

### The cost of wiping secret temporaries — T-340 (2026-12-22)

`uacrypt sign`/`box-open --iterations` with a 5-byte message, release binaries built before and
after T-340 and T-341, Windows dev machine, 8 interleaved rounds per command, median per operation:

| Command | before | after | change |
|---|---|---|---|
| `sign`, m=163 | 145 us | 155 us | +6% |
| `sign`, m=257 | 424 us | 430 us | +1% |
| `sign`, m=431 | 1167 us | 1190 us | +2% |
| `box-open`, E256/1 | 2.69 ms | 2.67 ms | -1% |
| `box-open`, E384/1 | 7.37 ms | 7.40 ms | +0.4% |
| `box-open`, E512/1 | 15.92 ms | 15.97 ms | +0.3% |

The rounds of one binary differ by a few percent, so only the m=163 change stands out; a second run
(16 rounds) gave +8% by median and +4% by minimum. Compare the two columns only: the machine ran
about 2.4 times slower than for the T-297 table above. That is the machine, not the code: a build
of the T-297 commit, run next to these two, was as slow (`box-open`, E384/1: 8.6-9.5 ms).
