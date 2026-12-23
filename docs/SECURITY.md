# docs/SECURITY.md

Threat model, hard constraints, and dependency vetting for this project. Applies from the first
line of core code — not a post-MVP addendum.

## Threat model

In scope:
- Attacker who can observe ciphertext/signatures/hashes produced by correct use of the API
  (standard cryptanalytic attacker).
- Attacker who can supply malformed/adversarial input to parsers (DER/ASN.1-like structures,
  message framing) — must not panic, must not read out of bounds.
- Attacker who can time software-level operations (timing side channels in constant-time-sensitive
  code paths: comparisons, branching/indexing on secret data).

Explicitly out of scope (until stated otherwise):
- **Hardware side-channel attacks (SPA/DPA, power/EM analysis).** Software constant-time
  discipline (see below) reduces exposure but is not equivalent to and must never be marketed as
  side-channel resistance. That requires a dedicated, separate hardware audit; see
  `docs/dstu-crypto-project.md` MVP scope. Real-hardware (STM32/ESP32) validation is a distinct
  post-MVP phase.
- Formal state certification by Держспецзв'язку — voluntary category for an open GitHub library;
  see `docs/dstu-crypto-project.md` "State certification".

## CLI/binary attack surface (`uacrypt`)

The threat model above is stated at the library (`dstu-core`) level; `uacrypt` (the CLI binary,
`crates/uacrypt`) adds its own boundary - untrusted file contents, argv, and exit codes - which the
same "attacker who can supply malformed/adversarial input" scope extends to. In scope specifically:

- **On-disk wire formats as adversarial input**: a `--in` file is not guaranteed to be genuine
  output of the corresponding `encrypt`/`sign`/`box-seal`/etc. command - truncation, tampering (any
  byte, including framing/tag bytes, not just payload), and cross-format confusion (feeding one
  command's output to a different command that expects a similarly-shaped file, e.g. a `keygen` key
  where a `box-keygen` key is expected - same length, different meaning) must all fail cleanly, not
  panic or silently produce wrong output. For key files this is closed by construction since 0.5.0:
  every key file names its kind and carries a check value, and a command refuses any other kind
  by name before doing any work (T-256, `docs/DECISIONS.md` D-212).
- **No partial output on failure**: a command that fails partway through must not leave a
  half-written `--out` behind for a later, unrelated read to pick up.
- **`--in`==`--out` (in-place usage)** must not corrupt data even when a command's own
  implementation reads and writes the same path in more than one step.

Real-subprocess coverage for this boundary lives in `crates/uacrypt/tests/` (`docs/TASKS.md`
T-200) - `std::process::Command`-spawning the actual compiled binary, not the library's `run()`
in-process, since exit codes, stdout/stderr routing, and real-filesystem behavior are only
observable at the real process boundary. Two real findings from this suite: `strumok-crypt
--in`==`--out` used to silently truncate the input to zero bytes at exit code 0 before a fix
(`docs/DECISIONS.md` D-187); and confirmation, at this same CLI/file boundary rather than only
`hazmat`'s in-process API, that both a constructed order-2 DSTU 4145 public key (`verify --key`)
and a constructed order-2 `crypto_box` ciphertext (`box-open`, the `r=p-1` case, D-167 Finding 1)
are genuinely rejected. The order-4 question D-173 left open is answered (D-248, 2026-10-22): no
point of order 4 exists on E256/1, E384/1 or E512/1 - `a*d` is a square, so the two points at
infinity are rational and of order 2, and `E(F_p) = Z/2 x Z/2 x Z/n`. The points outside `<P>`
have order `2n`, and `point_from_x`'s `n*Q` check rejects all of them.

## Elliptic-curve exposure

Recorded 2026-12-08 (`docs/TASKS.md` T-333, `docs/DECISIONS.md` D-274). On 2026-12-05 Anthropic and
OpenAI said in a joint statement that their researchers had separately found weaknesses "in some
of the cryptography that protects the internet", that "the weaknesses are in the underlying
mathematics", that the findings "aren't an immediate threat to the public", and that they "do not
affect NIST's post-quantum standards" (anthropic.com/news/joint-statement-cryptography). It points readers to "the steps
the NSA has laid out" in an NSA announcement of 2026-12-02, not read for this section. The
statement names no algorithm and the methods are not published. Press reports citing unnamed
people say the work concerns elliptic-curve cryptography and appears to "only affect a weaker
version of E.C.C." (The New York Times, 2026-12-07); that is unconfirmed, and nothing says which curves, sizes or fields count as weaker. This section
therefore records what in this library depends on elliptic curves, not a verdict on any curve.

**What depends on the elliptic-curve discrete logarithm problem (ECDLP).** Generic security below
is the Pollard-rho estimate, about half the bit size of the group order.

| Module | Curve | Generic security | If ECDLP on it falls |
|---|---|---|---|
| `crypto_sign` | DSTU 4145, binary field `m=163` | about 80 bits - legacy, not for new keys (D-185) | signatures can be forged from then on |
| `crypto_sign257` | DSTU 4145, binary field `m=257` | about 128 bits | signatures can be forged from then on |
| `crypto_sign431` | DSTU 4145, binary field `m=431` | about 215 bits; 192 with its Kupyna-384 digest | as above |
| `crypto_box` | DSTU 9041 E256/1, prime field | about 128 bits | every stored ciphertext can be opened, however old |
| `crypto_box384` | DSTU 9041 E384/1, prime field | about 192 bits | as above |
| `crypto_box512` | DSTU 9041 E512/1, prime field | about 256 bits | as above |

The two rows differ in when the damage lands. A broken signature curve lets an attacker forge new
signatures; a signature checked before the break, with the check recorded, is not affected. A
broken `crypto_box` curve exposes every ciphertext an attacker recorded earlier ("store now,
decrypt later"), so data that must stay secret for years is the more urgent case. Moving to a
larger curve helps only if the attack's cost grows with the curve size; if it removes the problem's
hardness itself, no curve size helps.

**What does not depend on it.** Kalyna, Kupyna, Strumok and everything built only on them:
`crypto_secretbox`, `crypto_secretstream`, `crypto_stream`, `crypto_auth`, `crypto_kdf`,
`crypto_generichash`, and `crypto_pwhash` (Argon2id). The symmetric half of `crypto_box` is
unaffected, but its key comes from the elliptic-curve step.

**Binary fields.** DSTU 4145 works over `GF(2^m)`. The Weil descent (GHS) attack can break some
binary curves whose degree `m` is composite. 163, 257 and 431 are prime, and the attack is proven
to fail for all cryptographically interesting curves over `GF(2^N)` with `N` in [160, 600] prime:
Menezes and Qu ("Analysis of the Weil Descent Attack of Gaudry, Hess and Smart", CT-RSA 2001,
LNCS 2020), with the range as stated by Maurer, Menezes and Teske (LMS J. Comput. Math. 5, 2002,
section 1), which was read; the 2001 paper itself was not. Index-calculus approaches
through summation polynomials claim subexponential cost for binary curves under heuristic
assumptions that are disputed, and none is practical at these sizes. Still, binary curves have
drawn more structural attacks than prime-field ones. Separately, and without giving a security
reason, NIST SP 800-186 (February 2023) deprecates its own binary curves, saying that the use of
prime curves "is strongly recommended". Both are further reasons to treat `m=163` as legacy.

**Earlier signal: NSA's 2015 CNSA guidance.** In 2015 NSA replaced Suite B with the CNSA suite:
national security systems were told to stop using ECDH/ECDSA on P-256 and use P-384 only, while
preparing for post-quantum algorithms. At that guidance's bar, the 128-bit rows above
(`crypto_sign257`, `crypto_box`) sit at the dropped P-256 level and `crypto_box384` at the P-384
level; `crypto_sign` (`m=163`) sits below anything Suite B ever allowed.

**What this project did.** `uacrypt` makes `m=257` signing keys by default and warns on every use
of an `m=163` key (T-332). The library, the C ABI and all eight bindings deprecate `crypto_sign`
(`m=163`) and expose each curve-based module's classical security level as a constant
(`CLASSICAL_SECURITY_BITS`, T-334(a), D-275), so an application can enforce its own minimum.
From 0.10.0 `uacrypt box-keygen` makes E384/1 keys, at the CNSA P-384 level; E256/1 is
`box-keygen256` (T-338, D-279). For signatures at that level `uacrypt sign-keygen431` makes an
`m=431` key (`crypto_sign431`, D-280); `sign-keygen` stays `m=257`.
In the library the unsuffixed `crypto_box` stays E256/1, and new
code should pick `crypto_box384`. A hybrid `crypto_box` that adds a post-quantum KEM is proposed as T-334 and awaits the
owner's decision. Revisit this section when details of the attack are published.

## Known cryptanalysis (third-party literature)

Three papers sit in `docs/papers/` and were never actually surfaced anywhere in this project's
docs until this note (2026-07-31) — not a font-encoding failure like the ones corrected in
`docs/ORACLES.md` the same day, just genuinely unread. None of these change the constant-time/
dual-oracle posture above; they're recorded here because a threat model that omits published
third-party attacks on its own primitives isn't a complete one, even when none of the attacks
reach the full cipher.

- **`docs/papers/Kalyna_attacks.pdf`** (Akshima, Chang, Ghosh, Goel, Sanadhya, "Single Key Recovery
  Attacks on 9-round Kalyna-128/256 and Kalyna-256/512") — a multiset (meet-in-the-middle-variant)
  key-recovery attack reaching **9 of Kalyna-128/256's 14 rounds** (data/time/memory:
  `2^105 / 2^245.83 / 2^226.86`) and **9 of Kalyna-256/512's 18 rounds**
  (`2^217 / 2^477.83 / 2^443.45`).
- **`docs/papers/Kalyna_improved_MITM_attacks.pdf`** (Lin, Wu, "Improved Meet-in-the-Middle Attacks
  on Reduced-Round Kalyna-128/256 and Kalyna-256/512") — improves the above via a key-dependent
  sieve technique: **9 of 14 rounds on Kalyna-128/256**, and **11 of 18 rounds on Kalyna-256/512**
  (the paper's own claimed best-known results at time of writing).
- **`docs/papers/Kupyna_analysis.pdf`** (Zou, Dong, "Cryptanalysis of the Round-Reduced Kupyna Hash
  Function") — a rebound-attack collision on **5 of Kupyna-256's 10 rounds**
  (`hazmat::kupyna::Kupyna256`'s round count, confirmed against `crates/dstu-core/src/hazmat/kupyna.rs`)
  at `(2^120, 2^64)` time/memory, plus guess-and-determine meet-in-the-middle pseudo-preimage
  attacks on **6 rounds of both Kupyna-256 and Kupyna-512** (`Kupyna512` is 14 rounds) at
  `(2^250.33, 2^250.33)` and `(2^498.33, 2^498.33)` respectively.

**Reading these correctly**: every attack above is round-reduced — none reaches the full cipher
(Kalyna's full round counts are 10/14/14/18/18 across its five variants; Kupyna-256/512 are
10/14). This is not evidence of a break in `hazmat::kalyna`/`hazmat::kupyna` as shipped, and this
project makes no claim that these margins are unassailable either — it's the normal state of a
young-ish national-standard cipher accumulating third-party cryptanalysis, tracked here so a
future session doesn't have to rediscover these papers exist. Revisit this section if a future
attack closes the gap to the full round count for either cipher.

- No primitive is implemented without citing the specific spec section (DSTU text, page/clause,
  or the author's reference-implementation source) it was verified against. Record the citation
  in `docs/DECISIONS.md`.
- No secret-dependent branching. Secret-dependent array indexing is limited to fixed-latency
  table lookups mirroring the DSTU reference implementations (S-box/GF-multiplication substitution
  tables) — a documented, currently-accepted software cache-timing exposure, scoped identically to
  the hardware side-channel carve-out below (see `docs/DECISIONS.md` D-19 for the full rationale and
  exact scope). Anything beyond that — an index that depends on a *comparison outcome*, or
  variable-time table selection — is still prohibited without exception.
  - **`hazmat::gf2m_wide`/`hazmat::dstu4145::gf2m163`'s `std`-gated hardware-`clmul` dispatch**
    (`docs/TASKS.md` T-198, `docs/DECISIONS.md` D-184) is not a new carve-out and not a
    side-channel-resistance claim — the hardware path has no secret-indexed memory access at all
    (fixed loop bounds, and `PCLMULQDQ`/`PMULL`'s own documented latency is operand-value-
    independent), a strict improvement over the D-19 carve-out on the axis this bullet covers, not
    a trade against it. `no_std`/embedded builds and CPUs without the feature keep running the
    software paths (`gf2m_wide`'s replaced by T-273; see the next bullet and T-290 for `gf2m163`).
  - **`gf2m_wide`'s software path indexed a table with the secret GHASH operand until T-273**
    (`docs/DECISIONS.md` D-223): D-184's "never had one either" did not hold for it. It is now a
    masked multiply with a `black_box` barrier, checked branch- and index-free in release asm on
    x86_64, thumbv7em, riscv32imc and aarch64. The plain mask idiom was not: LLVM compiled it to branches,
    so a mask in source is not evidence on its own.
  - **T-290 (`docs/DECISIONS.md` D-225) found the same idiom branching elsewhere, and fixed it.**
    It branched on operand bits in `gf2m163`/`gf2m257`'s software multiply (`crypto_sign`) on all
    four checked targets. It also branched on `a+b >= p` in `fp256`/`fp512` add and reduction
    (`crypto_box`/`crypto_box512`, every platform). All 17 mask sites in `hazmat` now use the
    barrier, and each was read in asm on x86_64, thumbv7em, riscv32imc and aarch64. `cargo xtask
    asm-check` keeps watching the functions in its own list, DSTU 9041's `Point::scalar_multiply`,
    `gf2m_wide::poly_mul_wide`, `scalar*::multiply` and the hardware multiply of a hosted build (D-292)
    among them, not every caller of them.
  - **One documented exception: `tables::gf_mul`** (`small-tables` only, T-312, `docs/DECISIONS.md`
    D-259). Its two masks have no barrier: one cost 5x of that profile's throughput (Kupyna-256
    3.8 -> 0.7 MB/s). They compile to masks today, and `cargo xtask asm-check` pins exact jump
    counts in every symbol the multiply lands in, so a branch the compiler adds fails CI.
  - **Open (T-291):** riscv32imc still branches in the `u64` carry lowering of the limb arithmetic,
    through a different mechanism than the mask idiom.
- All comparisons involving secret data use `subtle::ConstantTimeEq`, never `==`.
- All key-material types implement `Zeroize` / `ZeroizeOnDrop`; `tests/wipe_on_drop.rs` reads their
  memory after the drop.
- No secret material (keys, nonces derived from secrets, plaintexts) in logs, panics, or error
  messages.
- No homegrown cryptographic primitives invented from scratch. Where DSTU leaves a gap (pwhash,
  CSPRNG — see `docs/dstu-crypto-project.md` libsodium mapping section), use the established
  international primitive (Argon2id, OS CSPRNG via `getrandom`), never a "national" substitute
  invented for the sake of it.
- **Dual-oracle verification is mandatory.** Every primitive must pass both: (1) official DSTU
  test vectors, and (2) cross-check against an independent reference implementation (see
  `docs/dstu-crypto-project.md` "Reference implementations and oracles" — Kalyna-reference, cryptonite,
  Bouncy Castle for DSTU 4145). Self-consistent unit tests passing is not sufficient evidence of
  correctness for security-critical code.
- `cargo miri test` is a required CI layer (UB detection), not optional tooling.
- `cargo kani` (bounded model checking, `docs/DECISIONS.md` D-102) is a required CI layer for
  `hazmat::dstu4145::gf2m163::reduce` — proves, for all 2^384 possible 6-limb inputs rather than
  fixed vectors or sampled proptest cases, that the closed-form reduction always produces a fully
  reduced result and matches an independent bit-at-a-time reference. Scoped to that one module for
  now (D-102 has the full rationale for why this module and not others); not a general replacement
  for miri/fuzz/proptest, which stay required everywhere they already run.
- `cargo fuzz` is required for every parser of untrusted input bytes, not optional.
- `cargo audit` (RustSec advisory database — known vulnerabilities, yanked crates) and
  `cargo deny` (license policy, duplicate/banned crates, dependency-source allowlist — policy in
  `deny.toml`) are required CI layers, same standing as `cargo miri`/`cargo fuzz` above — the
  automated enforcement of the supply-chain table below, which now has real entries
  (`subtle`/`zeroize`/`getrandom`/`argon2`/`rand_core`, not an empty tree).
- `unsafe` code is isolated to the smallest possible module with a safe wrapper, and every
  `unsafe fn`/block carries a `// SAFETY: ...` comment stating the invariant that makes it sound.
- **Any self-contained wire format that transmits a nonce/IV alongside ciphertext+tag as one blob
  a caller trusts as a unit (`crypto_secretbox`-style) must confirm the underlying construction's
  tag actually authenticates that nonce/IV — by reading the tag-computation code, never by
  assumption.** Not every AEAD construction does this: DSTU Kalyna-GCM's tag is computed purely
  from AAD and ciphertext (`E_K(accumulator XOR length_block)`) — the IV only seeds the keystream,
  it never enters the tag — unlike Kalyna-CCM (nonce folded into the first CBC-MAC block) or NIST
  AES-GCM (`J0` is nonce-derived). If the nonce is unauthenticated and ships inside a blob nobody
  separately verifies, an attacker can tamper the nonce prefix and the receiver decrypts "success"
  against different, attacker-uncontrolled-but-unverified plaintext instead of getting a tag
  failure — a real loss of tamper-evidence, not a theoretical one. The fix is to bind the nonce
  into the tag using the construction's own AAD mechanism (pass the nonce itself as `aad`), not to
  add an ad hoc secondary check. Found and fixed in `crypto_secretbox`'s Kalyna-CCM→Kalyna-GCM
  migration (`docs/DECISIONS.md` D-63) via a tamper test written during that migration, not caught by
  code review after the fact — re-verify this for every future combined-AEAD wire format
  (`crypto_secretstream`/T-40 included), it is not a one-time fix.
- **The same check applies to the ciphertext length.** Until T-234, `hazmat::kalyna_gcm` padded a
  non-aligned ciphertext with `0x80 00..` but recorded only the *padded* length, so `ct` and
  `ct || 80 00..` (up to a block boundary) shared a tag; `hazmat::kalyna_gmac` had the same property.
  That was UAPKI's reading, not the standard's. DSTU 7624:2014 §12 records the true lengths, and
  both modes now follow it (`docs/DECISIONS.md` D-204). `crypto_secretbox` and `crypto_secretstream`
  keep `ct_len` in their fixed-length AAD (T-232, D-200) as defence in depth. The general rule
  stands: for every future combined-AEAD wrapper, check by reading the construction that its tag
  binds the exact length. This was missed from T-37 to T-232 because every official vector is
  block-aligned, and round-trip tests cannot see a non-injective encoding.
- **Usage limits from DSTU 7624:2014 annex Г (informative, draft edition).**
  - Per-key block limits:
    - CTR/CFB/CBC/OFB/XTS: 2^60 blocks for a 128-bit block, 2^124 for 256, 2^251 for 512;
    - CMAC/CCM/GCM/GMAC/KW: 2^46, 2^109, 2^237 respectively.
    - Above the 128-bit figures, use a wider block.
  - Nonces must be unique per key (Г.3). CCM requires uniqueness only of the nonce prefix (§13.1).
  - KW has no nonce: re-key before protecting the same message again.
  - No mode detects replays (Г.4); that is the caller's job.

## Supply-chain vetting (apply before adding any crypto-adjacent dependency)

| Crate | Maintainer/developer | Reproducible builds | Independent audit | CVE history |
|---|---|---|---|---|
| `subtle` 2.6.1 | dalek-cryptography org (isis lovecruft, Henry de Valence) — the same team behind `curve25519-dalek`/`ed25519-dalek`; `subtle` is the de facto standard constant-time-comparison primitive those and many other independently audited Rust crypto crates build on | Standard `cargo`/crates.io build, no custom build script (confirmed: no `build.rs` in the published source) | Not separately audited as a standalone crate, but it underpins numerous independently audited crates in the dalek-cryptography/RustCrypto-adjacent ecosystem, same posture as the `zeroize` row below | Clean per `cargo audit` as of 2026-07-25 |
| `zeroize` 1.9 (+ `zeroize_derive`) | RustCrypto org — the de facto standard crate for this in the Rust crypto ecosystem, used by nearly every RustCrypto primitive | Standard `cargo`/crates.io build, no custom build script beyond the derive proc-macro | Not separately audited as a standalone crate, but the crate is the one audited RustCrypto crates use. Up to 1.9.0 it wiped with volatile writes; 1.9.2 (in our lockfiles) fills and adds an assembly barrier where the target has one, volatile writes elsewhere | Clean per `cargo audit` (D-11) as of 2026-07-22 (1.9.0) and 2026-12-23 (1.9.2), see `docs/DECISIONS.md` D-20 |
| `getrandom` 0.3.4 | rust-random org — the de facto standard OS-CSPRNG-access crate in the Rust ecosystem, dependency of `rand`/`rand_core` and thousands of downstream crates | Standard `cargo`/crates.io build; a small `build.rs` for backend target detection, no code generation | Not separately third-party-audited as a standalone crate; widely relied upon across the ecosystem (including by audited crates) as the standard OS-entropy access point | Clean per `cargo audit` as of 2026-07-24, `dstu-core`-side usage is `std`-gated/optional (`docs/DECISIONS.md` D-48) so it never enters a `no_std` build |
| `argon2` 0.5.3 (adopted, `pwhash` feature only — `docs/DECISIONS.md` D-49/D-50, T-71) | RustCrypto org (`password-hashes` monorepo) — the de facto standard Argon2 implementation in the Rust ecosystem (~40M downloads) | Standard `cargo`/crates.io build, no custom build script | Not separately third-party-audited as a standalone crate; NCC Group's and Cure53's RustCrypto-adjacent audits covered the AEAD/`xsalsa20poly1305` crates, not `password-hashes` — a real, disclosed gap | Clean per both the local `cargo audit` advisory DB and `RustSec/advisory-db` upstream, checked 2026-07-24 |
| `rand_core` 0.6.4 (transitive only, via `argon2`→`password-hash`'s own default features — `docs/DECISIONS.md` D-50) | rust-random org — the de facto standard RNG-trait crate in the Rust ecosystem | Standard `cargo`/crates.io build | Not separately third-party-audited as a standalone crate | Clean per `cargo audit` as of 2026-07-24; genuinely unused by any code in this workspace (`SaltString::generate`/`OsRng` are never called), confirmed absent from every `no_std` build since `pwhash` is never enabled there |
| `rpassword` 7.5.4 (`uacrypt` only - `docs/DECISIONS.md` D-219, T-262, owner decision P1) | Conrad Kleinespel (single maintainer, Apache-2.0); reads a passphrase from /dev/tty or the Windows console with echo off. Not crypto code: it only hands `uacrypt` the typed bytes. **Known defect (measured on the Pi, D-219):** on Unix it raises SIGINT on Ctrl-C before restoring the terminal, leaving echo off; `uacrypt` ignores SIGINT around the prompt (`src/sigint.rs`, its first `unsafe`: three `libc` calls, `libc` now a direct Unix dependency) and re-raises afterwards. On Windows its Ctrl-C leaves the console input mode at `0x1` (measured, D-219); `uacrypt` saves the mode and restores it from a console Ctrl handler before the default exit (T-271, `windows-sys` now a direct Windows dependency with a subset of the same features) | Standard `cargo`/crates.io build, no build script | None known | Clean per `cargo audit` 2026-09-24. Brings `windows-sys` 0.61 into the production tree on Windows (already locked as a dev dependency) and `libc` on Unix (already locked) |
| `rtoolbox` 0.0.6 (transitive, via `rpassword`) | Same maintainer; "no backwards compatibility guarantees", and `rpassword` asks for `0.0` - `Cargo.lock` pins 0.0.6, so re-check on any `cargo update` | Standard `cargo`/crates.io build, no build script | None known | Clean per `cargo audit` 2026-09-24 |
| _(fill in per dependency before merging)_ | | | | |

## Reporting vulnerabilities

Private disclosure only — GitHub Security Advisories
([report a vulnerability](https://github.com/user137/uacrypt/security/advisories/new)). Never a
public issue.

## Standards baseline (what fixes and the release pipeline cite/follow)

Moved here from `docs/TASKS.md` (T-246, 2026-10-11). The task column names the
work each row governed when the table was written.

Owner request 2026-09-23: the standards the constructions and the binary should follow. Each row
names the task it governs; the implementing task cites the clause in its own `D-` entry.
**Clause numbers below were written from memory - confirm each against the primary document before it
goes into a `D-` entry** (research-before-implementation rule). International references are used only as tie-breakers where DSTU is silent (D-47), never to
replace a DSTU primitive.

What the tests cover, by type of weakness: [test-catalog.md](test-catalog.md).

| Area | Standard / reference | What we take from it | Task |
|---|---|---|---|
| test coverage | CWE, Wycheproof bug types, OWASP ASVS 5.0 V11 | the list of weaknesses the tests are written from | T-344 |
| secretbox interface | RFC 5116 (AEAD interface), §2.1-2.2 | AEAD inputs/outputs, and "the entire ciphertext is authenticated" including its length | T-232 |
| secretbox nonce | NIST SP 800-38D §8.2-8.3 (IV uniqueness, random-IV bound) | justifies keeping the 256-bit random nonce over 96 bits | T-232 |
| length binding | NIST SP 800-38D §7.1 step 5 (`len(A) ‖ len(C)` - true lengths) | why the padded-length field is non-injective; target property for our AAD | T-232, T-235 |
| secretstream | Hoang, Reyhanitabar, Rogaway, Vizar, "Online Authenticated-Encryption and its Nonce-Reuse Misuse-Resistance" (CRYPTO 2015, STREAM); libsodium `crypto_secretstream` spec | per-segment nonce = counter, last-segment flag, truncation/reorder resistance | T-232 |
| crypto_box | RFC 9180 (HPKE) §4.1, §5.1 (`kem_context = enc ‖ pkR`, key schedule binds `info`) | bind `kem_ct ‖ recipient_pk` into the key derivation | T-248 |
| KDF shape | NIST SP 800-108r1 §4.4 (KDF using KMAC), SP 800-56C r2 (context/`FixedInfo`) | KMAC-based KDF with an explicit context string - analogy for Kupyna-KMAC (DSTU 7564), no HKDF | T-248 |
| keygen uniformity | FIPS 186-5 Appendix A.2.2 (key pair generation by testing candidates) | rejection sampling over the full `[1, n-1]` | T-239 |
| public-key validation | SEC 1 v2 §3.2.2.1; NIST SP 800-56A r3 §5.6.2.3.3 (full validation incl. `n*Q = O`) | m=163 full validation | T-245b |
| constant time / zeroization | ISO/IEC 19790 / FIPS 140-3 SSP zeroization (informational, not a certification claim); CWE-208, CWE-226 | what "zeroized" and "no timing leak" mean for review | T-242 |
| FFI UB | CWE-758 (reliance on undefined behavior), Rust reference "invalid enum discriminant" | `u32` at the boundary | T-240 |
| CLI file handling | CWE-377 (insecure temp file), CWE-59 (link following), CWE-732 (permissions), CWE-367 (TOCTOU); POSIX `open(O_CREAT | O_EXCL | O_NOFOLLOW)` | `create_new`, random temp name, `0o600`; Windows: `CREATE_NEW` with a protected current-user-only DACL | T-241, T-300 |
| release artifacts | SLSA v1.0 Build L2/L3 provenance (GitHub `actions/attest-build-provenance`); signed SHA-256 checksums (Sigstore/cosign or minisign) | verifiable `uacrypt` binaries and binding artefacts | T-252 |
| dependency transparency | CycloneDX or SPDX SBOM; `cargo auditable` (embeds the dependency list in the binary); `cargo build --locked` | an SBOM per release, and auditable binaries (`cargo audit bin`) | T-252 |
| disclosure | ISO/IEC 29147 (vulnerability disclosure) + ISO/IEC 30111 (handling); GitHub Security Advisories; RustSec advisory-db | the process T-233 follows | T-233 |
| project hygiene | OpenSSF Scorecard; OpenSSF Best Practices badge | periodic self-check of CI/release posture | T-252 |
| key commitment (open question, not a finding) | Albertini et al., "How to Abuse and Fix Authenticated Encryption Without Key Commitment" (USENIX Security 2022) | Kalyna-GCM, like GCM, is not key-committing; relevant only if a caller tries multiple keys on one ciphertext | T-249 |
