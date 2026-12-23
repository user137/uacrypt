//! `cargo xtask asm-check` (T-292, `docs/DECISIONS.md` D-229): builds `dstu-core`'s release asm
//! with D-225's recipe and fails if a constant-time fix of D-223/D-225/D-227 comes undone.
//!
//! Hard rules, no exceptions: no riscv32 64-bit carry compare shape (D-226) in any function of
//! the limb-arithmetic modules or any `OUTLINED_FUNCTION_*` body, and no `__multi3`/`__muldi3`
//! call anywhere in the crate (D-227's `hazmat::limb` has no barrier, so this is its only guard).
//! Then every symbol in [`ZERO_JUMPS`] must have no conditional or indirect jump in that target
//! and `opt-level`. Symbols that keep public jumps (loop counters, `Option` tags) are not counted
//! (owner, 2026-09-26): a count would only say "something changed" and would need a re-read after
//! every rustc release. The exceptions are [`EXACT_JUMPS`], `gf2m` `multiply` (D-230) and
//! the DSTU 4145 ladder, its `cswap` and the nonce reduction (T-341), and
//! [`SMALL_TABLES_EXACT_JUMPS`], the `small-tables` build where `gf_mul` is production code (T-312,
//! D-259); every cell is built in both profiles. A third profile, `std` ([`STD_CELLS`], T-354), is what a
//! hosted x86-64 or ARM64 build runs, with the hardware multiplication. A failure after a rustc bump names the version
//! change ([`AUDITED_RUSTC`]): read the asm; a row may only be dropped once its new jump has been
//! read and is public.
use std::path::PathBuf;
use std::process::Command;

const AUDITED_RUSTC: &str = "1.97.1";

const X86_64: &str = "x86_64-unknown-linux-gnu";
const AARCH64: &str = "aarch64-unknown-none";
const THUMB: &str = "thumbv7em-none-eabihf";
const RISCV32: &str = "riscv32imc-unknown-none-elf";
/// Built only for the `std` profile: [`AARCH64`] has no `std`. Its rows are still keyed [`AARCH64`].
const AARCH64_STD: &str = "aarch64-unknown-linux-gnu";

/// D-227: the 32-bit targets also at `s`/`z`, where the outliner and `__multi3` calls appear.
const CELLS: [(&str, Arch, &str); 8] = [
    (X86_64, Arch::X86_64, "3"),
    (AARCH64, Arch::Aarch64, "3"),
    (THUMB, Arch::Thumb, "3"),
    (THUMB, Arch::Thumb, "s"),
    (THUMB, Arch::Thumb, "z"),
    (RISCV32, Arch::Riscv32, "3"),
    (RISCV32, Arch::Riscv32, "s"),
    (RISCV32, Arch::Riscv32, "z"),
];

/// `(target, opt-level, spec)`: symbols with secret data and no jump at all at rustc
/// [`AUDITED_RUSTC`] (D-225/D-227), plus the summed outlined bodies ([`OUTLINED`]) where they have
/// none. A spec is `::`-separated idents, see [`symbol_matches`].
const ZERO_JUMPS: &[(&str, &str, &str)] = &[
    (X86_64, "3", "gf2m163::FieldElement::square"),
    (X86_64, "3", "gf2m257::FieldElement::square"),
    (X86_64, "3", "gf2m431::FieldElement::square"),
    (X86_64, "3", "scalar::Scalar::Add::add"),
    (X86_64, "3", "scalar257::Scalar::Add::add"),
    (X86_64, "3", "scalar431::Scalar::Add::add"),
    (X86_64, "3", "fp256::FieldElement::add"),
    (X86_64, "3", "fp512::FieldElement::add"),
    (X86_64, "3", "fp384::FieldElement::add"),
    (X86_64, "3", "fp512::FieldElement::sub"),
    (X86_64, "3", "fp384::FieldElement::sub"),
    (X86_64, "3", "fp256::FieldElement::square"),
    (X86_64, "3", "fp256::FieldElement::invert"),
    (X86_64, "3", "fp256::FieldElement::sqrt"),
    (X86_64, "3", "fp256::FieldElement::euler_criterion"),
    (X86_64, "3", "fp512::FieldElement::square"),
    (X86_64, "3", "fp384::FieldElement::square"),
    (X86_64, "3", "fp512::FieldElement::invert"),
    (X86_64, "3", "fp384::FieldElement::invert"),
    (X86_64, "3", "fp512::FieldElement::sqrt"),
    (X86_64, "3", "fp384::FieldElement::sqrt"),
    (X86_64, "3", "fp512::FieldElement::euler_criterion"),
    (X86_64, "3", "fp384::FieldElement::euler_criterion"),
    (X86_64, "3", "curve256::ProjectivePoint::add"),
    (X86_64, "3", "curve512::ProjectivePoint::add"),
    (X86_64, "3", "curve384::ProjectivePoint::add"),
    (AARCH64, "3", "gf2m163::FieldElement::square"),
    (AARCH64, "3", "gf2m257::FieldElement::square"),
    (AARCH64, "3", "gf2m431::FieldElement::square"),
    (AARCH64, "3", "scalar::Scalar::Add::add"),
    (AARCH64, "3", "scalar257::Scalar::Add::add"),
    (AARCH64, "3", "scalar431::Scalar::Add::add"),
    (AARCH64, "3", "fp256::FieldElement::add"),
    (AARCH64, "3", "fp512::FieldElement::add"),
    (AARCH64, "3", "fp384::FieldElement::add"),
    (AARCH64, "3", "fp512::FieldElement::sub"),
    (AARCH64, "3", "fp384::FieldElement::sub"),
    (AARCH64, "3", "fp256::FieldElement::square"),
    (AARCH64, "3", "fp256::FieldElement::invert"),
    (AARCH64, "3", "fp256::FieldElement::sqrt"),
    (AARCH64, "3", "fp256::FieldElement::euler_criterion"),
    (AARCH64, "3", "fp512::FieldElement::square"),
    (AARCH64, "3", "fp384::FieldElement::square"),
    (AARCH64, "3", "fp512::FieldElement::invert"),
    (AARCH64, "3", "fp384::FieldElement::invert"),
    (AARCH64, "3", "fp512::FieldElement::sqrt"),
    (AARCH64, "3", "fp384::FieldElement::sqrt"),
    (AARCH64, "3", "fp512::FieldElement::euler_criterion"),
    (AARCH64, "3", "fp384::FieldElement::euler_criterion"),
    (AARCH64, "3", "curve256::ProjectivePoint::add"),
    (AARCH64, "3", "curve512::ProjectivePoint::add"),
    (AARCH64, "3", "curve384::ProjectivePoint::add"),
    (THUMB, "3", "gf2m163::FieldElement::square"),
    (THUMB, "3", "gf2m257::FieldElement::square"),
    (THUMB, "3", "gf2m431::FieldElement::square"),
    (THUMB, "3", "scalar::Scalar::Add::add"),
    (THUMB, "3", "scalar257::Scalar::Add::add"),
    (THUMB, "3", "scalar431::Scalar::Add::add"),
    (THUMB, "3", "fp256::FieldElement::add"),
    (THUMB, "3", "fp512::FieldElement::add"),
    (THUMB, "3", "fp384::FieldElement::add"),
    (THUMB, "3", "fp512::FieldElement::sub"),
    (THUMB, "3", "fp384::FieldElement::sub"),
    (THUMB, "3", "fp256::FieldElement::square"),
    (THUMB, "3", "fp256::FieldElement::invert"),
    (THUMB, "3", "fp256::FieldElement::sqrt"),
    (THUMB, "3", "fp256::FieldElement::euler_criterion"),
    (THUMB, "3", "fp512::FieldElement::square"),
    (THUMB, "3", "fp384::FieldElement::square"),
    (THUMB, "3", "fp512::FieldElement::invert"),
    (THUMB, "3", "fp384::FieldElement::invert"),
    (THUMB, "3", "fp512::FieldElement::sqrt"),
    (THUMB, "3", "fp384::FieldElement::sqrt"),
    (THUMB, "3", "fp512::FieldElement::euler_criterion"),
    (THUMB, "3", "fp384::FieldElement::euler_criterion"),
    (THUMB, "3", "curve256::ProjectivePoint::add"),
    (THUMB, "3", "curve512::ProjectivePoint::add"),
    (THUMB, "3", "curve384::ProjectivePoint::add"),
    (THUMB, "s", "fp256::FieldElement::square"),
    (THUMB, "s", "fp256::FieldElement::invert"),
    (THUMB, "s", "fp256::FieldElement::euler_criterion"),
    (THUMB, "s", "fp512::FieldElement::square"),
    (THUMB, "s", "fp384::FieldElement::square"),
    (THUMB, "s", "fp512::FieldElement::invert"),
    (THUMB, "s", "fp384::FieldElement::invert"),
    (THUMB, "s", "fp512::FieldElement::euler_criterion"),
    (THUMB, "s", "fp384::FieldElement::euler_criterion"),
    (THUMB, "s", "curve256::ProjectivePoint::to_affine"),
    (THUMB, "s", "curve512::ProjectivePoint::to_affine"),
    (THUMB, "s", "curve384::ProjectivePoint::to_affine"),
    (THUMB, "z", "gf2m163::FieldElement::invert"),
    (THUMB, "z", "gf2m257::FieldElement::invert"),
    (THUMB, "z", "gf2m431::FieldElement::invert"),
    (THUMB, "z", "fp256::FieldElement::square"),
    (THUMB, "z", "fp256::FieldElement::invert"),
    (THUMB, "z", "fp256::FieldElement::sqrt"),
    (THUMB, "z", "fp256::FieldElement::euler_criterion"),
    (THUMB, "z", "fp512::FieldElement::square"),
    (THUMB, "z", "fp384::FieldElement::square"),
    (THUMB, "z", "fp512::FieldElement::invert"),
    (THUMB, "z", "fp384::FieldElement::invert"),
    (THUMB, "z", "fp512::FieldElement::sqrt"),
    (THUMB, "z", "fp384::FieldElement::sqrt"),
    (THUMB, "z", "fp512::FieldElement::euler_criterion"),
    (THUMB, "z", "fp384::FieldElement::euler_criterion"),
    (THUMB, "z", "curve256::ProjectivePoint::add"),
    (THUMB, "z", "curve256::ProjectivePoint::to_affine"),
    (THUMB, "z", "curve512::ProjectivePoint::add"),
    (THUMB, "z", "curve384::ProjectivePoint::add"),
    (THUMB, "z", "curve512::ProjectivePoint::to_affine"),
    (THUMB, "z", "curve384::ProjectivePoint::to_affine"),
    (THUMB, "z", "limb::mac"),
    (RISCV32, "3", "gf2m163::FieldElement::square"),
    (RISCV32, "3", "gf2m257::FieldElement::square"),
    (RISCV32, "3", "gf2m431::FieldElement::square"),
    (RISCV32, "3", "scalar::Scalar::Add::add"),
    (RISCV32, "3", "scalar257::Scalar::Add::add"),
    (RISCV32, "3", "scalar431::Scalar::Add::add"),
    (RISCV32, "3", "fp256::FieldElement::add"),
    (RISCV32, "3", "fp512::FieldElement::add"),
    (RISCV32, "3", "fp384::FieldElement::add"),
    (RISCV32, "3", "fp512::FieldElement::sub"),
    (RISCV32, "3", "fp384::FieldElement::sub"),
    (RISCV32, "3", "fp256::FieldElement::square"),
    (RISCV32, "3", "fp256::FieldElement::invert"),
    (RISCV32, "3", "fp256::FieldElement::sqrt"),
    (RISCV32, "3", "fp256::FieldElement::euler_criterion"),
    (RISCV32, "3", "fp512::FieldElement::square"),
    (RISCV32, "3", "fp384::FieldElement::square"),
    (RISCV32, "3", "fp512::FieldElement::invert"),
    (RISCV32, "3", "fp384::FieldElement::invert"),
    (RISCV32, "3", "fp512::FieldElement::sqrt"),
    (RISCV32, "3", "fp384::FieldElement::sqrt"),
    (RISCV32, "3", "fp512::FieldElement::euler_criterion"),
    (RISCV32, "3", "fp384::FieldElement::euler_criterion"),
    (RISCV32, "3", "curve256::ProjectivePoint::add"),
    (RISCV32, "3", "curve512::ProjectivePoint::add"),
    (RISCV32, "3", "curve384::ProjectivePoint::add"),
    (RISCV32, "s", "fp256::FieldElement::square"),
    (RISCV32, "s", "fp256::FieldElement::invert"),
    (RISCV32, "s", "fp256::FieldElement::euler_criterion"),
    (RISCV32, "s", "fp512::FieldElement::square"),
    (RISCV32, "s", "fp384::FieldElement::square"),
    (RISCV32, "s", "fp512::FieldElement::invert"),
    (RISCV32, "s", "fp384::FieldElement::invert"),
    (RISCV32, "s", "fp512::FieldElement::euler_criterion"),
    (RISCV32, "s", "fp384::FieldElement::euler_criterion"),
    (RISCV32, "s", "curve256::ProjectivePoint::to_affine"),
    (RISCV32, "s", "curve512::ProjectivePoint::to_affine"),
    (RISCV32, "s", "curve384::ProjectivePoint::to_affine"),
    (RISCV32, "z", "gf2m163::FieldElement::invert"),
    (RISCV32, "z", "gf2m257::FieldElement::invert"),
    (RISCV32, "z", "gf2m431::FieldElement::invert"),
    (RISCV32, "z", "fp256::FieldElement::square"),
    (RISCV32, "z", "fp256::FieldElement::invert"),
    (RISCV32, "z", "fp256::FieldElement::sqrt"),
    (RISCV32, "z", "fp256::FieldElement::euler_criterion"),
    (RISCV32, "z", "fp512::FieldElement::square"),
    (RISCV32, "z", "fp384::FieldElement::square"),
    (RISCV32, "z", "fp512::FieldElement::invert"),
    (RISCV32, "z", "fp384::FieldElement::invert"),
    (RISCV32, "z", "fp512::FieldElement::sqrt"),
    (RISCV32, "z", "fp384::FieldElement::sqrt"),
    (RISCV32, "z", "fp512::FieldElement::euler_criterion"),
    (RISCV32, "z", "fp384::FieldElement::euler_criterion"),
    (RISCV32, "z", "curve256::ProjectivePoint::add"),
    (RISCV32, "z", "curve256::ProjectivePoint::to_affine"),
    (RISCV32, "z", "curve512::ProjectivePoint::add"),
    (RISCV32, "z", "curve384::ProjectivePoint::add"),
    (RISCV32, "z", "curve512::ProjectivePoint::to_affine"),
    (RISCV32, "z", "curve384::ProjectivePoint::to_affine"),
    (RISCV32, "z", "limb::mac"),
    (RISCV32, "z", "OUTLINED_FUNCTION_*"),
];

/// `(target, opt-level, spec, jumps)`: the exceptions to "no counts" (D-230, T-341). `gf2m`
/// `multiply` keeps public loop jumps, so it cannot be a zero-jump row, but it is where T-290's
/// secret branch was (`poly_mul_wide` inlined, `btq; jae` per bit of `a` on x86_64, D-225).
/// Exact counts at [`AUDITED_RUSTC`], read in D-229's audit.
/// T-341 (read at rustc 1.99.0, D-281) adds the code that handles the signing key and nonce: the
/// ladder (`scalar_multiply`), `cswap` (its own symbol only at `s`/`z`) and `reduce_wide_bytes`.
/// Every counted jump there was read: loop counters, the `Infinity` tag, a public index bounds
/// check, and whether the result is the point at infinity.
/// T-353 (rustc 1.99.0) adds the DSTU 9041 ladder, `poly_mul_wide` of the GCM fields and the product of
/// two DSTU 4145 scalars. Every jump there was read: each compares a loop counter with a constant.
/// T-359 (`zeroize` 1.9.2, the same counts at rustc 1.99.0 and 1.100.0) changed nine rows. Every jump there
/// was read: a loop counter or an address against a fixed end, in the arithmetic or in the wiping loops.
const EXACT_JUMPS: &[(&str, &str, &str, u32)] = &[
    (X86_64, "3", "gf2m163::FieldElement::multiply", 1),
    (X86_64, "3", "gf2m257::FieldElement::multiply", 1),
    (X86_64, "3", "gf2m431::FieldElement::multiply", 1),
    (AARCH64, "3", "gf2m163::FieldElement::multiply", 1),
    (AARCH64, "3", "gf2m257::FieldElement::multiply", 1),
    (AARCH64, "3", "gf2m431::FieldElement::multiply", 1),
    (THUMB, "3", "gf2m163::FieldElement::multiply", 1),
    (THUMB, "3", "gf2m257::FieldElement::multiply", 1),
    (THUMB, "3", "gf2m431::FieldElement::multiply", 1),
    (THUMB, "s", "gf2m163::FieldElement::multiply", 3),
    (THUMB, "s", "gf2m257::FieldElement::multiply", 3),
    (THUMB, "s", "gf2m431::FieldElement::multiply", 3),
    (THUMB, "z", "gf2m163::FieldElement::multiply", 3),
    (THUMB, "z", "gf2m257::FieldElement::multiply", 3),
    (THUMB, "z", "gf2m431::FieldElement::multiply", 3),
    (RISCV32, "3", "gf2m163::FieldElement::multiply", 2),
    (RISCV32, "3", "gf2m257::FieldElement::multiply", 2),
    (RISCV32, "3", "gf2m431::FieldElement::multiply", 2),
    (RISCV32, "s", "gf2m163::FieldElement::multiply", 4),
    (RISCV32, "s", "gf2m257::FieldElement::multiply", 4),
    (RISCV32, "s", "gf2m431::FieldElement::multiply", 4),
    (RISCV32, "z", "gf2m163::FieldElement::multiply", 5),
    (RISCV32, "z", "gf2m257::FieldElement::multiply", 5),
    (RISCV32, "z", "gf2m431::FieldElement::multiply", 5),
    (X86_64, "3", "curve163::Point::scalar_multiply", 3),
    (X86_64, "3", "curve257::Point::scalar_multiply", 4),
    (X86_64, "3", "curve431::Point::scalar_multiply", 4),
    (X86_64, "3", "scalar::Scalar::reduce_wide_bytes", 1),
    (X86_64, "3", "scalar257::Scalar::reduce_wide_bytes", 2),
    (X86_64, "3", "scalar431::Scalar::reduce_wide_bytes", 2),
    (AARCH64, "3", "curve163::Point::scalar_multiply", 3),
    (AARCH64, "3", "curve257::Point::scalar_multiply", 3),
    (AARCH64, "3", "curve431::Point::scalar_multiply", 4),
    (AARCH64, "3", "scalar::Scalar::reduce_wide_bytes", 1),
    (AARCH64, "3", "scalar257::Scalar::reduce_wide_bytes", 2),
    (AARCH64, "3", "scalar431::Scalar::reduce_wide_bytes", 2),
    (THUMB, "3", "curve163::Point::scalar_multiply", 3),
    (THUMB, "3", "curve257::Point::scalar_multiply", 4),
    (THUMB, "3", "curve431::Point::scalar_multiply", 4),
    (THUMB, "3", "scalar::Scalar::reduce_wide_bytes", 2),
    (THUMB, "3", "scalar257::Scalar::reduce_wide_bytes", 2),
    (THUMB, "3", "scalar431::Scalar::reduce_wide_bytes", 2),
    (THUMB, "s", "curve163::Point::scalar_multiply", 6),
    (THUMB, "s", "curve257::Point::scalar_multiply", 6),
    (THUMB, "s", "curve431::Point::scalar_multiply", 8),
    (THUMB, "s", "scalar::Scalar::reduce_wide_bytes", 4),
    (THUMB, "s", "scalar257::Scalar::reduce_wide_bytes", 4),
    (THUMB, "s", "scalar431::Scalar::reduce_wide_bytes", 4),
    (THUMB, "s", "curve163::cswap", 1),
    (THUMB, "s", "curve257::cswap", 1),
    (THUMB, "s", "curve431::cswap", 1),
    (THUMB, "z", "curve257::Point::scalar_multiply", 5),
    (THUMB, "z", "curve431::Point::scalar_multiply", 5),
    (THUMB, "z", "scalar::Scalar::reduce_wide_bytes", 2),
    (THUMB, "z", "scalar257::Scalar::reduce_wide_bytes", 2),
    (THUMB, "z", "scalar431::Scalar::reduce_wide_bytes", 2),
    (THUMB, "z", "curve163::cswap", 1),
    (THUMB, "z", "curve257::cswap", 1),
    (THUMB, "z", "curve431::cswap", 1),
    (RISCV32, "3", "curve163::Point::scalar_multiply", 3),
    (RISCV32, "3", "curve257::Point::scalar_multiply", 4),
    (RISCV32, "3", "curve431::Point::scalar_multiply", 4),
    (RISCV32, "3", "scalar::Scalar::reduce_wide_bytes", 2),
    (RISCV32, "3", "scalar257::Scalar::reduce_wide_bytes", 2),
    (RISCV32, "3", "scalar431::Scalar::reduce_wide_bytes", 2),
    (RISCV32, "s", "curve163::Point::scalar_multiply", 6),
    (RISCV32, "s", "curve257::Point::scalar_multiply", 6),
    (RISCV32, "s", "curve431::Point::scalar_multiply", 8),
    (RISCV32, "s", "scalar::Scalar::reduce_wide_bytes", 4),
    (RISCV32, "s", "scalar257::Scalar::reduce_wide_bytes", 4),
    (RISCV32, "s", "scalar431::Scalar::reduce_wide_bytes", 4),
    (RISCV32, "s", "curve163::cswap", 1),
    (RISCV32, "s", "curve257::cswap", 1),
    (RISCV32, "s", "curve431::cswap", 1),
    (RISCV32, "z", "curve257::Point::scalar_multiply", 6),
    (RISCV32, "z", "curve431::Point::scalar_multiply", 6),
    (RISCV32, "z", "scalar::Scalar::reduce_wide_bytes", 3),
    (RISCV32, "z", "scalar257::Scalar::reduce_wide_bytes", 3),
    (RISCV32, "z", "scalar431::Scalar::reduce_wide_bytes", 3),
    (RISCV32, "z", "curve163::cswap", 2),
    (RISCV32, "z", "curve257::cswap", 2),
    (RISCV32, "z", "curve431::cswap", 2),
    (X86_64, "3", "gf2m_wide::Gf2m128::poly_mul_wide", 2),
    (X86_64, "3", "gf2m_wide::Gf2m256::poly_mul_wide", 4),
    (X86_64, "3", "gf2m_wide::Gf2m512::poly_mul_wide", 2),
    (X86_64, "3", "curve256::Point::scalar_multiply", 2),
    (X86_64, "3", "curve384::Point::scalar_multiply", 2),
    (X86_64, "3", "curve512::Point::scalar_multiply", 2),
    (X86_64, "3", "scalar257::Scalar::multiply", 3),
    (X86_64, "3", "scalar431::Scalar::multiply", 3),
    (X86_64, "3", "scalar::Scalar::multiply", 6),
    (AARCH64, "3", "gf2m_wide::Gf2m128::poly_mul_wide", 2),
    (AARCH64, "3", "gf2m_wide::Gf2m256::poly_mul_wide", 4),
    (AARCH64, "3", "gf2m_wide::Gf2m512::poly_mul_wide", 2),
    (AARCH64, "3", "curve256::Point::scalar_multiply", 2),
    (AARCH64, "3", "curve384::Point::scalar_multiply", 2),
    (AARCH64, "3", "curve512::Point::scalar_multiply", 2),
    (AARCH64, "3", "scalar257::Scalar::multiply", 3),
    (AARCH64, "3", "scalar431::Scalar::multiply", 3),
    (AARCH64, "3", "scalar::Scalar::multiply", 6),
    (THUMB, "3", "gf2m_wide::Gf2m128::poly_mul_wide", 2),
    (THUMB, "3", "gf2m_wide::Gf2m256::poly_mul_wide", 2),
    (THUMB, "3", "gf2m_wide::Gf2m512::poly_mul_wide", 3),
    (THUMB, "3", "curve256::Point::scalar_multiply", 2),
    (THUMB, "3", "curve384::Point::scalar_multiply", 2),
    (THUMB, "3", "curve512::Point::scalar_multiply", 2),
    (THUMB, "3", "scalar257::Scalar::multiply", 3),
    (THUMB, "3", "scalar431::Scalar::multiply", 3),
    (THUMB, "3", "scalar::Scalar::multiply", 3),
    (THUMB, "s", "gf2m_wide::Gf2m128::poly_mul_wide", 8),
    (THUMB, "s", "gf2m_wide::Gf2m256::poly_mul_wide", 8),
    (THUMB, "s", "gf2m_wide::Gf2m512::poly_mul_wide", 8),
    (THUMB, "s", "curve256::Point::scalar_multiply", 12),
    (THUMB, "s", "curve384::Point::scalar_multiply", 12),
    (THUMB, "s", "curve512::Point::scalar_multiply", 12),
    (THUMB, "s", "scalar257::Scalar::multiply", 7),
    (THUMB, "s", "scalar431::Scalar::multiply", 7),
    (THUMB, "s", "scalar::Scalar::multiply", 7),
    (THUMB, "z", "gf2m_wide::Gf2m128::poly_mul_wide", 8),
    (THUMB, "z", "gf2m_wide::Gf2m256::poly_mul_wide", 8),
    (THUMB, "z", "gf2m_wide::Gf2m512::poly_mul_wide", 8),
    (THUMB, "z", "curve256::Point::scalar_multiply", 2),
    (THUMB, "z", "curve384::Point::scalar_multiply", 2),
    (THUMB, "z", "curve512::Point::scalar_multiply", 2),
    (THUMB, "z", "scalar257::Scalar::multiply", 4),
    (THUMB, "z", "scalar431::Scalar::multiply", 4),
    (THUMB, "z", "scalar::Scalar::multiply", 4),
    (RISCV32, "3", "gf2m_wide::Gf2m128::poly_mul_wide", 2),
    (RISCV32, "3", "gf2m_wide::Gf2m256::poly_mul_wide", 2),
    (RISCV32, "3", "gf2m_wide::Gf2m512::poly_mul_wide", 3),
    (RISCV32, "3", "curve256::Point::scalar_multiply", 2),
    (RISCV32, "3", "curve384::Point::scalar_multiply", 2),
    (RISCV32, "3", "curve512::Point::scalar_multiply", 2),
    (RISCV32, "3", "scalar257::Scalar::multiply", 4),
    (RISCV32, "3", "scalar431::Scalar::multiply", 4),
    (RISCV32, "3", "scalar::Scalar::multiply", 12),
    (RISCV32, "s", "gf2m_wide::Gf2m128::poly_mul_wide", 8),
    (RISCV32, "s", "gf2m_wide::Gf2m256::poly_mul_wide", 8),
    (RISCV32, "s", "gf2m_wide::Gf2m512::poly_mul_wide", 8),
    (RISCV32, "s", "curve256::Point::scalar_multiply", 12),
    (RISCV32, "s", "curve384::Point::scalar_multiply", 12),
    (RISCV32, "s", "curve512::Point::scalar_multiply", 12),
    (RISCV32, "s", "scalar257::Scalar::multiply", 8),
    (RISCV32, "s", "scalar431::Scalar::multiply", 8),
    (RISCV32, "s", "scalar::Scalar::multiply", 8),
    (RISCV32, "z", "gf2m_wide::Gf2m128::poly_mul_wide", 11),
    (RISCV32, "z", "gf2m_wide::Gf2m256::poly_mul_wide", 11),
    (RISCV32, "z", "gf2m_wide::Gf2m512::poly_mul_wide", 12),
    (RISCV32, "z", "curve256::Point::scalar_multiply", 3),
    (RISCV32, "z", "curve384::Point::scalar_multiply", 3),
    (RISCV32, "z", "curve512::Point::scalar_multiply", 3),
    (RISCV32, "z", "scalar257::Scalar::multiply", 7),
    (RISCV32, "z", "scalar431::Scalar::multiply", 7),
    (RISCV32, "z", "scalar::Scalar::multiply", 7),
];

/// The `std` profile (T-354), whose `multiply` picks `PCLMULQDQ`/`PMULL` at run time (T-198). Read at rustc
/// 1.99.0. A count here replaces the [`EXACT_JUMPS`] one of the same symbol. The four jumps of a DSTU 4145
/// `multiply` are three on the cached CPU features and the counter of the software loop; the three of a
/// `Gf2m*` one are on the CPU features. `Gf2m512` keeps the counter of its outer loop, up to 8.
const STD_EXACT_JUMPS: &[(&str, &str, &str, u32)] = &[
    (X86_64, "3", "gf2m163::FieldElement::multiply", 4),
    (X86_64, "3", "gf2m257::FieldElement::multiply", 4),
    (X86_64, "3", "gf2m431::FieldElement::multiply", 4),
    (X86_64, "3", "gf2m163::poly_mul_wide_hw", 0),
    (X86_64, "3", "gf2m257::poly_mul_wide_hw", 0),
    (X86_64, "3", "gf2m431::poly_mul_wide_hw", 0),
    (X86_64, "3", "gf2m_wide::Gf2m128::multiply", 3),
    (X86_64, "3", "gf2m_wide::Gf2m256::multiply", 3),
    (X86_64, "3", "gf2m_wide::Gf2m128::poly_mul_wide_hw", 0),
    (X86_64, "3", "gf2m_wide::Gf2m256::poly_mul_wide_hw", 0),
    (X86_64, "3", "gf2m_wide::Gf2m512::poly_mul_wide_hw", 1),
    (AARCH64, "3", "gf2m163::FieldElement::multiply", 4),
    (AARCH64, "3", "gf2m257::FieldElement::multiply", 4),
    (AARCH64, "3", "gf2m431::FieldElement::multiply", 4),
    (AARCH64, "3", "gf2m163::poly_mul_wide_hw", 0),
    (AARCH64, "3", "gf2m257::poly_mul_wide_hw", 0),
    (AARCH64, "3", "gf2m431::poly_mul_wide_hw", 0),
    (AARCH64, "3", "gf2m_wide::Gf2m128::multiply", 3),
    (AARCH64, "3", "gf2m_wide::Gf2m256::multiply", 3),
    (AARCH64, "3", "gf2m_wide::Gf2m128::poly_mul_wide_hw", 0),
    (AARCH64, "3", "gf2m_wide::Gf2m256::poly_mul_wide_hw", 0),
    (AARCH64, "3", "gf2m_wide::Gf2m512::poly_mul_wide_hw", 1),
];

/// Default-profile counts of the two T-341 rows that differ there: at `opt-level` `z` the
/// `small-tables` build keeps the bounds check of the public bit index (`scalar[20 - i / 8]`).
const DEFAULT_EXACT_JUMPS: &[(&str, &str, &str, u32)] = &[
    (THUMB, "z", "curve163::Point::scalar_multiply", 4),
    (RISCV32, "z", "curve163::Point::scalar_multiply", 5),
];

/// `(target, opt-level, spec, jumps)` for the `small-tables` build (T-312), where `gf_mul` is
/// production code on secret state bytes. Its loops keep public jumps, so these are exact counts
/// as in [`EXACT_JUMPS`] (D-230's exception, D-259): the symbols where a branchy reduction showed
/// up in every cell when tried (`black_box(0x1D)` behind an `if`, D-259's negative control).
/// The default profile's rows are checked in this build too: that code is compiled in both, and
/// the feature changes its inlining context (`verify_combine`).
const SMALL_TABLES_EXACT_JUMPS: &[(&str, &str, &str, u32)] = &[
    (X86_64, "3", "kalyna::encipher_round", 3),
    (X86_64, "3", "kalyna::encipher_round_n<Kj2_>", 2),
    (X86_64, "3", "kalyna::encipher_round_n<Kj4_>", 2),
    (X86_64, "3", "kalyna::encipher_round_n<Kj8_>", 2),
    (X86_64, "3", "kalyna::fused_inv_round_n<Kj2_>", 2),
    (X86_64, "3", "kalyna::fused_inv_round_n<Kj4_>", 2),
    (X86_64, "3", "kalyna::decrypt_with_schedule<Kj8_Kj12_>", 3),
    (X86_64, "3", "kupyna::sub_shift_mix_n<Kj8_>", 2),
    (X86_64, "3", "kupyna::sub_shift_mix_n<Kj10_>", 2),
    (X86_64, "3", "tables::apply_matrix_via_gf_mul", 2),
    (AARCH64, "3", "kalyna::encipher_round", 2),
    (AARCH64, "3", "kalyna::encipher_round_n<Kj2_>", 1),
    (AARCH64, "3", "kalyna::encipher_round_n<Kj4_>", 1),
    (AARCH64, "3", "kalyna::encipher_round_n<Kj8_>", 2),
    (AARCH64, "3", "kalyna::fused_inv_round_n<Kj2_>", 1),
    (AARCH64, "3", "kalyna::fused_inv_round_n<Kj4_>", 1),
    (AARCH64, "3", "kalyna::decrypt_with_schedule<Kj8_Kj12_>", 3),
    (AARCH64, "3", "kupyna::sub_shift_mix_n<Kj8_>", 1),
    (AARCH64, "3", "kupyna::sub_shift_mix_n<Kj10_>", 1),
    (AARCH64, "3", "tables::apply_matrix_via_gf_mul", 2),
    (THUMB, "3", "kalyna::encipher_round", 3),
    (THUMB, "3", "kalyna::encipher_round_n<Kj2_>", 2),
    (THUMB, "3", "kalyna::encipher_round_n<Kj4_>", 2),
    (THUMB, "3", "kalyna::encipher_round_n<Kj8_>", 2),
    (THUMB, "3", "kalyna::fused_inv_round_n<Kj2_>", 2),
    (THUMB, "3", "kalyna::fused_inv_round_n<Kj4_>", 2),
    (THUMB, "3", "kalyna::decrypt_with_schedule<Kj8_Kj12_>", 3),
    (THUMB, "3", "kupyna::sub_shift_mix_n<Kj8_>", 2),
    (THUMB, "3", "kupyna::sub_shift_mix_n<Kj10_>", 2),
    (THUMB, "3", "tables::apply_matrix_via_gf_mul", 3),
    (THUMB, "s", "tables::mds_column_via_gf_mul", 2),
    (THUMB, "s", "tables::apply_matrix_via_gf_mul", 5),
    (THUMB, "z", "tables::gf_mul", 1),
    (RISCV32, "3", "kalyna::encipher_round", 108),
    (RISCV32, "3", "kalyna::encipher_round_n<Kj2_>", 109),
    (RISCV32, "3", "kalyna::encipher_round_n<Kj4_>", 109),
    (RISCV32, "3", "kalyna::encipher_round_n<Kj8_>", 2),
    (RISCV32, "3", "kalyna::fused_inv_round_n<Kj2_>", 115),
    (RISCV32, "3", "kalyna::fused_inv_round_n<Kj4_>", 115),
    (
        RISCV32,
        "3",
        "kalyna::decrypt_with_schedule<Kj8_Kj12_>",
        117,
    ),
    (RISCV32, "3", "kupyna::sub_shift_mix_n<Kj8_>", 3),
    (RISCV32, "3", "kupyna::sub_shift_mix_n<Kj10_>", 3),
    (RISCV32, "3", "tables::apply_matrix_via_gf_mul", 3),
    (RISCV32, "s", "tables::mds_column_via_gf_mul", 2),
    (RISCV32, "s", "tables::apply_matrix_via_gf_mul", 5),
    (RISCV32, "z", "tables::gf_mul", 2),
    (THUMB, "z", "curve163::Point::scalar_multiply", 5),
    (RISCV32, "z", "curve163::Point::scalar_multiply", 6),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Profile {
    Default,
    SmallTables,
    Std,
}

impl Profile {
    fn name(self) -> &'static str {
        match self {
            Profile::Default => "default",
            Profile::SmallTables => "small-tables",
            Profile::Std => "std",
        }
    }

    /// The target to build for the cells whose rows are keyed `target`.
    fn build_target(self, target: &'static str) -> &'static str {
        if self == Profile::Std && target == AARCH64 {
            AARCH64_STD
        } else {
            target
        }
    }
}

/// Hosted builds: the two architectures with a hardware carry-less multiplication, at Cargo's default.
const STD_CELLS: [(&str, Arch, &str); 2] =
    [(X86_64, Arch::X86_64, "3"), (AARCH64, Arch::Aarch64, "3")];

/// Every build the check reads: both table profiles in every cell, then the hosted ones.
fn all_cells() -> Vec<(&'static str, Arch, &'static str, Profile)> {
    let with = |cells: &[(&'static str, Arch, &'static str)], profile| {
        cells
            .iter()
            .map(|&(target, arch, opt)| (target, arch, opt, profile))
            .collect::<Vec<_>>()
    };
    [
        with(&CELLS, Profile::Default),
        with(&CELLS, Profile::SmallTables),
        with(&STD_CELLS, Profile::Std),
    ]
    .concat()
}

const OUTLINED: &str = "OUTLINED_FUNCTION_*";

fn exact_jumps_failure(
    arch: Arch,
    functions: &[Function],
    spec: &str,
    expected: u32,
) -> Option<String> {
    match row_jumps(arch, functions, spec) {
        Ok(found) if found == expected => None,
        Ok(found) => Some(format!("{spec}: {found} jumps, expected {expected}")),
        Err(e) => Some(e),
    }
}

/// [`find_one`] for a spec, or the summed outlined bodies for [`OUTLINED`].
fn row_jumps(arch: Arch, functions: &[Function], spec: &str) -> Result<u32, String> {
    if spec != OUTLINED {
        return jumps(arch, find_one(functions, spec)?);
    }
    let outlined: Vec<&Function> = functions.iter().filter(|f| f.is_outlined()).collect();
    if outlined.is_empty() {
        return Err(format!("'{spec}': no symbol"));
    }
    outlined.into_iter().map(|f| jumps(arch, f)).sum()
}

pub(crate) fn run() -> bool {
    let installed = match output("rustup", &["target", "list", "--installed"]) {
        Ok(list) => list,
        Err(e) => {
            return crate::skip(&format!(
                "xtask: asm-check: rustup not usable ({e}) - skipping"
            ))
        }
    };
    let cells = all_cells();
    for &(target, _, _, profile) in &cells {
        let target = profile.build_target(target);
        if !installed.lines().any(|t| t.trim() == target) {
            return crate::skip(&format!(
                "xtask: asm-check: target {target} not installed - skipping.\n  install with: \
                 rustup target add {X86_64} {AARCH64} {AARCH64_STD} {THUMB} {RISCV32}"
            ));
        }
    }
    let rustc = match output("rustc", &["-V"]) {
        Ok(v) => v.split_whitespace().nth(1).unwrap_or_default().to_owned(),
        Err(e) => {
            eprintln!("xtask: asm-check: rustc -V failed: {e}");
            return false;
        }
    };

    let mut failures = Vec::new();
    let mut tool_errors = Vec::new();
    for &(target, arch, opt, profile) in &cells {
        let build_target = profile.build_target(target);
        let result = build(build_target, opt, profile).and_then(|path| {
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))
        });
        let cell = format!("{build_target} {opt} {}", profile.name());
        match result {
            Ok(asm) => failures.extend(
                check_cell(&asm, target, arch, opt, profile)
                    .into_iter()
                    .map(|f| format!("{cell}: {f}")),
            ),
            Err(e) => tool_errors.push(format!("{cell}: {e}")),
        }
    }
    if !tool_errors.is_empty() {
        for e in &tool_errors {
            eprintln!("asm-check: TOOL ERROR {e}");
        }
        eprintln!(
            "asm-check: TOOL ERROR in {} of {} cells - those were not checked at all; this is a \
             build/tooling problem, not a constant-time finding (T-325)",
            tool_errors.len(),
            cells.len()
        );
    }
    if failures.is_empty() && tool_errors.is_empty() {
        println!(
            "asm-check: {} zero-jump rows, {} + {} small-tables + {} std exact-count rows and the hard rules hold (rustc {rustc})",
            ZERO_JUMPS.len(),
            EXACT_JUMPS.len() + DEFAULT_EXACT_JUMPS.len(),
            SMALL_TABLES_EXACT_JUMPS.len(),
            STD_EXACT_JUMPS.len()
        );
        return true;
    }
    for failure in &failures {
        eprintln!("asm-check: {failure}");
    }
    if !failures.is_empty() && rustc != AUDITED_RUSTC {
        eprintln!(
            "asm-check: rustc changed from {AUDITED_RUSTC} to {rustc}, or a dependency did (`zeroize` in \
             T-359): read the failing symbols' asm before changing a row (D-229)"
        );
    }
    false
}

fn output(base: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(crate::command_for(base))
        .args(args)
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).into_owned());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// D-225's recipe. Each `opt-level` and profile has its own target dir so the builds stay
/// cached. A fresh build does not rewrite the `.s`, so deleting it would lose it; instead the `.s`
/// is the one beside the `libdstu_core-<hash>.rmeta` that Cargo's own `compiler-artifact` message
/// names for this very build (emitted for a cached build too), so a leftover from an older rustc
/// or the other profile is never read, whatever Cargo's directory layout (D-266, T-325).
fn build(target: &str, opt: &str, profile: Profile) -> Result<PathBuf, String> {
    let (dir_name, features): (String, &[&str]) = match profile {
        Profile::Default => (format!("opt-{opt}"), &[]),
        Profile::SmallTables => (
            format!("opt-{opt}-small-tables"),
            &["--features", "small-tables"],
        ),
        Profile::Std => (format!("opt-{opt}-std"), &["--features", "std"]),
    };
    let dir = PathBuf::from("target").join("asm-check").join(dir_name);
    println!(
        "+ cargo build --release -p dstu-core --lib --no-default-features {} --target {target} (opt-level {opt}, --emit=asm)",
        features.join(" ")
    );
    let out = Command::new(crate::command_for("cargo"))
        .args([
            "build",
            "--release",
            "-p",
            "dstu-core",
            "--lib",
            "--no-default-features",
            "--message-format=json",
        ])
        .args(features)
        .args(["--target", target])
        .env("CARGO_TARGET_DIR", &dir)
        .env("CARGO_PROFILE_RELEASE_OPT_LEVEL", opt)
        .env("RUSTFLAGS", "--emit=asm -C debuginfo=0")
        .stderr(std::process::Stdio::inherit())
        .output()
        .map_err(|e| format!("cargo build could not start: {e}"))?;
    if !out.status.success() {
        return Err(format!("cargo build failed ({})", out.status));
    }
    let messages = String::from_utf8_lossy(&out.stdout);
    let (deps, hash) = dstu_core_artifact(&messages)
        .ok_or("cargo reported no dstu_core compiler-artifact with a libdstu_core-<hash>.rmeta")?;
    let asm = deps.join(format!("dstu_core-{hash}.s"));
    if asm.is_file() {
        Ok(asm)
    } else {
        Err(format!(
            "{} missing (built without --emit=asm?)",
            asm.display()
        ))
    }
}

/// The directory and hash of `dstu_core`'s `.rmeta` from Cargo's `--message-format=json` output.
/// Its `filenames` hold the uplifted `libdstu_core.rlib` (no hash) and the hashed `.rmeta` in the
/// directory where rustc also wrote the `.s`: `release/deps/` up to Cargo 1.99,
/// `release/build/dstu-core/<hash>/out/` from 1.100.
fn dstu_core_artifact(messages: &str) -> Option<(PathBuf, String)> {
    messages
        .lines()
        .filter(|l| {
            l.contains(r#""reason":"compiler-artifact""#) && l.contains(r#""name":"dstu_core""#)
        })
        .filter_map(|l| json_string_array(l, r#""filenames":["#))
        .flatten()
        .find_map(|file| {
            let path = PathBuf::from(file);
            let hash = path
                .file_name()?
                .to_str()?
                .strip_prefix("libdstu_core-")?
                .strip_suffix(".rmeta")?
                .to_owned();
            Some((path.parent()?.to_path_buf(), hash))
        })
}

/// The strings of the JSON array that starts right after `key`. Only the escapes a path can carry
/// (`\\`, `\"`, `\/`) are decoded; anything else yields `None`, which surfaces as a tool error.
fn json_string_array(line: &str, key: &str) -> Option<Vec<String>> {
    let mut chars = line[line.find(key)? + key.len()..].chars();
    let mut strings = Vec::new();
    loop {
        match chars.next()? {
            ']' => return Some(strings),
            ',' | ' ' => {}
            '"' => {
                let mut s = String::new();
                loop {
                    match chars.next()? {
                        '"' => break,
                        '\\' => match chars.next()? {
                            c @ ('\\' | '"' | '/') => s.push(c),
                            _ => return None,
                        },
                        c => s.push(c),
                    }
                }
                strings.push(s);
            }
            _ => return None,
        }
    }
}

fn check_cell(asm: &str, target: &str, arch: Arch, opt: &str, profile: Profile) -> Vec<String> {
    let functions = match parse(asm, arch) {
        Ok(functions) => functions,
        Err(e) => return vec![e],
    };
    let mut failures = Vec::new();
    // Fail closed across the whole crate, not only the audited symbols.
    for function in &functions {
        if let Err(e) = jumps(arch, function) {
            failures.push(e);
        }
    }
    let profile_rows: &[(&str, &str, &str, u32)] = match profile {
        Profile::Default => DEFAULT_EXACT_JUMPS,
        Profile::SmallTables => SMALL_TABLES_EXACT_JUMPS,
        Profile::Std => STD_EXACT_JUMPS,
    };
    let rows = ZERO_JUMPS
        .iter()
        .filter(|(t, o, _)| *t == target && *o == opt);
    for (_, _, spec) in rows {
        match row_jumps(arch, &functions, spec) {
            Ok(0) => {}
            Ok(found) => failures.push(format!("{spec}: {found} jumps, expected none")),
            Err(e) => failures.push(e),
        }
    }
    let replaced = |row: &(&str, &str, &str, u32)| {
        profile_rows
            .iter()
            .any(|p| (p.0, p.1, p.2) == (row.0, row.1, row.2))
    };
    let exact = EXACT_JUMPS
        .iter()
        .filter(|row| !replaced(row))
        .chain(profile_rows)
        .filter(|(t, o, _, _)| *t == target && *o == opt);
    for (_, _, spec, expected) in exact {
        failures.extend(exact_jumps_failure(arch, &functions, spec, *expected));
    }
    for function in &functions {
        if arch == Arch::Riscv32 && in_carry_scope(function) && carry_shapes(function) > 0 {
            failures.push(format!(
                "{}: riscv32 64-bit carry compare shape (D-226)",
                function.name
            ));
        }
        if mul_calls(function) > 0 {
            failures.push(format!("{}: __multi3/__muldi3 call (D-227)", function.name));
        }
    }
    failures
}

/// The carry shape also matches a public `RangeInclusive` step (`bgeu` + `sltu`, `kalyna_kw`), so
/// that rule covers every function of the limb-arithmetic modules and every outlined body, which
/// takes in what `limb` is inlined into (`invert`, `pow_mod`, `to_affine`, ...). The
/// `__multi3`/`__muldi3` rule has no such false match and covers the whole crate.
fn in_carry_scope(function: &Function) -> bool {
    function.is_outlined()
        || ["8dstu9041", "8dstu4145", "9gf2m_wide", "4limb"]
            .iter()
            .any(|module| function.name.contains(module))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Arch {
    X86_64,
    Aarch64,
    Thumb,
    Riscv32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Conditional,
    Indirect,
    Plain,
    NotBranch,
}

#[derive(Debug)]
struct Insn<'a> {
    mnemonic: &'a str,
    operands: &'a str,
}

#[derive(Debug)]
struct Function<'a> {
    name: &'a str,
    insns: Vec<Insn<'a>>,
}

impl Function<'_> {
    fn is_outlined(&self) -> bool {
        self.name.starts_with("OUTLINED_FUNCTION_")
    }
}

/// `#` would also cut thumb/aarch64 immediates (`#8`), so each arch strips only its own comment.
fn strip_comment(arch: Arch, line: &str) -> &str {
    let marker = match arch {
        Arch::X86_64 | Arch::Riscv32 => "#",
        Arch::Aarch64 => "//",
        Arch::Thumb => "@",
    };
    line.split_once(marker).map_or(line, |(code, _)| code)
}

/// A body runs from its `.type`-declared label to the next `.Lfunc_end`, so local `.LBB` labels
/// and data between functions never start or end one.
fn parse(asm: &str, arch: Arch) -> Result<Vec<Function<'_>>, String> {
    let mut declared = std::collections::HashSet::new();
    let mut functions = Vec::new();
    let mut current: Option<Function> = None;
    for raw in asm.lines() {
        let line = strip_comment(arch, raw).trim();
        if let Some(rest) = line.strip_prefix(".type") {
            if let Some((name, "@function" | "%function")) = rest.trim().split_once(',') {
                declared.insert(name.trim());
            }
        } else if line.starts_with(".Lfunc_end") {
            functions.extend(current.take());
        } else if let Some(label) = line.strip_suffix(':') {
            if declared.contains(label) {
                if let Some(open) = &current {
                    return Err(format!(
                        "'{}' has no .Lfunc_end before '{label}'",
                        open.name
                    ));
                }
                current = Some(Function {
                    name: label,
                    insns: Vec::new(),
                });
            }
        } else if !line.is_empty() && !line.starts_with('.') {
            if let Some(function) = current.as_mut() {
                let (mnemonic, operands) =
                    line.split_once(char::is_whitespace).unwrap_or((line, ""));
                function.insns.push(Insn {
                    mnemonic,
                    operands: operands.trim(),
                });
            }
        }
    }
    match current {
        Some(open) => Err(format!("'{}' has no .Lfunc_end", open.name)),
        None => Ok(functions),
    }
}

const X86_CONDITIONS: [&str; 30] = [
    "o", "no", "b", "nb", "ae", "nae", "c", "nc", "e", "z", "ne", "nz", "be", "na", "a", "nbe",
    "s", "ns", "p", "pe", "np", "po", "l", "nge", "ge", "nl", "le", "ng", "g", "nle",
];
const ARM_CONDITIONS: [&str; 16] = [
    "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le",
];

/// Fails closed: a mnemonic that looks like a branch but is not listed here is an error, so a
/// new instruction form (a toolchain bump, a new target feature) cannot pass as a non-branch.
fn classify(arch: Arch, insn: &Insn, outlined: bool) -> Result<Kind, String> {
    let m = insn.mnemonic;
    let ops = insn.operands;
    let kind = match arch {
        Arch::X86_64 => match m {
            "jmp" | "jmpq" if ops.starts_with('*') && !ops.ends_with("@GOTPCREL(%rip)") => {
                Some(Kind::Indirect)
            }
            "jmp" | "jmpq" | "call" | "callq" | "ret" | "retq" => Some(Kind::Plain),
            "jrcxz" | "jecxz" | "loop" | "loope" | "loopne" => Some(Kind::Conditional),
            _ if m
                .strip_prefix('j')
                .is_some_and(|cc| X86_CONDITIONS.contains(&cc)) =>
            {
                Some(Kind::Conditional)
            }
            _ if m.starts_with('j') || m.starts_with("loop") => None,
            _ => Some(Kind::NotBranch),
        },
        Arch::Aarch64 => match m {
            "b" | "bl" | "blr" | "ret" => Some(Kind::Plain),
            "br" => Some(Kind::Indirect),
            "cbz" | "cbnz" | "tbz" | "tbnz" => Some(Kind::Conditional),
            "bic" | "bics" | "bfi" | "bfxil" | "bfm" | "bfc" | "bsl" | "bit" | "bif" | "tbl"
            | "tbx" | "brk" => Some(Kind::NotBranch),
            _ if m
                .strip_prefix("b.")
                .is_some_and(|cc| ARM_CONDITIONS.contains(&cc)) =>
            {
                Some(Kind::Conditional)
            }
            _ if m.starts_with('b') || m.starts_with("cb") || m.starts_with("tb") => None,
            _ if m.starts_with("ret") => None,
            _ => Some(Kind::NotBranch),
        },
        Arch::Thumb => classify_thumb(m.trim_end_matches(".w").trim_end_matches(".n"), ops),
        Arch::Riscv32 => match m {
            "j" | "c.j" | "jal" | "c.jal" | "call" | "tail" | "ret" | "jalr" | "c.jalr" => {
                Some(Kind::Plain)
            }
            "jr" | "c.jr" if ops == "ra" || (outlined && ops == "t0") => Some(Kind::Plain),
            "jr" | "c.jr" => Some(Kind::Indirect),
            "beq" | "bne" | "blt" | "bge" | "bltu" | "bgeu" | "beqz" | "bnez" | "blez" | "bgez"
            | "bltz" | "bgtz" | "bgt" | "ble" | "bgtu" | "bleu" | "c.beqz" | "c.bnez" => {
                Some(Kind::Conditional)
            }
            _ if m.starts_with('b') || m.starts_with('j') || m.starts_with("c.b") => None,
            _ if m.starts_with("c.j") => None,
            _ => Some(Kind::NotBranch),
        },
    };
    kind.ok_or_else(|| format!("unclassified branch-like instruction '{m} {ops}'"))
}

/// Condition suffixes are checked before `bl`, so `bls`/`blt`/`ble`/`blo` are `b` + condition.
/// Within an IT block the suffix is mandatory (UAL), so `bxne lr`/`popne {pc}` carry it.
fn classify_thumb(m: &str, ops: &str) -> Option<Kind> {
    let has_condition = |base: &str| {
        m.strip_prefix(base)
            .is_some_and(|cc| ARM_CONDITIONS.contains(&cc))
    };
    let writes_pc = ops == "pc"
        || ops.starts_with("pc,")
        || ops
            .split_once('{')
            .is_some_and(|(_, list)| list.split([',', '}']).any(|r| r.trim() == "pc"));
    match m {
        "b" | "bl" | "blx" => Some(Kind::Plain),
        "bx" if ops == "lr" => Some(Kind::Plain),
        "bx" | "tbb" | "tbh" => Some(Kind::Indirect),
        "cbz" | "cbnz" => Some(Kind::Conditional),
        "bic" | "bics" | "bfi" | "bfc" | "bkpt" => Some(Kind::NotBranch),
        _ if ["b", "bl", "blx", "bx"].iter().any(|b| has_condition(b)) => Some(Kind::Conditional),
        _ if m.starts_with('b') || m.starts_with("cb") || m.starts_with("tb") => None,
        _ if writes_pc
            && ["pop", "ldm", "ldr", "mov", "add"]
                .iter()
                .any(|b| has_condition(b)) =>
        {
            Some(Kind::Conditional)
        }
        "pop" | "ldm" if writes_pc => Some(Kind::Plain),
        _ if writes_pc => Some(Kind::Indirect),
        _ => Some(Kind::NotBranch),
    }
}

/// Conditional and indirect jumps both count: a jump table is data-dependent control flow too.
/// Calls do not: `callq *%rbx`/`blx r6` reuse a constant target held in a register.
fn jumps(arch: Arch, function: &Function) -> Result<u32, String> {
    let mut count = 0;
    for insn in &function.insns {
        let kind = classify(arch, insn, function.is_outlined())
            .map_err(|e| format!("{}: {e}", function.name))?;
        if matches!(kind, Kind::Conditional | Kind::Indirect) {
            count += 1;
        }
    }
    Ok(count)
}

/// D-226's riscv32 lowering of a 64-bit carry compare: a branch on two registers (the high
/// halves), then `sltu` on the same pair (the low-half compare), in either order.
fn carry_shapes(function: &Function) -> u32 {
    let registers =
        |ops: &str| -> Vec<String> { ops.split(',').map(|r| r.trim().to_owned()).collect() };
    let mut count = 0;
    for pair in function.insns.windows(2) {
        let [branch, next] = pair else { continue };
        let is_two_register_branch = matches!(
            branch.mnemonic,
            "beq" | "bne" | "blt" | "bge" | "bltu" | "bgeu" | "bgt" | "ble" | "bgtu" | "bleu"
        );
        if !is_two_register_branch || next.mnemonic != "sltu" {
            continue;
        }
        let b = registers(branch.operands);
        let s = registers(next.operands);
        if b.len() == 3
            && s.len() == 3
            && ((b[0] == s[1] && b[1] == s[2]) || (b[0] == s[2] && b[1] == s[1]))
        {
            count += 1;
        }
    }
    count
}

fn mul_calls(function: &Function) -> u32 {
    let count = function
        .insns
        .iter()
        .filter(|i| i.operands.contains("__multi3") || i.operands.contains("__muldi3"))
        .count();
    u32::try_from(count).unwrap_or(u32::MAX)
}

/// A spec is `::`-separated idents, found in order as v0 length-prefixed idents (`5fp256`), the
/// last one ending the symbol. No demangler (owner, T-292), and no digit-boundary rule either:
/// `8dstu90415fp256` shows an ident can end in a digit. A false match is caught by
/// [`find_one`]'s exactly-once rule. The last ident may name one generic instantiation by its
/// mangled arguments, `sub_shift_mix_n<Kj8_>`: the symbol then ends in `Kj8_E` and the
/// `B<base-62>_` back-reference v0 closes the argument list with.
fn symbol_matches(name: &str, spec: &str) -> bool {
    let segments: Vec<&str> = spec.split("::").collect();
    let mut from = 0;
    for (i, segment) in segments.iter().enumerate() {
        let (ident, args) = match segment.split_once('<') {
            Some((ident, rest)) => match rest.strip_suffix('>') {
                Some(args) if i + 1 == segments.len() => (ident, Some(args)),
                _ => return false,
            },
            None => (*segment, None),
        };
        let token = format!("{}{ident}", ident.len());
        let found = if i + 1 != segments.len() {
            name[from..].find(&token).map(|at| from + at)
        } else if let Some(args) = args {
            let closed = format!("{token}{args}E");
            name[from..].rfind(&closed).and_then(|at| {
                let backref = &name[from + at + closed.len()..];
                let base62 = backref.strip_prefix('B')?.strip_suffix('_')?;
                base62
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric())
                    .then_some(from + at)
            })
        } else {
            name[from..]
                .ends_with(&token)
                .then(|| name.len() - token.len())
        };
        match found {
            Some(at) => from = at + token.len(),
            None => return false,
        }
    }
    true
}

fn find_one<'f, 'a>(functions: &'f [Function<'a>], spec: &str) -> Result<&'f Function<'a>, String> {
    let mut matches = functions.iter().filter(|f| symbol_matches(f.name, spec));
    match (matches.next(), matches.count()) {
        (Some(function), 0) => Ok(function),
        (Some(_), more) => Err(format!("'{spec}' matches {} symbols", more + 1)),
        (None, _) => Err(format!(
            "'{spec}': no symbol (inlined or renamed? re-read the asm)"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        all_cells, carry_shapes, check_cell, classify, dstu_core_artifact, exact_jumps_failure,
        find_one, in_carry_scope, json_string_array, jumps, mul_calls, parse, symbol_matches, Arch,
        Function, Insn, Kind, Profile, AARCH64, AARCH64_STD, X86_64,
    };
    use std::path::PathBuf;

    // Trimmed from real `cargo build --message-format=json` output, Cargo 1.99 and 1.100 (T-325).
    const DEP: &str = r#"{"reason":"compiler-artifact","target":{"name":"subtle"},"filenames":["t/release/deps/libsubtle-aa.rmeta"],"fresh":true}"#;
    const OLD: &str = r#"{"reason":"compiler-artifact","target":{"kind":["lib"],"name":"dstu_core"},"filenames":["/t/release/libdstu_core.rlib","/t/release/deps/libdstu_core-cb47cd8d527b7b96.rmeta"],"fresh":false}"#;
    // `Path` splits on `\` only on Windows, so this fixture is checked only there.
    #[cfg(windows)]
    const OLD_WINDOWS: &str = r#"{"reason":"compiler-artifact","target":{"kind":["lib"],"name":"dstu_core"},"filenames":["C:\\t\\release\\libdstu_core.rlib","C:\\t\\release\\deps\\libdstu_core-cb47cd8d527b7b96.rmeta"],"fresh":false}"#;
    const NEW: &str = r#"{"reason":"compiler-artifact","target":{"kind":["lib"],"name":"dstu_core"},"filenames":["/t/release/libdstu_core.rlib","/t/release/build/dstu-core/5a226aa5393e347f/out/libdstu_core-5a226aa5393e347f.rmeta"],"fresh":true}"#;

    #[test]
    fn artifact_found_in_both_cargo_layouts() {
        assert_eq!(
            dstu_core_artifact(&format!("{DEP}\n{OLD}\n")),
            Some((
                PathBuf::from("/t/release/deps"),
                "cb47cd8d527b7b96".to_owned()
            ))
        );
        #[cfg(windows)]
        assert_eq!(
            dstu_core_artifact(OLD_WINDOWS),
            Some((
                PathBuf::from(r"C:\t\release\deps"),
                "cb47cd8d527b7b96".to_owned()
            ))
        );
        assert_eq!(
            dstu_core_artifact(&format!("{DEP}\n{NEW}\n")),
            Some((
                PathBuf::from("/t/release/build/dstu-core/5a226aa5393e347f/out"),
                "5a226aa5393e347f".to_owned()
            ))
        );
    }

    #[test]
    fn artifact_absent_is_none() {
        assert_eq!(dstu_core_artifact(""), None);
        assert_eq!(dstu_core_artifact(DEP), None);
        let rlib_only = r#"{"reason":"compiler-artifact","target":{"name":"dstu_core"},"filenames":["/t/release/libdstu_core.rlib"]}"#;
        assert_eq!(dstu_core_artifact(rlib_only), None);
        let build_finished = r#"{"reason":"build-finished","success":true}"#;
        assert_eq!(dstu_core_artifact(build_finished), None);
    }

    #[test]
    fn json_string_array_rejects_what_it_cannot_decode() {
        let k = r#""f":["#;
        assert_eq!(
            json_string_array(r#"{"f":["a\\b", "c\"d"]}"#, k),
            Some(vec![r"a\b".to_owned(), "c\"d".to_owned()])
        );
        assert_eq!(json_string_array(r#"{"f":[]}"#, k), Some(vec![]));
        assert_eq!(json_string_array(r#"{"f":["\u00e9"]}"#, k), None);
        assert_eq!(json_string_array(r#"{"f":["unterminated"#, k), None);
        assert_eq!(json_string_array(r#"{"g":["a"]}"#, k), None);
    }

    fn kind(arch: Arch, line: &str) -> Kind {
        kind_in(arch, line, false)
    }

    fn kind_in(arch: Arch, line: &str, outlined: bool) -> Kind {
        let (mnemonic, operands) = line.split_once('\t').unwrap_or((line, ""));
        classify(arch, &Insn { mnemonic, operands }, outlined).unwrap()
    }

    fn unknown(arch: Arch, line: &str) -> bool {
        let (mnemonic, operands) = line.split_once('\t').unwrap_or((line, ""));
        classify(arch, &Insn { mnemonic, operands }, false).is_err()
    }

    const RISCV: &str = "\t.type\tfoo,@function\n\
        foo:\n\
        \taddi\ta0, a0, 1 # comment with beq in it\n\
        .LBB0_1:\n\
        \tbeq\ta1, a2, .LBB0_3\n\
        \tsltu\ta0, a1, a2\n\
        \tbeq\ta3, a4, .LBB0_3\n\
        \tsltu\ta0, a4, a3\n\
        \tbne\ta5, a6, .LBB0_1\n\
        \tsltu\ta0, a5, a7\n\
        \tcall\t__multi3\n\
        \tret\n\
        .Lfunc_end0:\n\
        \t.type\tbar,@function\n\
        bar:\n\
        \tj\t.LBB1_1\n\
        \ttail\t__muldi3\n\
        .Lfunc_end1:\n\
        \t.type\tOUTLINED_FUNCTION_0,@function\n\
        OUTLINED_FUNCTION_0:\n\
        \tjr\tt0\n\
        .Lfunc_end2:\n";

    #[test]
    fn parse_splits_at_type_labels_and_func_end() {
        let fns = parse(RISCV, Arch::Riscv32).unwrap();
        let names: Vec<_> = fns.iter().map(|f| f.name).collect();
        assert_eq!(names, ["foo", "bar", "OUTLINED_FUNCTION_0"]);
        assert_eq!(fns[0].insns.len(), 9);
        assert_eq!(fns[0].insns[0].operands, "a0, a0, 1");
    }

    #[test]
    fn parse_rejects_an_unterminated_function() {
        let asm = "\t.type\tfoo,@function\nfoo:\n\tret\n\t.type\tbar,@function\nbar:\n\tret\n";
        assert!(parse(asm, Arch::Riscv32).is_err());
    }

    #[test]
    fn parse_strips_each_arch_comment_but_not_immediates() {
        let thumb = "\t.type\tf,%function\nf:\n\tadds\tr0, #8 @ bne here\n.Lfunc_end0:\n";
        assert_eq!(
            parse(thumb, Arch::Thumb).unwrap()[0].insns[0].operands,
            "r0, #8"
        );
        let a64 = "\t.type\tf,@function\nf:\n\tadd\tx0, x0, #8 // b.ne\n.Lfunc_end0:\n";
        assert_eq!(
            parse(a64, Arch::Aarch64).unwrap()[0].insns[0].operands,
            "x0, x0, #8"
        );
    }

    #[test]
    fn riscv_counts_every_b_form_and_register_jumps() {
        for line in [
            "beq\ta0, a1, .L",
            "bnez\ta0, .L",
            "blez\ta0, .L",
            "bgtz\ta0, .L",
            "bltu\ta0, a1, .L",
            "c.beqz\ta0, .L",
        ] {
            assert_eq!(kind(Arch::Riscv32, line), Kind::Conditional, "{line}");
        }
        for line in [
            "j\t.L",
            "call\tfoo",
            "call\tt0, OUTLINED_FUNCTION_1",
            "tail\tfoo",
            "ret",
            "jr\tra",
            "jalr\ts3",
        ] {
            assert_eq!(kind(Arch::Riscv32, line), Kind::Plain, "{line}");
        }
        assert_eq!(kind(Arch::Riscv32, "jr\ta5"), Kind::Indirect);
        assert_eq!(kind(Arch::Riscv32, "jr\tt0"), Kind::Indirect);
        assert_eq!(kind_in(Arch::Riscv32, "jr\tt0", true), Kind::Plain);
        assert_eq!(kind(Arch::Riscv32, "sltu\ta0, a1, a2"), Kind::NotBranch);
        assert!(unknown(Arch::Riscv32, "bset\ta0, a0, a1"));
        assert!(unknown(Arch::Riscv32, "jx\ta0"));
    }

    #[test]
    fn thumb_separates_conditions_from_link_and_bit_ops() {
        for line in [
            "bne\t.L",
            "bls.w\t.L",
            "blt\t.L",
            "ble\t.L",
            "blo\t.L",
            "bcc\t.L",
            "cbz\tr0, .L",
            "bleq\tfoo",
            "blxne\tr3",
            "bxne\tlr",
            "bxlo\tr3",
            "popne\t{r4, pc}",
            "popeq.w\t{r4, r5, pc}",
            "ldmne\tsp!, {r4, pc}",
        ] {
            assert_eq!(kind(Arch::Thumb, line), Kind::Conditional, "{line}");
        }
        for line in [
            "b\t.L",
            "b.w\t.L",
            "bl\tfoo",
            "blx\tr3",
            "bx\tlr",
            "pop\t{r4, pc}",
            "pop.w\t{r4, r5, r6, pc}",
        ] {
            assert_eq!(kind(Arch::Thumb, line), Kind::Plain, "{line}");
        }
        for line in [
            "tbb\t[pc, r1]",
            "tbh\t[pc, r1, lsl #1]",
            "bx\tr3",
            "ldr\tpc, [r0]",
            "mov\tpc, r2",
        ] {
            assert_eq!(kind(Arch::Thumb, line), Kind::Indirect, "{line}");
        }
        for line in [
            "bic\tr0, r1",
            "bic.w\tr0, r1, #3",
            "bics\tr0, r1",
            "bfi\tr0, r1, #0, #8",
            "pop\t{r4, r5}",
            "ldm.w\tr0, {r1, r2}",
            "ldr\tr0, [pc, #4]",
        ] {
            assert_eq!(kind(Arch::Thumb, line), Kind::NotBranch, "{line}");
        }
        assert!(unknown(Arch::Thumb, "bxj\tr0"));
    }

    #[test]
    fn aarch64_separates_branches_from_neon_and_bit_ops() {
        for line in ["b.ne\t.L", "b.hs\t.L", "cbz\tx0, .L", "tbnz\tw0, #3, .L"] {
            assert_eq!(kind(Arch::Aarch64, line), Kind::Conditional, "{line}");
        }
        for line in ["b\t.L", "bl\tfoo", "blr\tx9", "ret"] {
            assert_eq!(kind(Arch::Aarch64, line), Kind::Plain, "{line}");
        }
        assert_eq!(kind(Arch::Aarch64, "br\tx3"), Kind::Indirect);
        for line in [
            "bic\tx0, x1, x2",
            "bfxil\tx0, x1, #0, #8",
            "tbl\tv0.16b, {v1.16b}, v2.16b",
            "brk\t#0x1",
        ] {
            assert_eq!(kind(Arch::Aarch64, line), Kind::NotBranch, "{line}");
        }
        assert!(unknown(Arch::Aarch64, "braa\tx0, x1"));
    }

    #[test]
    fn x86_64_separates_indirect_jumps_from_calls() {
        for line in ["jae\t.L", "jne\t.L", "js\t.L", "jrcxz\t.L"] {
            assert_eq!(kind(Arch::X86_64, line), Kind::Conditional, "{line}");
        }
        for line in [
            "jmp\t.L",
            "callq\tfoo",
            "callq\t*%rbx",
            "jmpq\t*memcpy@GOTPCREL(%rip)",
            "retq",
        ] {
            assert_eq!(kind(Arch::X86_64, line), Kind::Plain, "{line}");
        }
        assert_eq!(kind(Arch::X86_64, "jmpq\t*%rax"), Kind::Indirect);
        assert_eq!(kind(Arch::X86_64, "btq\t%rcx, %rbp"), Kind::NotBranch);
        assert!(unknown(Arch::X86_64, "jfoo\t.L"));
    }

    #[test]
    fn jumps_count_conditional_and_indirect_only() {
        let fns = parse(RISCV, Arch::Riscv32).unwrap();
        assert_eq!(jumps(Arch::Riscv32, &fns[0]).unwrap(), 3);
        assert_eq!(jumps(Arch::Riscv32, &fns[1]).unwrap(), 0);
        assert_eq!(jumps(Arch::Riscv32, &fns[2]).unwrap(), 0);
    }

    #[test]
    fn carry_shape_is_a_register_compare_branch_then_sltu_on_the_same_pair() {
        let fns = parse(RISCV, Arch::Riscv32).unwrap();
        // Same pair, either order; `bne a5, a6` + `sltu a0, a5, a7` is not the shape.
        assert_eq!(carry_shapes(&fns[0]), 2);
        assert_eq!(carry_shapes(&fns[1]), 0);
    }

    #[test]
    fn carry_scope_is_the_limb_modules_and_outlined_bodies_only() {
        let named = |name| Function {
            name,
            insns: Vec::new(),
        };
        assert!(in_carry_scope(&named(FP_ADD)));
        assert!(in_carry_scope(&named(
            "_RNvNtNtC9dstu_core6hazmat4limb3mac"
        )));
        assert!(in_carry_scope(&named("OUTLINED_FUNCTION_7")));
        let kw = "_RNvMNtNtC9dstu_core6hazmat9kalyna_kwNtB5_15Kalyna128_128Kw16wrap_with_cipher";
        assert!(!in_carry_scope(&named(kw)));
    }

    #[test]
    fn mul_calls_find_multi3_and_muldi3() {
        let fns = parse(RISCV, Arch::Riscv32).unwrap();
        assert_eq!(mul_calls(&fns[0]), 1);
        assert_eq!(mul_calls(&fns[1]), 1);
        assert_eq!(mul_calls(&fns[2]), 0);
    }

    const FP_ADD: &str =
        "_RNvMNtNtNtCs8uJ8nHuXZ6v_9dstu_core6hazmat8dstu90415fp256NtB2_12FieldElement3add";
    const POINT_ADD: &str = "_RNvXs_NtNtNtCs8uJ8nHuXZ6v_9dstu_core6hazmat8dstu41458curve163NtB4_\
        5PointNtNtNtCs57AslucmIUK_4core3ops5arith3Add3add";
    const PROJ_ADD: &str =
        "_RNvMs_NtNtNtCs8uJ8nHuXZ6v_9dstu_core6hazmat8dstu90418curve256NtB4_15ProjectivePoint3add";

    #[test]
    fn symbol_spec_matches_ordered_length_prefixed_idents() {
        assert!(symbol_matches(FP_ADD, "fp256::FieldElement::add"));
        assert!(!symbol_matches(FP_ADD, "fp512::FieldElement::add"));
        assert!(!symbol_matches(FP_ADD, "FieldElement::fp256::add"));
        assert!(symbol_matches(POINT_ADD, "curve163::Point::Add::add"));
        assert!(!symbol_matches(PROJ_ADD, "curve256::Point::add"));
        assert!(symbol_matches(PROJ_ADD, "curve256::ProjectivePoint::add"));
    }

    const MIX_8: &str = "_RINvNtNtCs8jbLg10kD8W_9dstu_core6hazmat6kupyna15sub_shift_mix_nKj8_EB6_";
    const MIX_16: &str =
        "_RINvNtNtCs8jbLg10kD8W_9dstu_core6hazmat6kupyna15sub_shift_mix_nKj10_EB6_";

    #[test]
    fn symbol_spec_names_one_generic_instantiation() {
        assert!(symbol_matches(MIX_8, "kupyna::sub_shift_mix_n<Kj8_>"));
        assert!(!symbol_matches(MIX_16, "kupyna::sub_shift_mix_n<Kj8_>"));
        assert!(symbol_matches(MIX_16, "kupyna::sub_shift_mix_n<Kj10_>"));
        assert!(!symbol_matches(MIX_8, "kupyna::sub_shift_mix_n"));
        assert!(!symbol_matches(MIX_8, "kupyna::sub_shift_mix_n<Kj8>"));
        assert!(!symbol_matches(FP_ADD, "fp256::FieldElement::add<Kj8_>"));
        assert!(!symbol_matches(
            "_RINvNtC9dstu_core6kupyna15sub_shift_mix_nKj8_EB6_x",
            "kupyna::sub_shift_mix_n<Kj8_>"
        ));
    }

    #[test]
    fn small_tables_checks_the_default_rows_and_its_own() {
        // The curve and field code is compiled in both profiles, and the feature changes its
        // inlining context (`verify_combine`), so its rows apply to both; the `gf_mul` rows only
        // to the build where `gf_mul` is production code.
        let asm = "\t.type\tf,@function\nf:\n\tret\n.Lfunc_end0:\n";
        let small = check_cell(asm, X86_64, Arch::X86_64, "3", Profile::SmallTables);
        assert!(small.iter().any(|f| f.contains("fp256")), "{small:?}");
        assert!(small
            .iter()
            .any(|f| f.contains("gf2m163::FieldElement::multiply")));
        assert!(small.iter().any(|f| f.contains("apply_matrix_via_gf_mul")));
        let default = check_cell(asm, X86_64, Arch::X86_64, "3", Profile::Default);
        assert!(default.iter().all(|f| !f.contains("gf_mul")), "{default:?}");
        assert!(default.iter().any(|f| f.contains("fp256")));
    }

    #[test]
    fn std_checks_the_hardware_multiply_and_replaces_only_its_dispatcher() {
        let symbol = "_RNvMs0_NtC7gf2m16312FieldElement8multiply";
        let jumps = "\tje\t.LBB0_1\n".repeat(4);
        let asm = format!("\t.type\t{symbol},@function\n{symbol}:\n{jumps}\tretq\n.Lfunc_end0:\n");
        let about = |profile, spec: &str| -> Vec<String> {
            check_cell(&asm, X86_64, Arch::X86_64, "3", profile)
                .into_iter()
                .filter(|f| f.contains(spec))
                .collect()
        };
        let multiply = "gf2m163::FieldElement::multiply";
        assert!(about(Profile::Std, multiply).is_empty());
        assert_eq!(about(Profile::Default, multiply).len(), 1);
        assert_eq!(about(Profile::Std, "gf2m163::poly_mul_wide_hw").len(), 1);
        assert!(about(Profile::Default, "poly_mul_wide_hw").is_empty());
        assert_eq!(
            about(Profile::Std, "curve163::Point::scalar_multiply").len(),
            1
        );
        assert_eq!(about(Profile::Std, "fp256::FieldElement::invert").len(), 1);
    }

    #[test]
    fn std_cells_build_for_a_target_that_has_std() {
        let std_targets: Vec<&str> = all_cells()
            .into_iter()
            .filter(|c| c.3 == Profile::Std)
            .map(|c| c.3.build_target(c.0))
            .collect();
        assert_eq!(std_targets, [X86_64, AARCH64_STD]);
        assert_eq!(Profile::Default.build_target(AARCH64), AARCH64);
    }

    #[test]
    fn symbol_spec_needs_the_last_ident_at_the_end() {
        assert!(!symbol_matches(FP_ADD, "fp256::FieldElement"));
        assert!(!symbol_matches(PROJ_ADD, "curve256::ProjectivePoint::ad"));
    }

    #[test]
    fn symbol_spec_does_not_match_a_longer_module_name() {
        let name = "_RNvNtNtC9dstu_core6hazmat9scalar2578multiply";
        assert!(!symbol_matches(name, "scalar::multiply"));
        assert!(symbol_matches(name, "scalar257::multiply"));
    }

    #[test]
    fn find_one_rejects_a_missing_or_ambiguous_symbol() {
        // A length prefix can end inside another number (`16scalarxxxxxxxxxx` holds `6scalar`),
        // so a spec can match a wrong symbol; exactly-once turns that into an error.
        let asm = "\t.type\t_RNv6scalar8multiply,@function\n_RNv6scalar8multiply:\n\tret\n\
            .Lfunc_end0:\n\t.type\t_RNv16scalarxxxxxxxxxx8multiply,@function\n\
            _RNv16scalarxxxxxxxxxx8multiply:\n\tret\n.Lfunc_end1:\n";
        let fns = parse(asm, Arch::Riscv32).unwrap();
        assert!(find_one(&fns, "scalar::multiply")
            .unwrap_err()
            .contains("2 symbols"));
        assert!(find_one(&fns, "scalar::add")
            .unwrap_err()
            .contains("no symbol"));
        assert_eq!(
            find_one(&fns[..1], "scalar::multiply").unwrap().name,
            fns[0].name
        );
    }

    #[test]
    fn exact_jumps_row_fails_on_any_other_count() {
        let asm = "	.type	_RNvMNtC7gf2m16312FieldElement8multiply,@function
            _RNvMNtC7gf2m16312FieldElement8multiply:
            .LBB0_1:
	beq	a1, a2, .LBB0_1
	bnez	a3, .LBB0_1
	ret
.Lfunc_end0:
";
        let fns = parse(asm, Arch::Riscv32).unwrap();
        let spec = "gf2m163::FieldElement::multiply";
        assert_eq!(exact_jumps_failure(Arch::Riscv32, &fns, spec, 2), None);
        assert!(exact_jumps_failure(Arch::Riscv32, &fns, spec, 1)
            .unwrap()
            .contains("2 jumps, expected 1"));
        assert!(exact_jumps_failure(Arch::Riscv32, &fns, spec, 3)
            .unwrap()
            .contains("2 jumps, expected 3"));
        assert!(
            exact_jumps_failure(Arch::Riscv32, &fns, "gf2m257::FieldElement::multiply", 2)
                .unwrap()
                .contains("no symbol")
        );
    }
}
