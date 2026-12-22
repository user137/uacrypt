# Test catalogue

What the tests check, starting from the known types of weakness and not from the code (T-344). Two
parts: the weakness map (which test fails if a weakness of this type gets in) and the suites (what
goes in, what comes out, who says the answer is right).

**A test counts only if a named break turns it red** (D-283). A new test enters the map after someone
broke the code it guards, or ran it against the code before the fix, and saw it fail. Tests older
than that rule were checked by reading, and only part of them by a break (T-344). A test that only
shows that good input works proves nothing in the map.

**An oracle's agreement covers the compared inputs, no more.** Every published example passed while
the counter of three modes was wrong (D-282). For each formula of a standard, look for the internal
state where a wrong reading would differ, and compute the expected value from the formula.

`cargo xtask docs-check` fails when a test named here does not exist. References are
`area/file::test`: `core` = `crates/dstu-core/tests`, `src` = `crates/dstu-core/src`, `cli` =
`crates/uacrypt/tests`, `clisrc` = `crates/uacrypt/src`, `capi` = `crates/dstu-core-capi/tests`,
`py`, `node`, `go`, `java`, `net`, `ruby`, `php` = the tests of that binding. `api::name` is a case of
`crates/dstu-core/tests/vectors/api/behavior.json`, which all eight bindings run.

## Weakness map

Sources of the list: the advisories for cryptographic libraries and their bindings in OSV (304 read),
the bug types and flags of Wycheproof, OWASP ASVS 5.0 chapter V11, and the CWE software view (699).
A hole in the map that could be a vulnerability is not listed here; it is handled as
[SECURITY.md](SECURITY.md) "Reporting vulnerabilities" says.

### Cryptographic checks

| Weakness | CWE, Wycheproof | Tests |
|---|---|---|
| A forged signature is accepted | 347; ModifiedSignature, WrongMessage | `core/crypto_sign257.rs::tampered_signature_is_rejected`, `core/crypto_sign431.rs::wrong_verifying_key_is_rejected`, `api::sign257: a flipped signature verifies false` |
| Forgery through a weak public key (small order, infinity, off the curve) | 184, 347, 354; NotOnCurve, NotInSubgroup, SmallOrderPublicKey | `core/dstu4145_m431.rs::verify_rejects_small_subgroup_and_off_curve_keys`, `core/dstu4145_signature.rs::order_two_public_key_forgery_is_rejected`, `core/dstu4145_signature257.rs::signature257_verify_rejects_order_2n_public_key`, `cli/smoke_off_curve_attack.rs::verify_rejects_order_two_public_key_m431` |
| Signature halves out of range, or a second valid form | 347; RangeCheck, SignatureMalleability | `core/crypto_sign257.rs::verify_rejects_s_plus_the_group_order`, `core/dstu4145_m431.rs::verify_rejects_out_of_range_signature_halves` |
| A message the standard excludes is signed or accepted (empty) | 20, 573 | `cli/smoke_stdio.rs::an_empty_message_is_neither_signed_nor_verified`, `capi/ffi_tests.rs::signing_refuses_an_empty_message_null_and_overlap` |
| Two encodings of one key | 347, 436; NonCanonicalPublic | `core/crypto_sign257.rs::t299_non_canonical_verifying_key_is_rejected`, `core/dstu4145_curve.rs::t299_non_canonical_coordinate_is_not_on_curve` |
| Signing nonce reused or biased | 323, 330, 338, 1023; SmallRandS | `core/crypto_sign.rs::nonce_is_derived_from_the_key_and_the_message`, `core/crypto_sign431.rs::sign_is_deterministic` |
| A zero `r` or `s` leaves the signer | 682; EdgeCaseSignature | `core/dstu4145_signature.rs::sign_rejects_when_r_would_be_zero`, `core/dstu4145_signature.rs::sign_rejects_when_s_would_be_zero` |
| Invalid-curve or small-subgroup point in encryption | 354, 1240; InvalidCurveAttack, LowOrderPublic, Twist | `core/dstu9041_curve.rs::point_from_x_rejects_a_point_outside_the_prime_order_subgroup`, `core/dstu9041_encryption.rs::a_degenerate_r_is_rejected_even_when_t_is_genuine`, `core/dstu9041_encryption.rs::negated_r_is_rejected_under_an_even_private_key`, `cli/smoke_crypto_box_attack.rs::box_open_rejects_r_equals_p_minus_one_order_two_point` |
| Degenerate recipient key gives a known shared secret | 1240; ZeroSharedSecret | `core/crypto_box.rs::public_key_rejects_degenerate_x_values`, `core/dstu9041_encryption.rs::t307_degenerate_recipient_point_is_rejected` |
| Tampered ciphertext, tag, nonce or AAD opens | 345, 354; ModifiedCiphertext, ModifiedTag, ModifiedIv, WrongAad | `core/crypto_secretbox.rs::tampered_nonce_is_rejected`, `core/kalyna_ccm.rs::tampered_aad_is_rejected`, `core/kalyna_gcm.rs::tampered_tag_is_rejected`, `core/crypto_box.rs::a_flipped_byte_in_any_region_is_rejected`, `api::secretbox: open fails closed, first byte flipped` |
| Truncated or oversized tag is accepted | 354, 130, 697; InsecureTagSize, InvalidTagSize | `core/crypto_secretstream.rs::truncated_8_byte_auth_tag_prefix_is_rejected`, `core/kalyna_gcm.rs::tag_length_out_of_range_is_rejected`, `cli/smoke_strict_parser.rs::wrong_length_tag_is_a_rejection_not_a_file_problem` |
| Message length not authenticated: padding appended to the ciphertext | 354; AppendedByteCiphertext, ModifiedPadding | `core/kalyna_gcm.rs::ciphertext_and_its_padded_extension_have_different_tags`, `core/crypto_secretstream.rs::appended_gcm_padding_never_verifies`, `cli/smoke_secretstream_attack.rs::final_record_extended_with_gcm_padding_is_verify_failure` |
| Unverified plaintext leaves a failed `open` | 200, 354 | `core/failed_open_releases_nothing.rs::secretstream_pull`, `core/failed_open_releases_nothing.rs::kw_leaves_the_output_as_it_was`, `cli/smoke_overwrite.rs::a_failed_command_leaves_no_output_placeholder_or_temp_file` |
| State moves after a rejected chunk | 354, 440, 670; RetryAfterFailedOpen | `core/crypto_secretstream.rs::a_rejected_chunk_leaves_the_pull_state_as_it_was`, `core/crypto_secretstream_file.rs::a_failed_decryptor_stays_failed` |
| Records dropped, reordered, replayed, spliced, or the stream cut | 345, 924; ChunkReordering, ReplayedCiphertext, Truncation | `core/crypto_secretstream.rs::swapped_chunks_are_rejected`, `core/crypto_secretstream.rs::spliced_chunk_from_a_different_stream_is_rejected`, `core/crypto_secretstream_file.rs::any_cut_is_truncated`, `core/crypto_box.rs::reordered_records_are_rejected` |
| Data after the end is ignored | 130; TrailingData | `core/crypto_secretstream_file.rs::trailing_data_never_releases_the_final_plaintext`, `core/crypto_box.rs::trailing_garbage_after_valid_ciphertext_is_rejected`, `go/secretstream_test.go::TestSecretstreamTrailingDataNeverYieldsTheFinalChunk` |
| Block counter wraps the wrong way | 190, 682; CounterCarry, CounterWrap | `core/kalyna_counter_wrap.rs::ctr`, `core/kalyna_counter_wrap.rs::gcm`, `core/kalyna_counter_wrap.rs::ccm`, `src/hazmat/strumok.rs::mid_word_carry_crosses_bulk_boundary_within_one_call` |
| Padding or a length field wrong at a length no example has | 190, 682 | `src/hazmat/kupyna.rs::digest_of_every_length_follows_the_padding_formula`, `src/hazmat/kupyna.rs::message_length_does_not_stop_at_64_bits`, `src/hazmat/kupyna_kmac.rs::mac_of_every_length_is_the_hash_of_the_three_parts` |
| Padding checked by bytes where the standard counts bits; an algorithm identifier ignored | 354, 1287 | `core/dstu9041_message.rs::every_bit_above_the_message_length_must_be_zero`, `core/dstu9041_encryption.rs::an_unknown_hash_identifier_is_rejected` (the same in the `_384` and `_512` files) |
| Message counter wraps and a nonce repeats | 323, 190; CounterOverflow, CounterWrapRekey | `src/crypto_secretstream.rs::push_and_pull_refuse_to_wrap_the_chunk_counter` |
| Rekey does nothing | 325 | `src/crypto_secretstream.rs::a_rekey_chunk_replaces_the_subkey_on_both_sides` |
| Nonce or salt repeats between calls | 323, 330 | `core/crypto_secretbox.rs::two_calls_use_different_nonces`, `core/crypto_box.rs::two_calls_use_different_ephemeral_material`, `core/crypto_pwhash_passphrase_file.rs::each_seal_draws_a_fresh_salt` |
| Random buffer only partly filled, or a constant | 330, 331, 332, 338 | `core/randombytes.rs::every_byte_of_the_buffer_is_filled`, `core/randombytes.rs::two_calls_produce_different_output` |
| Generated keys miss part of the range | 331, 334 | `core/crypto_sign257.rs::generate_covers_the_full_range_below_n`, `core/crypto_sign431.rs::generate_covers_the_full_range_below_n` |
| A failed check tells which check failed | 203, 209; InvalidPadding | `core/crypto_box.rs::kem_failure_and_secretstream_failure_are_indistinguishable`, `core/kalyna_kw_p.rs::malformed_padding_is_one_integrity_error` |
| Key and context not bound into the derived key | 325, 345; RawEncInKemContext | `src/crypto_box.rs::stream_key_binds_kem_ciphertext_recipient_and_seed`, `src/crypto_box.rs::stream_key_separates_the_format_versions` |
| A key of one kind used as another | 1391, 843; WrongPrimitive, WrongCurve | `core/key_line.rs::decode_refuses_every_shared_rejection_with_its_reason`, `capi/ffi_key_line.rs::every_shared_rejection_has_its_status`, `api::key_line: a valid line of another kind of the same length is refused`, `cli/smoke_typed_keys.rs::every_command_rejects_every_other_key_kind_by_name`, `cli/smoke_key_confusion.rs::same_length_keys_of_another_kind_are_rejected_by_name`, `core/crypto_box.rs::a_blob_for_the_other_curve_is_rejected` |
| Downgrade to an old or weaker format | 757, 327, 328; OldVersion | `core/crypto_box.rs::legacy_v2_fixtures_are_unsupported_version`, `core/crypto_secretbox.rs::unknown_version_byte_is_rejected_with_its_own_error`, `cli/smoke_weak_curve_warning.rs::every_m163_command_warns_once_and_m257_never_does` |
| Weak password hashing, or a wrong password accepted | 916, 326 | `src/crypto_pwhash.rs::argon2_dependency_matches_rfc9106_argon2id_vector`, `src/crypto_pwhash.rs::sensitive_preset_has_libsodiums_sensitive_params`, `core/crypto_pwhash.rs::verify_password_matches_shared_accept_reject_vectors` |

### Arithmetic, memory and state

| Weakness | CWE, Wycheproof | Tests |
|---|---|---|
| Wrong field or scalar arithmetic at the edges | 682, 190, 191, 193, 665; AddSubChain, FieldBoundary, ModularInverse | `src/hazmat/limb.rs::adc_and_sbb_match_u128_on_the_edge_grid`, `src/hazmat/dstu9041/fp256.rs::reduce_wide_is_always_fully_reduced`, `src/hazmat/dstu4145/gf2m431.rs::reduce_matches_naive_at_boundaries`, `core/dstu4145_curve.rs::scalar_multiply_at_order_boundary_matches_bouncy_castle` |
| The hardware path and the software path differ | 682, 1310 | `src/hazmat/gf2m_wide.rs::clmul_poly_mul_wide_matches_software_reference`, `src/hazmat/dstu4145/gf2m163.rs::poly_mul_wide_hw_matches_software_reference` |
| A bit length overflows | 190, 131 | `src/hazmat/mod.rs::checked_bit_len_refuses_lengths_whose_bit_count_overflows` |
| Endless loop or panic on a zero or degenerate value | 835, 834, 369, 248; ZeroInverse | `core/dstu9041_field.rs::invert_of_zero_is_zero_and_does_not_panic`, `core/dstu4145_curve.rs::verify_combine_handles_mid_loop_infinity`, `core/crypto_sign.rs::from_bytes_rejects_zero_scalar` |
| Out-of-bounds read or write, use after free | 119, 121, 122, 125, 126, 129, 787, 416 | `capi/ffi_overlap.rs::overlapping_codec_feed_is_refused`, `capi/ffi_secretstream_file.rs::undersized_buffers_and_wrong_lengths_are_rejected_before_any_work`, `core/randombytes.rs::does_not_touch_bytes_outside_the_given_buffer`. Safe Rust elsewhere; `cargo miri test` and the ASan job of `rust.yml` cover the rest |
| Null pointer at the C boundary | 476 | `capi/ffi_tests.rs::null_handles_are_rejected_or_return_safe_defaults`, `capi/ffi_passphrase_file.rs::null_pointers_are_refused`, `capi/ffi_overlap.rs::refused_signing_is_reported`, `capi/ffi_refused_calls.rs::key_exporters_write_the_key_or_report_null` |
| An impossible size aborts the host process | 248, 755, 770 | `py/test_randombytes.py::test_an_impossible_size_is_a_value_error`, `ruby/randombytes_spec.rb::refuses a size no buffer can have with an ordinary error`, `php/RandombytesTest.php::testRefusesASizeNoBufferCanHave` |
| A number is rounded or cut on the way in | 681, 195, 197, 704, 1287 | `api::pwhash: strength 256 is an argument error, not a wrapped preset`, `py/test_secretstream.py::test_a_number_out_of_range_is_an_argument_error`, `ruby/secretstream_spec.rb::refuses a tag that is not a whole number in range as an argument error`, `php/SecretstreamTest.php::testMisuseIsAValueError`, `java/SecretStreamTest.java::aTagOutsideAByteIsRefused`, `node/kdf.test.js::a subkeyId that is not a whole safe number is refused, not rounded to another id`, `node/pwhash.test.js::a strength that is not a whole number is refused, not taken as the weakest preset`, `node/secretstream.test.js::a tag that is not a whole byte is refused, not taken as MESSAGE`, `node/randombytes.test.js::a size that is not a whole number in range is refused, not wrapped or rounded`, `go/randombytes_test.go::TestRandomBytesNegativeLengthIsRejected` |
| Use after close, dispose or finalize | 672, 416 | `go/closed_handle_test.go::TestEveryUseOfAClosedHandleIsRefused`, `net/DisposedHandleTests.cs::TheReflectionFindsTheHandles`, `api::generichash: a finalized kupyna256 hasher refuses update`, `py/test_secretstream.py::test_write_after_close_is_rejected` |
| An error path finishes the stream as if it were complete | 754, 703 | `py/test_secretstream.py::test_exception_mid_write_leaves_stream_unfinalized`, `go/secretstream_test.go::TestSecretstreamNotCallingCompleteLeavesStreamUnfinalized` |
| Race on a shared key | 362 | `py/test_thread_safety.py::test_concurrent_sign_on_shared_key_is_safe`, `go/thread_safety_test.go::TestConcurrentVerifyOnSharedKeyIsSafe`, `net/ThreadSafetyTests.cs::ConcurrentVerifyOnSharedKeyIsSafe` |
| Garbage collector frees native memory in use | 416 | `net/GcStressTests.cs::SecretstreamPushPullSurvivesForcedGcBetweenEveryCall` |
| Memory leak | 401, 772 | `py/test_memory_leak.py::test_secretstream_and_box_loop_does_not_leak`, `net/MemoryLeakTests.cs::LeakControlIsDetected`, `go/memory_leak_test.go::TestSecretstreamAndBoxLoopDoesNotLeak`, `go/memory_leak_test.go::TestEveryHandleTypeIsFreedByClose`, `net/MemoryLeakTests.cs::EveryHandleTypeIsFreedByDispose` |
| Deep recursion | 674 | By type: no function of the core or `uacrypt` calls itself; the file formats are flat |

### Secrets

| Weakness | CWE | Tests |
|---|---|---|
| Timing depends on a secret | 208, 385, 1240 | Tool: `cargo xtask asm-check` counts the jumps of the listed functions on 4 targets, `subtle` compares tags. Software discipline only, no side-channel claim |
| A secret stays in memory after use | 226, 244, 316 | `core/wipe_on_drop.rs::every_key_type_is_wiped_on_drop`, `core/wipe_on_drop.rs::every_cipher_and_hash_state_is_wiped_on_drop`, `core/secret_wiping.rs::zeroize_clears_scalars`, `capi/zeroize_on_free.rs::stream_states_are_wiped`, `capi/zeroize_on_free.rs::negative_control_a_plain_box_keeps_its_secret` |
| A secret is printed | 532, 209, 497 | `core/key_line.rs::nothing_printed_holds_the_key`, `core/debug_redaction.rs::secret_carrying_types_do_not_print_their_value`, `core/debug_redaction.rs::dstu9041_messages_do_not_print_their_plaintext`, `cli/smoke_no_secret_in_stderr.rs::box_open_wrong_key_does_not_leak_key`, `cli/smoke_passphrase.rs::passphrase_never_appears_in_output` |
| Secret file readable by others | 732, 276 | `cli/smoke_overwrite.rs::every_output_is_owner_only_even_when_force_replaces_a_0644_file`, `cli/smoke_overwrite.rs::outputs_are_owner_only_on_windows`, `cli/smoke_typed_keys.rs::key_import_writes_a_secret_key_with_mode_0600` |

### Files, input and packages

| Weakness | CWE | Tests |
|---|---|---|
| A declared length drives an allocation or a read | 770, 789, 1284, 400 | `core/crypto_secretstream_file.rs::t224_declared_lengths_at_the_32_bit_boundaries`, `cli/smoke_secretstream_attack.rs::oversized_chunk_length_field_is_rejected_before_reading_that_much`, `cli/smoke_hash.rs::the_check_file_read_is_bounded`, `cli/smoke_streaming_boundedness.rs::verify_reads_a_bounded_prefix_of_sig` |
| Attacker-chosen hashing cost | 400, 770 | `core/crypto_pwhash_passphrase_file.rs::a_refused_header_or_passphrase_costs_no_argon2_run`, `cli/smoke_passphrase.rs::unsupported_parameters_are_refused_before_any_argon2_work`, `src/crypto_pwhash.rs::verify_context_accepts_exactly_up_to_each_bound`, `capi/ffi_passphrase_file.rs::derive_key_refuses_bad_arguments_before_argon2` |
| Memory grows with the file | 400 | `cli/smoke_streaming_boundedness.rs::encrypt_and_decrypt_stay_memory_bounded_on_a_large_file`, `cli/smoke_streaming_boundedness.rs::box_seal_benchmark_is_not_memory_bounded_control_case` |
| Malformed text: encodings, control characters, line ends | 20, 176, 150 | `core/key_line.rs::any_changed_byte_is_refused`, `cli/smoke_hash.rs::a_path_with_a_control_character_is_refused`, `cli/smoke_hash.rs::a_utf16_check_file_is_named_and_a_utf8_bom_is_accepted`, `cli/smoke_typed_keys.rs::malformed_key_files_are_refused_with_a_specific_message`, `cli/smoke_strict_parser.rs::a_non_unicode_argument_is_a_usage_error_not_a_panic` |
| Output replaces a file it should not, link following | 59, 73, 367 | `cli/smoke_overwrite.rs::a_symlink_output_is_refused_and_force_replaces_the_link_not_its_target`, `cli/smoke_overwrite.rs::an_existing_output_is_refused_without_force_and_left_untouched`, `cli/smoke_key_output_guard.rs::no_command_replaces_a_key_file_of_any_kind_even_with_force` |
| A check list reaches files outside its purpose | 22, 918 | `cli/smoke_hash.rs::check_refuses_entries_that_are_not_local_regular_files` |
| Partial output is left after a failure or Ctrl-C | 459, 377 | `cli/smoke_interrupt.rs::an_interrupted_decrypt_leaves_no_temp_file_and_no_placeholder`, `cli/smoke_stdio.rs::a_full_stdout_is_an_io_error_and_says_incomplete`, `clisrc/lib.rs::output_flush_failure_at_finish_leaves_no_output` |
| A failure is reported as success | 252, 391, 392 | `cli/smoke_hash.rs::check_names_every_changed_or_missing_file_and_exits_1`, `cli/smoke_strict_parser.rs::tampered_ciphertext_exits_1`, `src/selftest.rs::every_check_reports_a_wrong_vector_under_its_own_name` |
| Ambiguous arguments | 88, 694 | `cli/smoke_strict_parser.rs::repeated_flag_is_a_usage_error_and_writes_nothing`, `cli/smoke_overwrite.rs::two_outputs_naming_one_file_is_a_usage_error_even_with_force` |
| A native library is loaded from the current directory or `PATH`, or its load error is hidden | 426, 427, 755 | `net/NativeLibraryPathTests.cs::OnlyTheApplicationAndSystemDirectoriesAreSearched`, `ruby/loader_spec.rb::reports a real load failure of the per-minor extension instead of masking it` |
| A vulnerable dependency or a tampered release | 1395, 494 | Tool: `cargo audit` and `cargo deny` in `rust.yml`; checksums, signature, provenance and SBOM in `release.yml` |

### Not applicable

No code of this kind exists here: certificates and TLS (155, 281, 295, 297, 471), plugins started by name (25), web, SQL, XML, LDAP and template
injection (79, 89, 90, 91, 601, 611, 915, 1321, 1333), authentication and authorization of users (285,
287, 303, 862, 863), deserialization into objects (470, 502), RSA, ASN.1 and JSON Web formats, primality
testing.

## Suites

"Expected value from" is what makes the answer independent of our code. Suites that have only the
code itself there find crashes and broken rejections, never a wrong reading of a standard.

| Suite | What it checks | In | Out | Expected value from |
|---|---|---|---|---|
| examples, one suite per binding | every example program; the files of `keys_and_files` | a generated report, a key file that is already there | exit status; the real `uacrypt` decrypts and verifies the files; the old key stays | the `uacrypt` binary |
| `core` vector tests | each primitive and mode | `tests/vectors/<algorithm>/*.json` | exact bytes | the standard's annex examples; Bouncy Castle or UAPKI where marked ([ORACLES.md](ORACLES.md)) |
| `core/kalyna_counter_wrap.rs` | the counter at its wrap | a chosen `s0` | keystream bytes | the formula of the clause |
| `src` formula tests (Kupyna, KMAC) | padding and length fields | every length 0-300 bytes, a length above 2^64 bits | equality | the formula of the clause, written in the test |
| `core/crypto_*.rs` | the high-level API | random keys, tampered blobs | the exact error, or the message back | rejection properties, golden files of older versions |
| `src` unit tests | internals: tables, limbs, reduction | edge grids, `proptest` | equality | a slow reference written from the definition |
| Kani (`cargo xtask kani`) | reduction and carry | every input of the type | proof | the arithmetic definition |
| Miri (`cargo xtask miri`) | undefined behaviour | the core and capi tests | no report | the Rust memory model |
| `cargo fuzz`, 30 targets | parsers, `open`, `verify` | mutated bytes | no crash, no accepted forgery | the negative property |
| `asm-check` | jumps on secrets | emitted assembly, 4 targets | jump counts | counts read by hand |
| `tests/oracle-harness` | the vectors themselves | the same JSON | equality | Bouncy Castle (Java, .NET), UAPKI, the reference code |
| `cli/smoke_*.rs` | the built binary | files, flags, stdin | exit code, exact message, no leftovers | [CLI.md](CLI.md), the stream file description |
| `cli/smoke_streaming_boundedness.rs` | peak memory | a large file | memory below a limit | a control case that must exceed it |
| `capi/*.rs` and the C harness | the C ABI | handles, null, overlaps | `DstuStatus` | the core's own results |
| `api` spec, 8 bindings | same names, same outcome | `operations.json`, `behavior.json` | value or error category | [api-spec.md](api-spec.md) |
| binding interop tests | the file format across languages | files made by `uacrypt` and by the binding | the plaintext back | the other implementation |
| binding leak, GC and thread tests | memory and handles | loops, forced collections, threads | stable memory, right results | a control that leaks on purpose (.NET) |
| QEMU smoke test | Kalyna and Kupyna on Cortex-M | annex vectors | exact bytes | the standard's annex examples |

## Adding a test

1. Find the row of the weakness; add one if the type is new.
2. Break the code the way the row says and see the test fail. Put the code back.
3. Assert the exact error and that nothing was written, not only that something failed.
4. Name the test here if it is the one that fails first.
