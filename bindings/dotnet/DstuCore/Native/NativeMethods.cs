using System.Runtime.InteropServices;

namespace DstuCore.Native;

/// <summary>
/// Raw P/Invoke surface over <c>crates/dstu-core-capi</c>'s <c>dstu_core.h</c> (T-158). Internal -
/// nothing outside <c>DstuCore</c> itself calls these directly; every wrapper class in the parent
/// namespace exposes the idiomatic .NET shape instead (cross-language style guide principle 4/7).
///
/// Uses <see cref="LibraryImportAttribute"/> (source-generated interop), not classic
/// <c>DllImport</c>, specifically because its marshaller requires an explicit
/// <c>[MarshalAs(UnmanagedType.U1)]</c> on every non-blittable <see cref="bool"/> return - the
/// default P/Invoke marshalling for <see cref="bool"/> is the 4-byte Win32 <c>BOOL</c>, while
/// Rust's <c>extern "C" fn() -> bool</c> is a single byte; getting this wrong on
/// <c>dstu_verify</c>/<c>dstu_verify_digest</c> would silently corrupt a signature-verification
/// result rather than fail a test (the .NET analogue of D-151's ARM <c>c_char</c>/<c>i8</c>
/// finding). <c>LibraryImport</c> makes omitting the marshalling attribute a compile error instead
/// of a silent wrong default.
///
/// <c>size_t</c> parameters/out-params are <see cref="nuint"/>, never <see cref="int"/>/
/// <see cref="uint"/> - the header is built with <c>usize_is_size_t = true</c>, so a 32-bit type
/// here would leave the upper half of a 64-bit slot undefined on any 64-bit target.
/// </summary>
internal static partial class NativeMethods
{
    private const string LibName = "dstu_core_capi";

    // ---- crypto_auth ----

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_auth_key_generate(out AuthKeyHandle handle);

    [LibraryImport(LibName)]
    internal static partial AuthKeyHandle dstu_auth_key_from_bytes(byte[] key);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_auth_key_bytes(AuthKeyHandle key, byte[] outBytes);

    [LibraryImport(LibName)]
    internal static partial void dstu_auth_key_free(IntPtr key);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_auth(AuthKeyHandle key, byte[]? message, nuint messageLen, byte[] tagOut);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_auth_verify(AuthKeyHandle key, byte[]? message, nuint messageLen, byte[] tag);

    // ---- crypto_box ----

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_box_secretkey_generate(out BoxSecretKeyHandle handle);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_box_secretkey_from_bytes(byte[] bytes, out BoxSecretKeyHandle handle);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_box_secretkey_bytes(BoxSecretKeyHandle key, byte[] outBytes);

    [LibraryImport(LibName)]
    internal static partial BoxPublicKeyHandle dstu_box_secretkey_public_key(BoxSecretKeyHandle key);

    [LibraryImport(LibName)]
    internal static partial void dstu_box_secretkey_free(IntPtr key);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_box_publickey_from_bytes(byte[] bytes, out BoxPublicKeyHandle handle);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_box_publickey_bytes(BoxPublicKeyHandle key, byte[] outBytes);

    [LibraryImport(LibName)]
    internal static partial void dstu_box_publickey_free(IntPtr key);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_box_sealed_len(nuint messageLen, out nuint lenOut);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_box_seal(
        BoxPublicKeyHandle recipient,
        byte[]? message,
        nuint messageLen,
        byte[] sealedOut,
        nuint sealedOutCap,
        out nuint sealedLenOut);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_box_open(
        BoxSecretKeyHandle secret,
        byte[]? sealedIn,
        nuint sealedLen,
        byte[] plaintextOut,
        nuint plaintextOutCap,
        out nuint plaintextLenOut);

    // ---- crypto_box384 ----

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_box384_secretkey_generate(out Box384SecretKeyHandle handle);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_box384_secretkey_from_bytes(byte[] bytes, out Box384SecretKeyHandle handle);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_box384_secretkey_bytes(Box384SecretKeyHandle key, byte[] outBytes);

    [LibraryImport(LibName)]
    internal static partial Box384PublicKeyHandle dstu_box384_secretkey_public_key(Box384SecretKeyHandle key);

    [LibraryImport(LibName)]
    internal static partial void dstu_box384_secretkey_free(IntPtr key);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_box384_publickey_from_bytes(byte[] bytes, out Box384PublicKeyHandle handle);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_box384_publickey_bytes(Box384PublicKeyHandle key, byte[] outBytes);

    [LibraryImport(LibName)]
    internal static partial void dstu_box384_publickey_free(IntPtr key);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_box384_sealed_len(nuint messageLen, out nuint lenOut);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_box384_seal(
        Box384PublicKeyHandle recipient,
        byte[]? message,
        nuint messageLen,
        byte[] sealedOut,
        nuint sealedOutCap,
        out nuint sealedLenOut);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_box384_open(
        Box384SecretKeyHandle secret,
        byte[]? sealedIn,
        nuint sealedLen,
        byte[] plaintextOut,
        nuint plaintextOutCap,
        out nuint plaintextLenOut);

    // ---- crypto_box512 ----

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_box512_secretkey_generate(out Box512SecretKeyHandle handle);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_box512_secretkey_from_bytes(byte[] bytes, out Box512SecretKeyHandle handle);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_box512_secretkey_bytes(Box512SecretKeyHandle key, byte[] outBytes);

    [LibraryImport(LibName)]
    internal static partial Box512PublicKeyHandle dstu_box512_secretkey_public_key(Box512SecretKeyHandle key);

    [LibraryImport(LibName)]
    internal static partial void dstu_box512_secretkey_free(IntPtr key);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_box512_publickey_from_bytes(byte[] bytes, out Box512PublicKeyHandle handle);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_box512_publickey_bytes(Box512PublicKeyHandle key, byte[] outBytes);

    [LibraryImport(LibName)]
    internal static partial void dstu_box512_publickey_free(IntPtr key);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_box512_sealed_len(nuint messageLen, out nuint lenOut);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_box512_seal(
        Box512PublicKeyHandle recipient,
        byte[]? message,
        nuint messageLen,
        byte[] sealedOut,
        nuint sealedOutCap,
        out nuint sealedLenOut);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_box512_open(
        Box512SecretKeyHandle secret,
        byte[]? sealedIn,
        nuint sealedLen,
        byte[] plaintextOut,
        nuint plaintextOutCap,
        out nuint plaintextLenOut);

    // ---- crypto_generichash ----

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_generichash_256(byte[]? message, nuint messageLen, byte[] outBytes);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_generichash_384(byte[]? message, nuint messageLen, byte[] outBytes);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_generichash_512(byte[]? message, nuint messageLen, byte[] outBytes);

    [LibraryImport(LibName)]
    internal static partial Kupyna256HasherHandle dstu_kupyna256_hasher_new();

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_kupyna256_hasher_update(Kupyna256HasherHandle hasher, byte[]? data, nuint len);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_kupyna256_hasher_finalize(Kupyna256HasherHandle hasher, byte[] outBytes);

    [LibraryImport(LibName)]
    internal static partial void dstu_kupyna256_hasher_free(IntPtr hasher);

    [LibraryImport(LibName)]
    internal static partial Kupyna384HasherHandle dstu_kupyna384_hasher_new();

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_kupyna384_hasher_update(Kupyna384HasherHandle hasher, byte[]? data, nuint len);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_kupyna384_hasher_finalize(Kupyna384HasherHandle hasher, byte[] outBytes);

    [LibraryImport(LibName)]
    internal static partial void dstu_kupyna384_hasher_free(IntPtr hasher);

    [LibraryImport(LibName)]
    internal static partial Kupyna512HasherHandle dstu_kupyna512_hasher_new();

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_kupyna512_hasher_update(Kupyna512HasherHandle hasher, byte[]? data, nuint len);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_kupyna512_hasher_finalize(Kupyna512HasherHandle hasher, byte[] outBytes);

    [LibraryImport(LibName)]
    internal static partial void dstu_kupyna512_hasher_free(IntPtr hasher);

    // ---- crypto_kdf ----

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_kdf_master_key_generate(out KdfMasterKeyHandle handle);

    [LibraryImport(LibName)]
    internal static partial KdfMasterKeyHandle dstu_kdf_master_key_from_bytes(byte[] key);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_kdf_master_key_bytes(KdfMasterKeyHandle key, byte[] outBytes);

    [LibraryImport(LibName)]
    internal static partial void dstu_kdf_master_key_free(IntPtr key);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_kdf_derive_subkey(KdfMasterKeyHandle key, ulong subkeyId, byte[] context, byte[] outBytes);

    // ---- crypto_pwhash ----

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_pwhash_hash_password(byte[] password, nuint passwordLen, PwhashStrength strength, byte[] outBytes);

    [LibraryImport(LibName)]
    [return: MarshalAs(UnmanagedType.U1)]
    internal static partial bool dstu_pwhash_verify_password(byte[] password, nuint passwordLen, byte[] hash);

    // ---- randombytes ----

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_randombytes_buf(byte[] buf, nuint len);

    // ---- crypto_secretbox ----

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_secretbox_key_generate(out SecretboxKeyHandle handle);

    [LibraryImport(LibName)]
    internal static partial SecretboxKeyHandle dstu_secretbox_key_from_bytes(byte[] key);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_secretbox_key_bytes(SecretboxKeyHandle key, byte[] outBytes);

    [LibraryImport(LibName)]
    internal static partial void dstu_secretbox_key_free(IntPtr key);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_secretbox_seal(
        SecretboxKeyHandle key,
        byte[]? plaintext,
        nuint plaintextLen,
        byte[] sealedOut,
        nuint sealedOutCap,
        out nuint sealedLenOut);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_secretbox_open(
        SecretboxKeyHandle key,
        byte[]? sealedIn,
        nuint sealedLen,
        byte[] plaintextOut,
        nuint plaintextOutCap,
        out nuint plaintextLenOut);

    // ---- crypto_secretstream ----

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_secretstream_key_generate(out SecretstreamKeyHandle handle);

    [LibraryImport(LibName)]
    internal static partial SecretstreamKeyHandle dstu_secretstream_key_from_bytes(byte[] key);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_secretstream_key_bytes(SecretstreamKeyHandle key, byte[] outBytes);

    [LibraryImport(LibName)]
    internal static partial void dstu_secretstream_key_free(IntPtr key);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_secretstream_push_init(SecretstreamKeyHandle key, out PushStateHandle handle, byte[] headerOut);

    [LibraryImport(LibName)]
    [return: MarshalAs(UnmanagedType.U1)]
    internal static partial bool dstu_secretstream_push_is_finalized(PushStateHandle state);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_secretstream_push(
        PushStateHandle state,
        SecretStreamTag tag,
        byte[]? plaintext,
        nuint plaintextLen,
        byte[] ciphertextOut,
        nuint ciphertextOutLen,
        byte[] tagOut);

    [LibraryImport(LibName)]
    internal static partial void dstu_secretstream_push_free(IntPtr state);

    [LibraryImport(LibName)]
    internal static partial PullStateHandle dstu_secretstream_pull_init(SecretstreamKeyHandle key, byte[] header);

    [LibraryImport(LibName)]
    [return: MarshalAs(UnmanagedType.U1)]
    internal static partial bool dstu_secretstream_pull_is_finalized(PullStateHandle state);

    // ---- crypto_secretstream stream-file codec (T-284) ----

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_secretstream_file_encryptor_new(
        SecretstreamKeyHandle key, byte[] prefixOut, out FileEncryptorHandle handle);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_secretstream_file_encryptor_seal_chunk(
        FileEncryptorHandle enc, ReadOnlySpan<byte> chunk, nuint chunkLen, byte[] recordOut, nuint recordOutCap);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_secretstream_file_encryptor_seal_final(
        FileEncryptorHandle enc,
        ReadOnlySpan<byte> last,
        nuint lastLen,
        byte[] recordOut,
        nuint recordOutCap,
        out nuint recordLen);

    [LibraryImport(LibName)]
    internal static partial void dstu_secretstream_file_encryptor_free(IntPtr enc);

    [LibraryImport(LibName)]
    internal static partial FileDecryptorHandle dstu_secretstream_file_decryptor_new(SecretstreamKeyHandle key);

    [LibraryImport(LibName)]
    internal static partial nuint dstu_secretstream_file_decryptor_next_len(FileDecryptorHandle dec);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_secretstream_file_decryptor_feed(
        FileDecryptorHandle dec,
        byte[] input,
        nuint inputLen,
        byte[] plaintextOut,
        nuint plaintextOutCap,
        out nuint plaintextLen);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_secretstream_file_decryptor_finish(
        FileDecryptorHandle dec, byte[] plaintextOut, nuint plaintextOutCap, out nuint plaintextLen);

    [LibraryImport(LibName)]
    internal static partial IntPtr dstu_secretstream_file_decryptor_last_error(FileDecryptorHandle dec);

    // ---- streaming crypto_box/crypto_box384/crypto_box512 and passphrase files (T-265/T-269/T-297) ----
    // Each prefix buffer is exactly the matching DstuConstants length; the C side reads or writes
    // that many bytes.

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_box_seal_stream(
        BoxPublicKeyHandle recipient, byte[] prefixOut, out FileEncryptorHandle handle);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_box_open_stream(
        BoxSecretKeyHandle secret, byte[] prefix, out FileDecryptorHandle handle);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_box512_seal_stream(
        Box512PublicKeyHandle recipient, byte[] prefixOut, out FileEncryptorHandle handle);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_box512_open_stream(
        Box512SecretKeyHandle secret, byte[] prefix, out FileDecryptorHandle handle);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_box384_seal_stream(
        Box384PublicKeyHandle recipient, byte[] prefixOut, out FileEncryptorHandle handle);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_box384_open_stream(
        Box384SecretKeyHandle secret, byte[] prefix, out FileDecryptorHandle handle);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_passphrase_file_seal_stream(
        byte[] passphrase, nuint passphraseLen, byte[] prefixOut, out FileEncryptorHandle handle);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_passphrase_file_open_stream(
        byte[] header, byte[] passphrase, nuint passphraseLen, out FileDecryptorHandle handle);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_key_line_encode(
        byte[] kind, byte[] key, nuint keyLen, byte[] output, nuint outputCap, out nuint outputLen);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_key_line_decode(
        byte[] expectedKind, byte[] line, nuint lineLen, byte[] output, nuint outputCap, out nuint outputLen);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_pwhash_derive_key(
        byte[] password, nuint passwordLen, byte[] salt, PwhashStrength strength, byte[] keyOut);

    [LibraryImport(LibName)]
    internal static partial void dstu_secretstream_file_decryptor_free(IntPtr dec);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_secretstream_pull(
        PullStateHandle state,
        byte tagByte,
        byte[]? ciphertext,
        nuint ciphertextLen,
        byte[] authTag,
        byte[] plaintextOut,
        nuint plaintextOutLen,
        out SecretStreamTag tagOut);

    [LibraryImport(LibName)]
    internal static partial void dstu_secretstream_pull_free(IntPtr state);

    // ---- selftest ----

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_selftest();

    // ---- crypto_sign ----

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_sign_key_generate(out SigningKeyHandle handle);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_sign_key_from_bytes(byte[] d, out SigningKeyHandle handle);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_sign_key_bytes(SigningKeyHandle key, byte[] outBytes);

    [LibraryImport(LibName)]
    internal static partial void dstu_sign_key_free(IntPtr key);

    [LibraryImport(LibName)]
    internal static partial VerifyingKeyHandle dstu_sign_verifying_key(SigningKeyHandle key);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_verifying_key_to_bytes(VerifyingKeyHandle key, byte[] outBytes);

    [LibraryImport(LibName)]
    internal static partial VerifyingKeyHandle dstu_verifying_key_from_bytes(byte[] bytes);

    [LibraryImport(LibName)]
    internal static partial void dstu_verifying_key_free(IntPtr key);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_sign(SigningKeyHandle key, byte[]? message, nuint messageLen, byte[] sigOut);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_sign_digest(SigningKeyHandle key, byte[] digest, byte[] sigOut);

    [LibraryImport(LibName)]
    [return: MarshalAs(UnmanagedType.U1)]
    internal static partial bool dstu_verify(VerifyingKeyHandle key, byte[]? message, nuint messageLen, byte[] sig);

    [LibraryImport(LibName)]
    [return: MarshalAs(UnmanagedType.U1)]
    internal static partial bool dstu_verify_digest(VerifyingKeyHandle key, byte[] digest, byte[] sig);

    // ---- crypto_sign257 ----

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_sign257_key_generate(out SigningKey257Handle handle);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_sign257_key_from_bytes(byte[] d, out SigningKey257Handle handle);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_sign257_key_bytes(SigningKey257Handle key, byte[] outBytes);

    [LibraryImport(LibName)]
    internal static partial void dstu_sign257_key_free(IntPtr key);

    [LibraryImport(LibName)]
    internal static partial VerifyingKey257Handle dstu_sign257_verifying_key(SigningKey257Handle key);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_verifying_key257_to_bytes(VerifyingKey257Handle key, byte[] outBytes);

    [LibraryImport(LibName)]
    internal static partial VerifyingKey257Handle dstu_verifying_key257_from_bytes(byte[] bytes);

    [LibraryImport(LibName)]
    internal static partial void dstu_verifying_key257_free(IntPtr key);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_sign257(SigningKey257Handle key, byte[]? message, nuint messageLen, byte[] sigOut);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_sign257_digest(SigningKey257Handle key, byte[] digest, byte[] sigOut);

    [LibraryImport(LibName)]
    [return: MarshalAs(UnmanagedType.U1)]
    internal static partial bool dstu_verify257(VerifyingKey257Handle key, byte[]? message, nuint messageLen, byte[] sig);

    [LibraryImport(LibName)]
    [return: MarshalAs(UnmanagedType.U1)]
    internal static partial bool dstu_verify257_digest(VerifyingKey257Handle key, byte[] digest, byte[] sig);

    // ---- crypto_sign431 ----

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_sign431_key_generate(out SigningKey431Handle handle);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_sign431_key_from_bytes(byte[] d, out SigningKey431Handle handle);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_sign431_key_bytes(SigningKey431Handle key, byte[] outBytes);

    [LibraryImport(LibName)]
    internal static partial void dstu_sign431_key_free(IntPtr key);

    [LibraryImport(LibName)]
    internal static partial VerifyingKey431Handle dstu_sign431_verifying_key(SigningKey431Handle key);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_verifying_key431_to_bytes(VerifyingKey431Handle key, byte[] outBytes);

    [LibraryImport(LibName)]
    internal static partial VerifyingKey431Handle dstu_verifying_key431_from_bytes(byte[] bytes);

    [LibraryImport(LibName)]
    internal static partial void dstu_verifying_key431_free(IntPtr key);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_sign431(SigningKey431Handle key, byte[]? message, nuint messageLen, byte[] sigOut);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_sign431_digest(SigningKey431Handle key, byte[] digest, byte[] sigOut);

    [LibraryImport(LibName)]
    [return: MarshalAs(UnmanagedType.U1)]
    internal static partial bool dstu_verify431(VerifyingKey431Handle key, byte[]? message, nuint messageLen, byte[] sig);

    [LibraryImport(LibName)]
    [return: MarshalAs(UnmanagedType.U1)]
    internal static partial bool dstu_verify431_digest(VerifyingKey431Handle key, byte[] digest, byte[] sig);

    // ---- crypto_stream ----

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_stream_key_generate(out StreamKeyHandle handle);

    [LibraryImport(LibName)]
    internal static partial StreamKeyHandle dstu_stream_key_from_bytes(byte[] key);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_stream_key_bytes(StreamKeyHandle key, byte[] outBytes);

    [LibraryImport(LibName)]
    internal static partial void dstu_stream_key_free(IntPtr key);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_stream_encrypt(
        StreamKeyHandle key,
        byte[]? plaintext,
        nuint plaintextLen,
        byte[] sealedOut,
        nuint sealedOutCap,
        out nuint sealedLenOut);

    [LibraryImport(LibName)]
    internal static partial DstuStatus dstu_stream_decrypt(
        StreamKeyHandle key,
        byte[]? sealedIn,
        nuint sealedLen,
        byte[] plaintextOut,
        nuint plaintextOutCap,
        out nuint plaintextLenOut);
}
