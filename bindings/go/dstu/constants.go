package dstu

// #include "dstu_core.h"
import "C"

// Fixed byte lengths mirroring the DSTU_* macros in dstu_core.h.
const (
	BoxSecretKeyBytes = int(C.DSTU_BOX_SECRETKEY_BYTES)
	BoxPublicKeyBytes = int(C.DSTU_BOX_PUBLICKEY_BYTES)
	// BoxOpenMinOverhead is the shortest sealed message (format v3, T-265): BoxSecretKey.Open's
	// plaintext is at most len(sealed) minus this.
	BoxOpenMinOverhead   = int(C.DSTU_BOX_OPEN_MIN_OVERHEAD)
	Box384SecretKeyBytes = int(C.DSTU_BOX384_SECRETKEY_BYTES)
	Box384PublicKeyBytes = int(C.DSTU_BOX384_PUBLICKEY_BYTES)
	// Box384OpenMinOverhead is the l(p)=384 sibling of BoxOpenMinOverhead.
	Box384OpenMinOverhead = int(C.DSTU_BOX384_OPEN_MIN_OVERHEAD)
	Box512SecretKeyBytes  = int(C.DSTU_BOX512_SECRETKEY_BYTES)
	Box512PublicKeyBytes  = int(C.DSTU_BOX512_PUBLICKEY_BYTES)
	// Box512OpenMinOverhead is the l(p)=512 sibling of BoxOpenMinOverhead.
	Box512OpenMinOverhead = int(C.DSTU_BOX512_OPEN_MIN_OVERHEAD)
	AuthKeyBytes          = int(C.DSTU_AUTH_KEY_BYTES)
	AuthTagBytes          = int(C.DSTU_AUTH_TAG_BYTES)
	GenericHash256Bytes   = int(C.DSTU_GENERICHASH_256_BYTES)
	GenericHash384Bytes   = int(C.DSTU_GENERICHASH_384_BYTES)
	GenericHash512Bytes   = int(C.DSTU_GENERICHASH_512_BYTES)
	KdfKeyBytes           = int(C.DSTU_KDF_KEY_BYTES)
	KdfContextBytes       = int(C.DSTU_KDF_CONTEXT_BYTES)
	KdfSubkeyBytes        = int(C.DSTU_KDF_SUBKEY_BYTES)
	// PwhashStrBytes is the fixed buffer size for a PHC string produced by HashPassword.
	PwhashStrBytes = int(C.DSTU_PWHASH_STRBYTES)
	// PwhashSaltBytes / PwhashKeyBytes are DeriveKey's salt and key lengths.
	PwhashSaltBytes   = int(C.DSTU_PWHASH_SALTBYTES)
	PwhashKeyBytes    = int(C.DSTU_PWHASH_KEYBYTES)
	SecretboxKeyBytes = int(C.DSTU_SECRETBOX_KEY_BYTES)
	// SecretboxOverhead is the 32-byte nonce + 16-byte tag added by Seal.
	SecretboxOverhead       = int(C.DSTU_SECRETBOX_OVERHEAD)
	SecretstreamKeyBytes    = int(C.DSTU_SECRETSTREAM_KEY_BYTES)
	SecretstreamHeaderBytes = int(C.DSTU_SECRETSTREAM_HEADER_BYTES)
	SecretstreamTagBytes    = int(C.DSTU_SECRETSTREAM_TAG_BYTES)
	// SecretstreamChunkBytes is the plaintext chunk size of the stream-file format (D-208).
	SecretstreamChunkBytes      = int(C.DSTU_SECRETSTREAM_CHUNK_BYTES)
	SecretstreamFilePrefixBytes = int(C.DSTU_SECRETSTREAM_FILE_PREFIX_BYTES)
	// SecretstreamRecordOverheadBytes is what each stream-file record adds to its chunk: tag
	// byte, length and auth tag.
	SecretstreamRecordOverheadBytes = int(C.DSTU_SECRETSTREAM_RECORD_OVERHEAD_BYTES)
	SecretstreamMaxRecordBytes      = int(C.DSTU_SECRETSTREAM_MAX_RECORD_BYTES)
	// The bytes in front of a box stream file (D-239) and the passphrase-file header (D-240).
	BoxSealStreamPrefixBytes            = int(C.DSTU_BOX_SEAL_STREAM_PREFIX_BYTES)
	BoxOpenStreamPrefixBytes            = int(C.DSTU_BOX_OPEN_STREAM_PREFIX_BYTES)
	Box384SealStreamPrefixBytes         = int(C.DSTU_BOX384_SEAL_STREAM_PREFIX_BYTES)
	Box384OpenStreamPrefixBytes         = int(C.DSTU_BOX384_OPEN_STREAM_PREFIX_BYTES)
	Box512SealStreamPrefixBytes         = int(C.DSTU_BOX512_SEAL_STREAM_PREFIX_BYTES)
	Box512OpenStreamPrefixBytes         = int(C.DSTU_BOX512_OPEN_STREAM_PREFIX_BYTES)
	PassphraseFileHeaderBytes           = int(C.DSTU_PASSPHRASE_FILE_HEADER_BYTES)
	PassphraseFileSealStreamPrefixBytes = int(C.DSTU_PASSPHRASE_FILE_SEAL_STREAM_PREFIX_BYTES)
	SignPrivateKeyBytes                 = int(C.DSTU_SIGN_PRIVATE_KEY_BYTES)
	SignPublicKeyBytes                  = int(C.DSTU_SIGN_PUBLIC_KEY_BYTES)
	SignSignatureBytes                  = int(C.DSTU_SIGN_SIGNATURE_BYTES)
	SignDigestBytes                     = int(C.DSTU_SIGN_DIGEST_BYTES)
	Sign257PrivateKeyBytes              = int(C.DSTU_SIGN257_PRIVATE_KEY_BYTES)
	Sign257PublicKeyBytes               = int(C.DSTU_SIGN257_PUBLIC_KEY_BYTES)
	Sign257SignatureBytes               = int(C.DSTU_SIGN257_SIGNATURE_BYTES)
	Sign257DigestBytes                  = int(C.DSTU_SIGN257_DIGEST_BYTES)
	Sign431PrivateKeyBytes              = int(C.DSTU_SIGN431_PRIVATE_KEY_BYTES)
	Sign431PublicKeyBytes               = int(C.DSTU_SIGN431_PUBLIC_KEY_BYTES)
	Sign431SignatureBytes               = int(C.DSTU_SIGN431_SIGNATURE_BYTES)
	Sign431DigestBytes                  = int(C.DSTU_SIGN431_DIGEST_BYTES)
	StreamKeyBytes                      = int(C.DSTU_STREAM_KEY_BYTES)
	// StreamOverhead is the 32-byte IV added by StreamCipherKey.Encrypt - no tag, unauthenticated.
	StreamOverhead = int(C.DSTU_STREAM_OVERHEAD)
)

// PwhashStrength is an Argon2id cost preset - mirrors DstuPwhashStrength in dstu_core.h and
// libsodium's own named OPSLIMIT/MEMLIMIT_* constants.
type PwhashStrength int

const (
	PwhashInteractive PwhashStrength = C.DSTU_PWHASH_INTERACTIVE
	PwhashModerate    PwhashStrength = C.DSTU_PWHASH_MODERATE
	PwhashSensitive   PwhashStrength = C.DSTU_PWHASH_SENSITIVE
)

// SecretstreamTag is a chunk's role in a secretstream - mirrors DstuTag in dstu_core.h.
type SecretstreamTag int

const (
	TagMessage SecretstreamTag = C.DSTU_TAG_MESSAGE
	TagPush    SecretstreamTag = C.DSTU_TAG_PUSH
	TagRekey   SecretstreamTag = C.DSTU_TAG_REKEY
	TagFinal   SecretstreamTag = C.DSTU_TAG_FINAL
)

// Classical (pre-quantum, generic-attack) security level of each curve-based module, in bits
// (T-334) - compare against an application's own minimum.
const (
	SignClassicalSecurityBits    = int(C.DSTU_SIGN_CLASSICAL_SECURITY_BITS)
	Sign257ClassicalSecurityBits = int(C.DSTU_SIGN257_CLASSICAL_SECURITY_BITS)
	Sign431ClassicalSecurityBits = int(C.DSTU_SIGN431_CLASSICAL_SECURITY_BITS)
	BoxClassicalSecurityBits     = int(C.DSTU_BOX_CLASSICAL_SECURITY_BITS)
	Box384ClassicalSecurityBits  = int(C.DSTU_BOX384_CLASSICAL_SECURITY_BITS)
	Box512ClassicalSecurityBits  = int(C.DSTU_BOX512_CLASSICAL_SECURITY_BITS)
)
