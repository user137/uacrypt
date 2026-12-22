package dstu

// #include "dstu_core.h"
import "C"

import "fmt"

// SecretStreamFileEncryptor is dstu-core's stream-file codec, encrypting side (T-284, D-208): the
// framing behind SecretStreamEncryptWriter, for a caller that does its own I/O. Write Prefix
// first, then one SealChunk record per full SecretstreamChunkBytes-byte chunk, then exactly one
// SealFinal record. Public since T-335, as in every other binding.
//
// No runtime.SetFinalizer backstop - see AuthKey's own doc comment for why: Close() is the only
// way to free.
type SecretStreamFileEncryptor struct {
	ptr    *C.DstuFileEncryptor
	prefix []byte
}

// NewSecretStreamFileEncryptor starts a stream file under key.
func NewSecretStreamFileEncryptor(key *SecretstreamKey) (*SecretStreamFileEncryptor, error) {
	if key.ptr == nil {
		return nil, errClosed("SecretstreamKey")
	}
	prefix := make([]byte, SecretstreamFilePrefixBytes)
	prefixPtr, _ := cBytes(prefix)
	var enc *C.DstuFileEncryptor
	if err := statusError(C.dstu_secretstream_file_encryptor_new(key.ptr, prefixPtr, &enc)); err != nil {
		return nil, err
	}
	return &SecretStreamFileEncryptor{ptr: enc, prefix: prefix}, nil
}

// NewSecretStreamFileEncryptorBoxSeal starts a stream file sealed to recipient (format v3,
// T-265/T-269): the bytes BoxPublicKey.Seal returns, record by record.
func NewSecretStreamFileEncryptorBoxSeal(recipient *BoxPublicKey) (*SecretStreamFileEncryptor, error) {
	if recipient.ptr == nil {
		return nil, errClosed("BoxPublicKey")
	}
	prefix := make([]byte, BoxSealStreamPrefixBytes)
	prefixPtr, _ := cBytes(prefix)
	var enc *C.DstuFileEncryptor
	if err := statusError(C.dstu_box_seal_stream(recipient.ptr, prefixPtr, &enc)); err != nil {
		return nil, err
	}
	return &SecretStreamFileEncryptor{ptr: enc, prefix: prefix}, nil
}

// NewSecretStreamFileEncryptorBox384Seal is the crypto_box384 counterpart of
// NewSecretStreamFileEncryptorBoxSeal.
func NewSecretStreamFileEncryptorBox384Seal(recipient *Box384PublicKey) (*SecretStreamFileEncryptor, error) {
	if recipient.ptr == nil {
		return nil, errClosed("Box384PublicKey")
	}
	prefix := make([]byte, Box384SealStreamPrefixBytes)
	prefixPtr, _ := cBytes(prefix)
	var enc *C.DstuFileEncryptor
	if err := statusError(C.dstu_box384_seal_stream(recipient.ptr, prefixPtr, &enc)); err != nil {
		return nil, err
	}
	return &SecretStreamFileEncryptor{ptr: enc, prefix: prefix}, nil
}

// NewSecretStreamFileEncryptorBox512Seal is the crypto_box512 counterpart of
// NewSecretStreamFileEncryptorBoxSeal.
func NewSecretStreamFileEncryptorBox512Seal(recipient *Box512PublicKey) (*SecretStreamFileEncryptor, error) {
	if recipient.ptr == nil {
		return nil, errClosed("Box512PublicKey")
	}
	prefix := make([]byte, Box512SealStreamPrefixBytes)
	prefixPtr, _ := cBytes(prefix)
	var enc *C.DstuFileEncryptor
	if err := statusError(C.dstu_box512_seal_stream(recipient.ptr, prefixPtr, &enc)); err != nil {
		return nil, err
	}
	return &SecretStreamFileEncryptor{ptr: enc, prefix: prefix}, nil
}

// NewSecretStreamFileEncryptorPassphraseSeal starts a passphrase file (D-219/D-240) - the bytes
// uacrypt encrypt --passphrase writes. Runs Argon2id (256 MiB, t=3, about a second) on the
// calling goroutine. An empty passphrase is an *ArgumentError.
func NewSecretStreamFileEncryptorPassphraseSeal(passphrase []byte) (*SecretStreamFileEncryptor, error) {
	if len(passphrase) == 0 {
		return nil, &ArgumentError{"the passphrase is empty"}
	}
	prefix := make([]byte, PassphraseFileSealStreamPrefixBytes)
	prefixPtr, _ := cBytes(prefix)
	pwPtr, pwLen := cBytes(passphrase)
	var enc *C.DstuFileEncryptor
	if err := statusError(C.dstu_passphrase_file_seal_stream(pwPtr, pwLen, prefixPtr, &enc)); err != nil {
		return nil, err
	}
	return &SecretStreamFileEncryptor{ptr: enc, prefix: prefix}, nil
}

var errFileEncryptorClosed = &ArgumentError{"this SecretStreamFileEncryptor has been closed"}

// Prefix returns the bytes to write before the first record.
func (e *SecretStreamFileEncryptor) Prefix() []byte {
	return append([]byte(nil), e.prefix...)
}

// SealChunk seals one full SecretstreamChunkBytes-byte chunk as a non-final record.
func (e *SecretStreamFileEncryptor) SealChunk(chunk []byte) ([]byte, error) {
	record := make([]byte, SecretstreamMaxRecordBytes)
	if err := e.sealChunkInto(chunk, record); err != nil {
		return nil, err
	}
	return record, nil
}

// sealChunkInto seals chunk into record, which holds SecretstreamMaxRecordBytes bytes, all of
// them written.
func (e *SecretStreamFileEncryptor) sealChunkInto(chunk, record []byte) error {
	if e.ptr == nil {
		return errFileEncryptorClosed
	}
	if len(chunk) != SecretstreamChunkBytes {
		return &ArgumentError{"a non-final chunk must be exactly SecretstreamChunkBytes bytes"}
	}
	chunkPtr, chunkLen := cBytes(chunk)
	recordPtr, recordCap := cBytes(record)
	return statusError(C.dstu_secretstream_file_encryptor_seal_chunk(e.ptr, chunkPtr, chunkLen, recordPtr, recordCap))
}

// SealFinal seals last (at most SecretstreamChunkBytes bytes) as the Final record.
func (e *SecretStreamFileEncryptor) SealFinal(last []byte) ([]byte, error) {
	record := make([]byte, SecretstreamMaxRecordBytes)
	n, err := e.sealFinalInto(last, record)
	if err != nil {
		return nil, err
	}
	return record[:n], nil
}

// sealFinalInto seals last into record (SecretstreamMaxRecordBytes bytes) and returns the
// record's length.
func (e *SecretStreamFileEncryptor) sealFinalInto(last, record []byte) (int, error) {
	if e.ptr == nil {
		return 0, errFileEncryptorClosed
	}
	if len(last) > SecretstreamChunkBytes {
		return 0, &ArgumentError{"the last chunk must be at most SecretstreamChunkBytes bytes"}
	}
	lastPtr, lastLen := cBytes(last)
	recordPtr, recordCap := cBytes(record)
	var recordLen C.size_t
	if err := statusError(C.dstu_secretstream_file_encryptor_seal_final(e.ptr, lastPtr, lastLen, recordPtr, recordCap, &recordLen)); err != nil {
		return 0, err
	}
	return int(recordLen), nil
}

// Close releases the native codec state. Safe to call more than once.
func (e *SecretStreamFileEncryptor) Close() error {
	if e.ptr != nil {
		C.dstu_secretstream_file_encryptor_free(e.ptr)
		e.ptr = nil
	}
	return nil
}

// SecretStreamFileDecryptor is dstu-core's stream-file codec, decrypting side (T-284, D-208): the
// checks behind SecretStreamDecryptReader, for a caller that does its own I/O. Repeatedly read
// exactly NextLen bytes and Feed them; at end of input call Finish, which returns the Final
// chunk's plaintext or a *CryptoError if the stream is truncated. Public since T-335, as in every
// other binding.
//
// No runtime.SetFinalizer backstop - see AuthKey's own doc comment for why: Close() is the only
// way to free.
type SecretStreamFileDecryptor struct {
	ptr *C.DstuFileDecryptor
}

// NewSecretStreamFileDecryptor opens a stream file under key; feed it from its first byte.
func NewSecretStreamFileDecryptor(key *SecretstreamKey) *SecretStreamFileDecryptor {
	mustBeOpen(key.ptr != nil, "SecretstreamKey")
	return &SecretStreamFileDecryptor{ptr: C.dstu_secretstream_file_decryptor_new(key.ptr)}
}

func checkPrefix(prefix []byte, want int, what string) error {
	if len(prefix) != want {
		return &ArgumentError{what + " has the wrong length"}
	}
	return nil
}

// NewSecretStreamFileDecryptorBoxOpen opens a crypto_box stream: prefix is its first
// BoxOpenStreamPrefixBytes bytes; feed the rest.
func NewSecretStreamFileDecryptorBoxOpen(secret *BoxSecretKey, prefix []byte) (*SecretStreamFileDecryptor, error) {
	if secret.ptr == nil {
		return nil, errClosed("BoxSecretKey")
	}
	if err := checkPrefix(prefix, BoxOpenStreamPrefixBytes, "prefix"); err != nil {
		return nil, err
	}
	prefixPtr, _ := cBytes(prefix)
	var dec *C.DstuFileDecryptor
	if err := statusError(C.dstu_box_open_stream(secret.ptr, prefixPtr, &dec)); err != nil {
		return nil, err
	}
	return &SecretStreamFileDecryptor{ptr: dec}, nil
}

// NewSecretStreamFileDecryptorBox384Open is the crypto_box384 counterpart of
// NewSecretStreamFileDecryptorBoxOpen.
func NewSecretStreamFileDecryptorBox384Open(secret *Box384SecretKey, prefix []byte) (*SecretStreamFileDecryptor, error) {
	if secret.ptr == nil {
		return nil, errClosed("Box384SecretKey")
	}
	if err := checkPrefix(prefix, Box384OpenStreamPrefixBytes, "prefix"); err != nil {
		return nil, err
	}
	prefixPtr, _ := cBytes(prefix)
	var dec *C.DstuFileDecryptor
	if err := statusError(C.dstu_box384_open_stream(secret.ptr, prefixPtr, &dec)); err != nil {
		return nil, err
	}
	return &SecretStreamFileDecryptor{ptr: dec}, nil
}

// NewSecretStreamFileDecryptorBox512Open is the crypto_box512 counterpart of
// NewSecretStreamFileDecryptorBoxOpen.
func NewSecretStreamFileDecryptorBox512Open(secret *Box512SecretKey, prefix []byte) (*SecretStreamFileDecryptor, error) {
	if secret.ptr == nil {
		return nil, errClosed("Box512SecretKey")
	}
	if err := checkPrefix(prefix, Box512OpenStreamPrefixBytes, "prefix"); err != nil {
		return nil, err
	}
	prefixPtr, _ := cBytes(prefix)
	var dec *C.DstuFileDecryptor
	if err := statusError(C.dstu_box512_open_stream(secret.ptr, prefixPtr, &dec)); err != nil {
		return nil, err
	}
	return &SecretStreamFileDecryptor{ptr: dec}, nil
}

// NewSecretStreamFileDecryptorPassphraseOpen opens a passphrase file: header is its first
// PassphraseFileHeaderBytes bytes, checked before Argon2 runs (on the calling goroutine); feed
// the rest. A wrong passphrase is a *CryptoError at the first record.
func NewSecretStreamFileDecryptorPassphraseOpen(header, passphrase []byte) (*SecretStreamFileDecryptor, error) {
	if err := checkPrefix(header, PassphraseFileHeaderBytes, "header"); err != nil {
		return nil, err
	}
	if len(passphrase) == 0 {
		return nil, &ArgumentError{"the passphrase is empty"}
	}
	headerPtr, _ := cBytes(header)
	pwPtr, pwLen := cBytes(passphrase)
	var dec *C.DstuFileDecryptor
	if err := statusError(C.dstu_passphrase_file_open_stream(headerPtr, pwPtr, pwLen, &dec)); err != nil {
		return nil, err
	}
	return &SecretStreamFileDecryptor{ptr: dec}, nil
}

var errFileDecryptorClosed = &ArgumentError{"this SecretStreamFileDecryptor has been closed"}

// NextLen returns how many bytes the next Feed takes (0 once closed).
func (d *SecretStreamFileDecryptor) NextLen() int {
	if d.ptr == nil {
		return 0
	}
	return int(C.dstu_secretstream_file_decryptor_next_len(d.ptr))
}

// Feed consumes exactly NextLen bytes; returns the plaintext of a verified non-final record,
// else an empty slice.
func (d *SecretStreamFileDecryptor) Feed(data []byte) ([]byte, error) {
	plaintext := make([]byte, SecretstreamChunkBytes)
	n, err := d.feedInto(data, plaintext)
	if err != nil {
		return nil, err
	}
	return plaintext[:n], nil
}

// feedInto is Feed into plaintext (a chunk's size); returns how many bytes it released.
func (d *SecretStreamFileDecryptor) feedInto(data, plaintext []byte) (int, error) {
	if d.ptr == nil {
		return 0, errFileDecryptorClosed
	}
	dataPtr, dataLen := cBytes(data)
	outPtr, outCap := cBytes(plaintext)
	var n C.size_t
	status := C.dstu_secretstream_file_decryptor_feed(d.ptr, dataPtr, dataLen, outPtr, outCap, &n)
	if status == C.DSTU_ERR_INVALID_LENGTH {
		// plaintext is always a chunk's size here, so only data can be the wrong length.
		return 0, &ArgumentError{fmt.Sprintf("data must be exactly NextLen (%d) bytes, got %d", d.NextLen(), len(data))}
	}
	if err := d.codecError(status); err != nil {
		return 0, err
	}
	return int(n), nil
}

// Finish ends the input: the Final chunk's plaintext, or a *CryptoError if the stream is
// truncated.
func (d *SecretStreamFileDecryptor) Finish() ([]byte, error) {
	plaintext := make([]byte, SecretstreamChunkBytes)
	n, err := d.finishInto(plaintext)
	if err != nil {
		return nil, err
	}
	return plaintext[:n], nil
}

// finishInto is Finish into plaintext; returns the length.
func (d *SecretStreamFileDecryptor) finishInto(plaintext []byte) (int, error) {
	if d.ptr == nil {
		return 0, errFileDecryptorClosed
	}
	outPtr, outCap := cBytes(plaintext)
	var n C.size_t
	if err := d.codecError(C.dstu_secretstream_file_decryptor_finish(d.ptr, outPtr, outCap, &n)); err != nil {
		return 0, err
	}
	return int(n), nil
}

// codecError reports the codec's own message for a format or authentication error.
func (d *SecretStreamFileDecryptor) codecError(status C.DstuStatus) error {
	if status == C.DSTU_OK {
		return nil
	}
	// The codec keeps its first error's message, so a later call on the finished codec is
	// reported by its own status, not that message (T-335's state category).
	if status == C.DSTU_ERR_FINALIZED {
		return statusError(status)
	}
	if msg := C.dstu_secretstream_file_decryptor_last_error(d.ptr); msg != nil {
		return &CryptoError{C.GoString(msg)}
	}
	return statusError(status)
}

// Close releases the native codec state. Safe to call more than once.
func (d *SecretStreamFileDecryptor) Close() error {
	if d.ptr != nil {
		C.dstu_secretstream_file_decryptor_free(d.ptr)
		d.ptr = nil
	}
	return nil
}
