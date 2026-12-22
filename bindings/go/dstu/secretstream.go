package dstu

// #include "dstu_core.h"
import "C"

import (
	"errors"
	"io"
)

// SecretstreamFormatVersion is the first byte of every stream file. It matches dstu-core's
// crypto_secretstream::FORMAT_VERSION (D-208); the shared vectors pin it.
const SecretstreamFormatVersion = 2

// SecretstreamKey is a genuinely chunked/streaming AEAD master key (crypto_secretstream).
//
// No runtime.SetFinalizer backstop - see AuthKey's own doc comment for why: Close() is the only
// way to free.
type SecretstreamKey struct {
	ptr *C.DstuSecretstreamKey
}

// GenerateSecretstreamKey generates a fresh key from the OS CSPRNG.
func GenerateSecretstreamKey() (*SecretstreamKey, error) {
	var out *C.DstuSecretstreamKey
	if err := statusError(C.dstu_secretstream_key_generate(&out)); err != nil {
		return nil, err
	}
	return &SecretstreamKey{ptr: out}, nil
}

// SecretstreamKeyFromBytes builds a key from exactly SecretstreamKeyBytes bytes.
func SecretstreamKeyFromBytes(key []byte) (*SecretstreamKey, error) {
	if len(key) != SecretstreamKeyBytes {
		return nil, &ArgumentError{"key must be exactly SecretstreamKeyBytes bytes"}
	}
	ptr, _ := cBytes(key)
	return &SecretstreamKey{ptr: C.dstu_secretstream_key_from_bytes(ptr)}, nil
}

// Bytes copies out this key's raw SecretstreamKeyBytes-byte encoding.
func (k *SecretstreamKey) Bytes() []byte {
	mustBeOpen(k.ptr != nil, "SecretstreamKey")
	out := make([]byte, SecretstreamKeyBytes)
	outPtr, _ := cBytes(out)
	mustSucceed(C.dstu_secretstream_key_bytes(k.ptr, outPtr))
	return out
}

// Close releases the underlying native key. Safe to call more than once.
func (k *SecretstreamKey) Close() error {
	if k.ptr != nil {
		C.dstu_secretstream_key_free(k.ptr)
		k.ptr = nil
	}
	return nil
}

// SecretStreamEncryptWriter encrypts writes into uacrypt encrypt's own wire format: a version byte
// and a 32-byte header, then tag(1) || len_u32_le(4) || ciphertext || authTag(16) records. Every
// record but the Final one carries exactly SecretstreamChunkBytes bytes (part of the format since
// D-208). The framing is dstu-core's stream-file codec (T-284) through the C ABI; this type only
// buffers and writes.
//
// Deliberately does not flush a Final chunk from Close - unlike a typical io.WriteCloser's
// close-flushes convention. Call Complete explicitly once all plaintext has been written; a
// writer closed without it is deliberately left without a Final chunk, so a reader fails closed
// on it instead of accepting a truncated stream as complete (D-65, and the concrete D-118 pitfall
// found building bindings/python's own wrapper - Go's defer has no exception-type parameter
// either, so Close can't tell success from an error path the way Python's __exit__ can).
//
// No runtime.SetFinalizer backstop - see AuthKey's own doc comment for why: Close() is the only
// way to free (and here, the only thing that closes inner too).
type SecretStreamEncryptWriter struct {
	inner       io.Writer
	innerCloser io.Closer
	enc         *SecretStreamFileEncryptor
	buffer      [SecretstreamChunkBytes]byte
	bufferLen   int
	record      [SecretstreamMaxRecordBytes]byte
	completed   bool
}

// NewSecretStreamEncryptWriter starts a new stream under key, writing the version byte and header
// to inner immediately. If inner implements io.Closer, Close closes it too unless leaveOpen is
// true.
func NewSecretStreamEncryptWriter(inner io.Writer, key *SecretstreamKey, leaveOpen bool) (*SecretStreamEncryptWriter, error) {
	enc, err := NewSecretStreamFileEncryptor(key)
	if err != nil {
		return nil, err
	}
	return startEncryptWriter(inner, enc, leaveOpen)
}

// NewBoxEncryptWriter seals to recipient as a crypto_box stream (format v3, T-265/T-269): the
// same bytes BoxPublicKey.Seal returns, written chunk by chunk. Complete/Close rules as for
// NewSecretStreamEncryptWriter.
func NewBoxEncryptWriter(inner io.Writer, recipient *BoxPublicKey, leaveOpen bool) (*SecretStreamEncryptWriter, error) {
	enc, err := NewSecretStreamFileEncryptorBoxSeal(recipient)
	if err != nil {
		return nil, err
	}
	return startEncryptWriter(inner, enc, leaveOpen)
}

// NewBox384EncryptWriter is the crypto_box384 counterpart of NewBoxEncryptWriter.
func NewBox384EncryptWriter(inner io.Writer, recipient *Box384PublicKey, leaveOpen bool) (*SecretStreamEncryptWriter, error) {
	enc, err := NewSecretStreamFileEncryptorBox384Seal(recipient)
	if err != nil {
		return nil, err
	}
	return startEncryptWriter(inner, enc, leaveOpen)
}

// NewBox512EncryptWriter is the crypto_box512 counterpart of NewBoxEncryptWriter.
func NewBox512EncryptWriter(inner io.Writer, recipient *Box512PublicKey, leaveOpen bool) (*SecretStreamEncryptWriter, error) {
	enc, err := NewSecretStreamFileEncryptorBox512Seal(recipient)
	if err != nil {
		return nil, err
	}
	return startEncryptWriter(inner, enc, leaveOpen)
}

// NewPassphraseEncryptWriter writes a passphrase file (D-219/D-240) - the bytes uacrypt encrypt
// --passphrase writes. Runs Argon2id (256 MiB, t=3, about a second) on the calling goroutine
// before writing anything. An empty passphrase is an *ArgumentError.
func NewPassphraseEncryptWriter(inner io.Writer, passphrase []byte, leaveOpen bool) (*SecretStreamEncryptWriter, error) {
	enc, err := NewSecretStreamFileEncryptorPassphraseSeal(passphrase)
	if err != nil {
		return nil, err
	}
	return startEncryptWriter(inner, enc, leaveOpen)
}

func startEncryptWriter(inner io.Writer, enc *SecretStreamFileEncryptor, leaveOpen bool) (*SecretStreamEncryptWriter, error) {
	if _, err := inner.Write(enc.prefix); err != nil {
		closeErr := enc.Close()
		return nil, errors.Join(err, closeErr)
	}
	w := &SecretStreamEncryptWriter{inner: inner, enc: enc}
	if closer, ok := inner.(io.Closer); ok && !leaveOpen {
		w.innerCloser = closer
	}
	return w, nil
}

// Write buffers p, sealing every full SecretstreamChunkBytes chunk that is certain not to be the
// last one; the last (even a full one) waits for Complete. Full chunks are sealed straight from p.
func (w *SecretStreamEncryptWriter) Write(p []byte) (int, error) {
	if w.completed {
		return 0, &ArgumentError{"this writer has already been Complete()d"}
	}
	if w.enc.ptr == nil {
		return 0, errClosed("SecretStreamEncryptWriter")
	}
	total := len(p)
	if w.bufferLen+len(p) <= SecretstreamChunkBytes {
		w.bufferLen += copy(w.buffer[w.bufferLen:], p)
		return total, nil
	}
	if w.bufferLen > 0 {
		taken := copy(w.buffer[w.bufferLen:], p)
		p = p[taken:]
		if err := w.sealChunk(w.buffer[:]); err != nil {
			return total - len(p), err
		}
		w.bufferLen = 0
	}
	for len(p) > SecretstreamChunkBytes {
		if err := w.sealChunk(p[:SecretstreamChunkBytes]); err != nil {
			return total - len(p), err
		}
		p = p[SecretstreamChunkBytes:]
	}
	w.bufferLen = copy(w.buffer[:], p)
	return total, nil
}

// Complete writes all buffered plaintext as the Final record and marks this writer complete. Must
// be called once, on the success path, before Close - see the type doc comment for why Close
// itself never does this.
func (w *SecretStreamEncryptWriter) Complete() error {
	if w.completed {
		return nil
	}
	recordLen, err := w.enc.sealFinalInto(w.buffer[:w.bufferLen], w.record[:])
	if err != nil {
		return err
	}
	if _, err := w.inner.Write(w.record[:recordLen]); err != nil {
		return err
	}
	w.bufferLen = 0
	w.completed = true
	return nil
}

func (w *SecretStreamEncryptWriter) sealChunk(chunk []byte) error {
	if err := w.enc.sealChunkInto(chunk, w.record[:]); err != nil {
		return err
	}
	_, err := w.inner.Write(w.record[:])
	return err
}

// Close releases the underlying native state and, unless leaveOpen was set, closes inner. Safe
// to call more than once. Never emits a Final chunk - see the type doc comment.
func (w *SecretStreamEncryptWriter) Close() error {
	if err := w.enc.Close(); err != nil {
		return err
	}
	if w.innerCloser != nil {
		closer := w.innerCloser
		w.innerCloser = nil
		return closer.Close()
	}
	return nil
}

// SecretStreamDecryptReader decrypts a read side produced by SecretStreamEncryptWriter or
// uacrypt encrypt. Every check - the untrusted length field, the 8 KiB rule, truncation, trailing
// bytes after the Final chunk - is dstu-core's stream-file codec (T-284); this type only reads,
// and reports the codec's own message. The Final chunk is returned only once the input is known
// to end right after it, so a stream with trailing data never yields its last chunk.
//
// No runtime.SetFinalizer backstop - see AuthKey's own doc comment for why: Close() is the only
// way to free (and here, the only thing that closes inner too).
type SecretStreamDecryptReader struct {
	inner       io.Reader
	innerCloser io.Closer
	dec         *SecretStreamFileDecryptor
	plaintext   [SecretstreamChunkBytes]byte
	pendingPos  int
	pendingLen  int
	done        bool
}

// NewSecretStreamDecryptReader reads the version byte and the 32-byte header from inner
// immediately. If inner implements io.Closer, Close closes it too unless leaveOpen is true.
func NewSecretStreamDecryptReader(inner io.Reader, key *SecretstreamKey, leaveOpen bool) (*SecretStreamDecryptReader, error) {
	return startDecryptReader(inner, NewSecretStreamFileDecryptor(key), leaveOpen)
}

// readPrefix reads the bytes in front of the stream file; a shorter input cannot be opened.
func readPrefix(inner io.Reader, size int, what string) ([]byte, error) {
	prefix := make([]byte, size)
	if _, err := io.ReadFull(inner, prefix); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return nil, &CryptoError{"input too short to contain a " + what}
		}
		return nil, err
	}
	return prefix, nil
}

// NewBoxDecryptReader reads a crypto_box stream (or a BoxPublicKey.Seal blob) with bounded
// memory.
func NewBoxDecryptReader(inner io.Reader, secret *BoxSecretKey, leaveOpen bool) (*SecretStreamDecryptReader, error) {
	prefix, err := readPrefix(inner, BoxOpenStreamPrefixBytes, "sealed message")
	if err != nil {
		return nil, err
	}
	dec, err := NewSecretStreamFileDecryptorBoxOpen(secret, prefix)
	if err != nil {
		return nil, err
	}
	return startDecryptReader(inner, dec, leaveOpen)
}

// NewBox384DecryptReader is the crypto_box384 counterpart of NewBoxDecryptReader.
func NewBox384DecryptReader(inner io.Reader, secret *Box384SecretKey, leaveOpen bool) (*SecretStreamDecryptReader, error) {
	prefix, err := readPrefix(inner, Box384OpenStreamPrefixBytes, "sealed message")
	if err != nil {
		return nil, err
	}
	dec, err := NewSecretStreamFileDecryptorBox384Open(secret, prefix)
	if err != nil {
		return nil, err
	}
	return startDecryptReader(inner, dec, leaveOpen)
}

// NewBox512DecryptReader is the crypto_box512 counterpart of NewBoxDecryptReader.
func NewBox512DecryptReader(inner io.Reader, secret *Box512SecretKey, leaveOpen bool) (*SecretStreamDecryptReader, error) {
	prefix, err := readPrefix(inner, Box512OpenStreamPrefixBytes, "sealed message")
	if err != nil {
		return nil, err
	}
	dec, err := NewSecretStreamFileDecryptorBox512Open(secret, prefix)
	if err != nil {
		return nil, err
	}
	return startDecryptReader(inner, dec, leaveOpen)
}

// NewPassphraseDecryptReader reads a passphrase file. The header is checked before Argon2 runs
// (on the calling goroutine); a wrong passphrase is a *CryptoError at the first record.
func NewPassphraseDecryptReader(inner io.Reader, passphrase []byte, leaveOpen bool) (*SecretStreamDecryptReader, error) {
	if len(passphrase) == 0 {
		return nil, &ArgumentError{"the passphrase is empty"}
	}
	header, err := readPrefix(inner, PassphraseFileHeaderBytes, "passphrase file header")
	if err != nil {
		return nil, err
	}
	dec, err := NewSecretStreamFileDecryptorPassphraseOpen(header, passphrase)
	if err != nil {
		return nil, err
	}
	return startDecryptReader(inner, dec, leaveOpen)
}

func startDecryptReader(inner io.Reader, dec *SecretStreamFileDecryptor, leaveOpen bool) (*SecretStreamDecryptReader, error) {
	r := &SecretStreamDecryptReader{inner: inner, dec: dec}
	for i := 0; i < 2; i++ {
		if _, err := r.step(); err != nil {
			closeErr := dec.Close()
			return nil, errors.Join(err, closeErr)
		}
	}
	if closer, ok := inner.(io.Closer); ok && !leaveOpen {
		r.innerCloser = closer
	}
	return r, nil
}

// Read decrypts and copies plaintext into p, feeding records from inner as needed. Loops past a
// read that released no plaintext rather than returning (0, nil) - io.Reader's contract
// discourages a no-data, no-error return.
func (r *SecretStreamDecryptReader) Read(p []byte) (int, error) {
	for r.pendingPos == r.pendingLen {
		if r.done {
			return 0, io.EOF
		}
		n, err := r.step()
		if err != nil {
			return 0, err
		}
		r.pendingLen = n
		r.pendingPos = 0
	}
	n := copy(p, r.plaintext[r.pendingPos:r.pendingLen])
	r.pendingPos += n
	return n, nil
}

// step feeds the codec one next_len read and returns how many plaintext bytes that released into
// r.plaintext (at end of input, the Final chunk's).
func (r *SecretStreamDecryptReader) step() (int, error) {
	want := r.dec.NextLen()
	data := make([]byte, want)
	got, err := io.ReadFull(r.inner, data)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return 0, err
	}
	if got < want {
		n, err := r.dec.finishInto(r.plaintext[:])
		if err != nil {
			return 0, err
		}
		r.done = true
		return n, nil
	}
	return r.dec.feedInto(data, r.plaintext[:])
}

// Close releases the underlying native state and, unless leaveOpen was set, closes inner. Safe
// to call more than once.
func (r *SecretStreamDecryptReader) Close() error {
	if err := r.dec.Close(); err != nil {
		return err
	}
	if r.innerCloser != nil {
		closer := r.innerCloser
		r.innerCloser = nil
		return closer.Close()
	}
	return nil
}
