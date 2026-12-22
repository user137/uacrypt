package dstu

// #include "dstu_core.h"
import "C"

// SecretStreamPushState is the encrypting half of a crypto_secretstream session - a direct
// wrapper of the core's PushState, public since T-335 as in every other binding. See
// SecretStreamEncryptWriter for the io.Writer built on the stream-file format.
//
// No runtime.SetFinalizer backstop - see AuthKey's own doc comment for why: Close() is the only
// way to free.
type SecretStreamPushState struct {
	ptr    *C.DstuPushState
	header []byte
}

// NewSecretStreamPushState starts a new stream under key with a fresh random header.
func NewSecretStreamPushState(key *SecretstreamKey) (*SecretStreamPushState, error) {
	if key.ptr == nil {
		return nil, errClosed("SecretstreamKey")
	}
	header := make([]byte, SecretstreamHeaderBytes)
	headerPtr, _ := cBytes(header)
	var state *C.DstuPushState
	if err := statusError(C.dstu_secretstream_push_init(key.ptr, &state, headerPtr)); err != nil {
		return nil, err
	}
	return &SecretStreamPushState{ptr: state, header: header}, nil
}

// Header returns this stream's header - it must travel with the chunks; a SecretStreamPullState
// needs it to decrypt them.
func (s *SecretStreamPushState) Header() []byte {
	return append([]byte(nil), s.header...)
}

// IsFinalized reports whether a TagFinal chunk has been pushed.
func (s *SecretStreamPushState) IsFinalized() bool {
	mustBeOpen(s.ptr != nil, "SecretStreamPushState")
	return bool(C.dstu_secretstream_push_is_finalized(s.ptr))
}

// Push encrypts plaintext as one chunk. The caller transmits the ciphertext, the auth tag and tag
// for SecretStreamPullState.Pull. After a TagFinal chunk it returns an *ArgumentError.
func (s *SecretStreamPushState) Push(tag SecretstreamTag, plaintext []byte) (ciphertext, authTag []byte, err error) {
	if s.ptr == nil {
		return nil, nil, &ArgumentError{"this SecretStreamPushState has been closed"}
	}
	if tag < TagMessage || tag > TagFinal {
		return nil, nil, &ArgumentError{"tag must be TagMessage, TagPush, TagRekey or TagFinal"}
	}
	ciphertext = make([]byte, len(plaintext))
	authTag = make([]byte, SecretstreamTagBytes)
	ptPtr, ptLen := cBytes(plaintext)
	ctPtr, ctLen := cBytes(ciphertext)
	tagPtr, _ := cBytes(authTag)
	if err := statusError(C.dstu_secretstream_push(s.ptr, C.uint32_t(tag), ptPtr, ptLen, ctPtr, ctLen, tagPtr)); err != nil {
		return nil, nil, err
	}
	return ciphertext, authTag, nil
}

// Close releases the native state. Safe to call more than once.
func (s *SecretStreamPushState) Close() error {
	if s.ptr != nil {
		C.dstu_secretstream_push_free(s.ptr)
		s.ptr = nil
	}
	return nil
}

// SecretStreamPullState is the decrypting half of a crypto_secretstream session - a direct
// wrapper of the core's PullState, public since T-335 as in every other binding.
//
// No runtime.SetFinalizer backstop - see AuthKey's own doc comment for why: Close() is the only
// way to free.
type SecretStreamPullState struct {
	ptr *C.DstuPullState
}

// NewSecretStreamPullState resumes the stream header (from SecretStreamPushState.Header) started
// under key.
func NewSecretStreamPullState(key *SecretstreamKey, header []byte) (*SecretStreamPullState, error) {
	if key.ptr == nil {
		return nil, errClosed("SecretstreamKey")
	}
	if len(header) != SecretstreamHeaderBytes {
		return nil, &ArgumentError{"header must be exactly SecretstreamHeaderBytes bytes"}
	}
	headerPtr, _ := cBytes(header)
	return &SecretStreamPullState{ptr: C.dstu_secretstream_pull_init(key.ptr, headerPtr)}, nil
}

// IsFinalized reports whether a TagFinal chunk has been pulled.
func (s *SecretStreamPullState) IsFinalized() bool {
	mustBeOpen(s.ptr != nil, "SecretStreamPullState")
	return bool(C.dstu_secretstream_pull_is_finalized(s.ptr))
}

// Pull verifies and decrypts one chunk. A wrong key or a tampered chunk is a *CryptoError; a call
// after the TagFinal chunk an *ArgumentError.
func (s *SecretStreamPullState) Pull(tag SecretstreamTag, ciphertext, authTag []byte) ([]byte, SecretstreamTag, error) {
	if s.ptr == nil {
		return nil, 0, &ArgumentError{"this SecretStreamPullState has been closed"}
	}
	if len(authTag) != SecretstreamTagBytes {
		return nil, 0, &ArgumentError{"authTag must be exactly SecretstreamTagBytes bytes"}
	}
	if tag < 0 || tag > 0xff {
		return nil, 0, &CryptoError{"secretstream chunk has an invalid tag byte - the stream is corrupted or truncated"}
	}
	plaintext := make([]byte, len(ciphertext))
	ctPtr, ctLen := cBytes(ciphertext)
	authPtr, _ := cBytes(authTag)
	ptPtr, ptLen := cBytes(plaintext)
	var tagOut C.DstuTag
	if err := statusError(C.dstu_secretstream_pull(s.ptr, C.uint8_t(tag), ctPtr, ctLen, authPtr, ptPtr, ptLen, &tagOut)); err != nil {
		return nil, 0, err
	}
	return plaintext, SecretstreamTag(tagOut), nil
}

// Close releases the native state. Safe to call more than once.
func (s *SecretStreamPullState) Close() error {
	if s.ptr != nil {
		C.dstu_secretstream_pull_free(s.ptr)
		s.ptr = nil
	}
	return nil
}
