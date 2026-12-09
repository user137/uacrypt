package dstu

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

// Happy paths of the chunk session and the stream-file codec, public since T-335; the failure
// categories are the shared behavior cases (api_spec_test.go).

func TestPushedChunksPullBackWithTheirTags(t *testing.T) {
	key, err := GenerateSecretstreamKey()
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()
	push, err := NewSecretStreamPushState(key)
	if err != nil {
		t.Fatal(err)
	}
	defer push.Close()
	ct1, tag1, err := push.Push(TagMessage, []byte("first"))
	if err != nil {
		t.Fatal(err)
	}
	ct2, tag2, err := push.Push(TagFinal, []byte("second"))
	if err != nil {
		t.Fatal(err)
	}
	if !push.IsFinalized() {
		t.Fatal("push state not finalized after its Final chunk")
	}

	pull, err := NewSecretStreamPullState(key, push.Header())
	if err != nil {
		t.Fatal(err)
	}
	defer pull.Close()
	pt1, t1, err := pull.Pull(TagMessage, ct1, tag1)
	if err != nil {
		t.Fatal(err)
	}
	if pull.IsFinalized() {
		t.Fatal("pull state finalized before the Final chunk")
	}
	pt2, t2, err := pull.Pull(TagFinal, ct2, tag2)
	if err != nil {
		t.Fatal(err)
	}
	if string(pt1) != "first" || t1 != TagMessage || string(pt2) != "second" || t2 != TagFinal {
		t.Fatalf("got %q/%d and %q/%d", pt1, t1, pt2, t2)
	}
	if !pull.IsFinalized() {
		t.Fatal("pull state not finalized after the Final chunk")
	}
}

// feedAll feeds the codec NextLen-sized pieces of file and returns the plaintext they released.
func feedAll(t *testing.T, dec *SecretStreamFileDecryptor, file []byte) []byte {
	t.Helper()
	var out []byte
	pos := 0
	for dec.NextLen() > 0 && pos+dec.NextLen() <= len(file) {
		take := dec.NextLen()
		pt, err := dec.Feed(file[pos : pos+take])
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, pt...)
		pos += take
	}
	return out
}

func TestTheCodecWritesTheStreamFileFormat(t *testing.T) {
	message, err := RandomBytes(SecretstreamChunkBytes + 100)
	if err != nil {
		t.Fatal(err)
	}
	key, err := GenerateSecretstreamKey()
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()
	enc, err := NewSecretStreamFileEncryptor(key)
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()
	file := append([]byte{}, enc.Prefix()...)
	record, err := enc.SealChunk(message[:SecretstreamChunkBytes])
	if err != nil {
		t.Fatal(err)
	}
	file = append(file, record...)
	record, err = enc.SealFinal(message[SecretstreamChunkBytes:])
	if err != nil {
		t.Fatal(err)
	}
	file = append(file, record...)

	dec := NewSecretStreamFileDecryptor(key)
	defer dec.Close()
	plaintext := feedAll(t, dec, file)
	last, err := dec.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(append(plaintext, last...), message) {
		t.Fatal("codec round trip changed the message")
	}

	// The stream reader reads what the public codec wrote: the codec is the real file format.
	r, err := NewSecretStreamDecryptReader(bytes.NewReader(file), key, true)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, message) {
		t.Fatal("the stream reader read something else")
	}
}

func TestFeedAfterFinishIsAStateError(t *testing.T) {
	key, err := GenerateSecretstreamKey()
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()
	enc, err := NewSecretStreamFileEncryptor(key)
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()
	record, err := enc.SealFinal([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	dec := NewSecretStreamFileDecryptor(key)
	defer dec.Close()
	feedAll(t, dec, append(enc.Prefix(), record...))
	if last, err := dec.Finish(); err != nil || string(last) != "x" {
		t.Fatalf("Finish = %q, %v", last, err)
	}
	var argErr *ArgumentError
	// Go reports the state category as an *ArgumentError; the message tells it from a length error.
	if _, err := dec.Feed([]byte{0}); !errors.As(err, &argErr) || !strings.Contains(err.Error(), "Final") {
		t.Fatalf("Feed after Finish = %v, want the state category (*ArgumentError)", err)
	}
}
