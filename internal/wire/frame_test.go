package wire

import (
	"bytes"
	"fmt"
	"testing"
	"testing/iotest"
)

func TestWriteReadFrame(t *testing.T) {
	buffer := new(bytes.Buffer)
	fmt.Println(buffer.Len())
	original := []byte("HELLO")
	err := WriteFrame(buffer, original)
	if err != nil {
		t.Fatalf("WriteFrame failed: %v", err)
	}
	received, err := ReadFrame(buffer)
	if err != nil {
		t.Fatalf("ReadFrame failed: %v", err)
	}
	if !bytes.Equal(original, received) {
		t.Errorf("Expected %v, received %v", original, received)
	}

}
func TestEmptyPayload(t *testing.T) {
	buffer := new(bytes.Buffer)

	original := []byte{}

	err := WriteFrame(buffer, original)
	if err != nil {
		t.Fatalf("WriteFrame failed: %v", err)
	}

	received, err := ReadFrame(buffer)
	if err != nil {
		t.Fatalf("ReadFrame failed: %v", err)
	}

	if len(received) != 0 {
		t.Errorf("Expected 0 bytes, got %d", len(received))
	}
}
func TestMultipleFrames(t *testing.T) {
	buffer := new(bytes.Buffer)
	first := []byte("HELLO")
	second := []byte("HELLO")
	if err := WriteFrame(buffer, first); err != nil {
		t.Fatal(err)
	}
	if err := WriteFrame(buffer, second); err != nil {
		t.Fatal(err)
	}
	received, err := ReadFrame(buffer)
	if err != nil {
		t.Fatal(err)
	}
	received2, err := ReadFrame(buffer)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(received, first) || !bytes.Equal(received2, second) {
		t.Errorf("Frame mismatch.")
	}

}
func TestOversizedFrame(t *testing.T) {
	buffer := new(bytes.Buffer)
	payload := make([]byte, 65537)
	err := WriteFrame(buffer, payload)
	if err == nil {
		t.Fatal("Expected an error for oversized payload, but instead got nil.")
	}
}
func TestTruncatedFrames(t *testing.T) {
	buffer := new(bytes.Buffer)
	header := []byte{0, 0, 0, 5}
	payload := []byte("HEL")
	buffer.Write(header)
	buffer.Write(payload)
	_, err := ReadFrame(buffer)
	if err == nil {
		t.Fatal("Expected error for truncated Frames, but got nil instead")
	}
}
func TestPartialReads(t *testing.T) {
	buffer := new(bytes.Buffer)
	original := []byte("HELLO")
	err := WriteFrame(buffer, original)
	if err != nil {
		t.Fatal(err)
	}
	slow_reader := iotest.OneByteReader(buffer)
	received, err := ReadFrame(slow_reader)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(original, received) {
		t.Errorf("Expected %s , got %s", original, received)
	}
}
