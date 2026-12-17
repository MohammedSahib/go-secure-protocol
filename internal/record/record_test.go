package record

import (
	"bytes"
	"testing"
)

func TestEncryptDecrypt(t *testing.T) {
	key := make([]byte, 32)
	gcm, err := NewAES_GCM(key)
	if err != nil {
		t.Fatal(err)
	}
	original := []byte("HELLO")
	encrypted := EncryptRecord(gcm, 0, original)
	decrypted, err := DecryptRecord(gcm, 0, encrypted)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(original, decrypted) {
		t.Fatal("Decrypted message does not match the original")

	}

}
