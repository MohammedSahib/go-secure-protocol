package record

import (
	"bytes"
	"testing"
)

func TestSessionSecurity(t *testing.T) {
	clientKey := make([]byte, 32)
	serverKey := bytes.Repeat([]byte{1}, 32)
	client, err := NewSession(clientKey, serverKey)
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewSession(serverKey, clientKey)
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := client.Encrypt([]byte("HELLO"))
	if err != nil {
		t.Fatal(err)
	}

	plaintext, err := server.Decrypt(encrypted)
	if err != nil || !bytes.Equal(plaintext, []byte("HELLO")) {
		t.Fatal("Valid encrypted record failed")
	}

	// 2. Replay attack: send the same record again
	if _, err := server.Decrypt(encrypted); err == nil {
		t.Fatal("Replay attack was accepted")
	}
	// Attempt to forge a new sequence number
	modifiedRecord := bytes.Clone(encrypted)

	// Change sequence number from 0 to 1
	modifiedRecord[7] ^= 0x01

	// Server currently expects sequence 1
	if _, err := server.Decrypt(modifiedRecord); err == nil {
		t.Fatal("Modified sequence number was accepted")
	}

	// 3. Tampering: modify encrypted data
	freshServer, err := NewSession(serverKey, clientKey)
	if err != nil {
		t.Fatal(err)
	}

	tampered := bytes.Clone(encrypted)
	tampered[8] ^= 0x01

	if _, err := freshServer.Decrypt(tampered); err == nil {
		t.Fatal("Tampered ciphertext was accepted")
	}

}
