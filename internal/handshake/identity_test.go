package handshake

import (
	"crypto/ed25519"
	"testing"
)

func TestIdentitySignature(t *testing.T) {
	publicKey, privateKey, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("Testing handshake")
	signature := ed25519.Sign(privateKey, message)
	if !ed25519.Verify(publicKey, message, signature) {
		t.Fatal("Valid signature rejected.")
	}
	message = []byte("Testing handshake msg changed")
	if ed25519.Verify(publicKey, message, signature) {
		t.Fatal("verified incorrectly")
	}

}
