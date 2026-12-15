package handshake

import (
	"bytes"
	"crypto/ecdh"
	"testing"
)

func TestNormalOperation(t *testing.T) {
	clientPrivate, err := GenerateEphemeralKey()
	if err != nil {
		t.Fatal(err)
	}
	serverPrivate, err := GenerateEphemeralKey()
	if err != nil {
		t.Fatal(err)
	}
	clientSecret, err := clientPrivate.ECDH(serverPrivate.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	serverSecret, err := serverPrivate.ECDH(clientPrivate.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(clientSecret, serverSecret) {
		t.Fatal("Shared secrets dont match")

	}

	serverPublicBytes := serverPrivate.PublicKey().Bytes()
	receivedServerPublic, err := ecdh.X25519().NewPublicKey(serverPublicBytes)
	if err != nil {
		t.Fatal(err)
	}
	clientSecret, err = clientPrivate.ECDH(receivedServerPublic)
	if err != nil {
		t.Fatal(err)
	}

}
