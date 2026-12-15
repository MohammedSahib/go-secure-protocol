package handshake

import (
	"fmt"
)

func BuildTranscript(clientPublic, serverPublic []byte) ([]byte, error) {

	if !(len(clientPublic) == 32 && len(serverPublic) == 32) {
		return nil, fmt.Errorf("Invalid x25519 public key length")

	}
	transcript := []byte("go-secure-protocol-v1\x00")
	transcript = append(transcript, clientPublic...)
	transcript = append(transcript, serverPublic...)
	return transcript, nil

}
