package handshake

import (
	"crypto/hkdf"
	"crypto/sha256"
	"fmt"
)

func DeriveKeys(sharedSecret, transcript []byte) (clientToServer, serverToClient []byte, err error) {
	if len(sharedSecret) != 32 {
		return nil, nil, fmt.Errorf("invalid shared secret length")
	}
	salt := sha256.Sum256(transcript)
	clientToServerKey, err := hkdf.Key(sha256.New, sharedSecret, salt[:], "go-secure-protocol-v1/client-to-server", 32)
	if err != nil {
		return nil, nil, err
	}
	serverToClientKey, err := hkdf.Key(sha256.New, sharedSecret, salt[:], "go-secure-protocol-v1/server-to-client", 32)
	if err != nil {
		return nil, nil, err
	}
	return clientToServerKey, serverToClientKey, nil

}
