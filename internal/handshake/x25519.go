package handshake

import (
	"crypto/ecdh"
	"crypto/rand"
	//"fmt"
)

func GenerateEphemeralKey() (*ecdh.PrivateKey, error) {
	return ecdh.X25519().GenerateKey(rand.Reader)
}
