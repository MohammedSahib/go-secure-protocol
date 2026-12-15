package main

import (
	"io"
	"log"
	"os"

	"example.com/Cryptographic-protocol-Lab/internal/handshake"
)

func writeKey(path string, data []byte, perm os.FileMode) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	n, err := file.Write(data)
	if err != nil {
		file.Close()
		return err
	}
	if n != len(data) {
		file.Close()
		return io.ErrShortWrite
	}
	return file.Close()
}

func main() {
	err := os.MkdirAll("keys", 0700)
	if err != nil {
		log.Fatal(err)
	}
	clientPublic, clientPrivate, err := handshake.GenerateIdentity()
	if err != nil {
		log.Fatal(err)
	}
	err = writeKey("keys/client.pub", clientPublic, 0644)
	if err != nil {
		log.Fatal(err)
	}
	err = writeKey("keys/client.priv", clientPrivate, 0600)
	if err != nil {
		log.Fatal(err)
	}
	serverPublic, serverPrivate, err := handshake.GenerateIdentity()
	if err != nil {
		log.Fatal(err)
	}
	err = writeKey("keys/server.pub", serverPublic, 0644)
	if err != nil {
		log.Fatal(err)
	}
	err = writeKey("keys/server.priv", serverPrivate, 0600)
	if err != nil {
		log.Fatal(err)
	}
}
