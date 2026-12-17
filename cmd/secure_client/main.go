package main

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"fmt"
	"net"
	"os"

	"example.com/Cryptographic-protocol-Lab/internal/handshake"
	"example.com/Cryptographic-protocol-Lab/internal/record"
	"example.com/Cryptographic-protocol-Lab/internal/wire"
)

func main() {
	clientPrivateBytes, err := os.ReadFile("keys/client.priv")
	if err != nil {
		panic(err)
	}
	serverPublicBytes, err := os.ReadFile("keys/server.pub")
	if err != nil {
		panic(err)
	}
	if len(clientPrivateBytes) != ed25519.PrivateKeySize {
		panic("Invalid client identity private key length")
	}
	if len(serverPublicBytes) != ed25519.PublicKeySize {
		panic("Invalid server identity public key length")
	}
	clientIdentity := ed25519.PrivateKey(clientPrivateBytes)
	trustedServerIdentity := ed25519.PublicKey(serverPublicBytes)

	conn, err := net.Dial("tcp", "127.0.0.1:9001")
	if err != nil {
		panic(err)
	}
	defer conn.Close()
	privateKey, err := handshake.GenerateEphemeralKey()
	if err != nil {
		panic(err)
	}
	publicBytes := privateKey.PublicKey().Bytes()
	err = wire.WriteFrame(conn, publicBytes)
	if err != nil {
		panic(err)
	}
	receivedBytes, err := wire.ReadFrame(conn)
	if err != nil {
		panic(err)
	}
	serverPubKey, err := ecdh.X25519().NewPublicKey(receivedBytes)
	if err != nil {
		panic(err)
	}
	sharedKey, err := privateKey.ECDH(serverPubKey)
	if err != nil {
		panic(err)
	}
	transcript, err := handshake.BuildTranscript(
		privateKey.PublicKey().Bytes(), serverPubKey.Bytes(),
	)
	if err != nil {
		panic(err)
	}
	serverSignature, err := wire.ReadFrame(conn)
	if err != nil {
		panic(err)
	}
	serverSigningData, err := handshake.SignatureData("server", transcript)
	if err != nil {
		panic(err)
	}
	if !ed25519.Verify(trustedServerIdentity, serverSigningData, serverSignature) {
		panic("Server Authentication failed")
	}
	//compute signing data after authentication given client as role and same transcript made from public x25519 keys
	clientSigningData, err := handshake.SignatureData("client", transcript)
	if err != nil {
		panic(err)
	}
	fmt.Println("Server authenticated successfully")
	clientToServer, serverToClient, err := handshake.DeriveKeys(sharedKey, transcript)
	if err != nil {
		panic(err)
	}
	session, err := record.NewSession(clientToServer, serverToClient)
	if err != nil {
		panic(err)
	}

	clientSignature := ed25519.Sign(clientIdentity, clientSigningData)
	err = wire.WriteFrame(conn, clientSignature)
	if err != nil {
		panic(err)
	}

	messages := []string{"HELLO", "MESSAGE 2", "GOODBYE"}
	for _, message := range messages {
		encryptedMessage, err := session.Encrypt([]byte(message))
		if err != nil {
			fmt.Println("Error in encrypting message to be sent")
			break
		}
		err = wire.WriteFrame(conn, encryptedMessage)
		if err != nil {
			panic(err)
		}
		response, err := wire.ReadFrame(conn)
		if err != nil {
			panic(err)
		}
		plainText, err := session.Decrypt(response)
		if err != nil {
			fmt.Println("Error decrypting server message")
			break
		}
		fmt.Println(string(plainText))
	}

}
