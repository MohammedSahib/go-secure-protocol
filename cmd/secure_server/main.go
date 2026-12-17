package main

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"example.com/Cryptographic-protocol-Lab/internal/handshake"
	"example.com/Cryptographic-protocol-Lab/internal/record"
	"example.com/Cryptographic-protocol-Lab/internal/wire"
)

func main() {
	serverPrivateBytes, err := os.ReadFile("keys/server.priv")
	if err != nil {
		panic(err)
	}
	clientPublicBytes, err := os.ReadFile("keys/client.pub")
	if err != nil {
		panic(err)
	}
	if len(serverPrivateBytes) != ed25519.PrivateKeySize {
		panic("Invalid server identity private key legnth")
	}
	if len(clientPublicBytes) != ed25519.PublicKeySize {
		panic("Invalid client identity public key length")
	}
	serverIdentity := ed25519.PrivateKey(serverPrivateBytes)
	trustedClientIdentity := ed25519.PublicKey(clientPublicBytes)

	listener, err := net.Listen("tcp", "127.0.0.1:9001")
	if err != nil {
		panic(err)
	}
	defer listener.Close()
	fmt.Println("Server listening on port 9001...")

	for {
		conn, err := listener.Accept()
		if err != nil {
			fmt.Println("Accept error:", err)
			continue
		}

		fmt.Println("Client connected:", conn.RemoteAddr())
		handleConnection(conn, serverIdentity, trustedClientIdentity)
	}
}

func handleConnection(conn net.Conn, serverIdentity ed25519.PrivateKey, trustedClientIdentity ed25519.PublicKey) {
	defer conn.Close()

	err := conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if err != nil {
		fmt.Println("Failed to set deadline:", err)
		return
	}

	receivedBytes, err := wire.ReadFrame(conn)
	if err != nil {
		fmt.Println("Handshake read error:", err)
		return
	}
	clientPubKey, err := ecdh.X25519().NewPublicKey(receivedBytes)
	if err != nil {
		fmt.Println("Invalid client public key:", err)
		return
	}
	privateKey, err := handshake.GenerateEphemeralKey()
	if err != nil {
		fmt.Println("Key generation failed:", err)
		return
	}
	serverPubKey := privateKey.PublicKey().Bytes()
	err = wire.WriteFrame(conn, serverPubKey)
	if err != nil {
		fmt.Println("Handshake write error:", err)
		return
	}
	sharedKey, err := privateKey.ECDH(clientPubKey)
	if err != nil {
		fmt.Println("Key exchange failed:", err)
		return
	}

	transcript, err := handshake.BuildTranscript(
		clientPubKey.Bytes(),
		serverPubKey,
	)

	if err != nil {
		fmt.Println("Transcript error:", err)
		return
	}
	signingData, err := handshake.SignatureData("server", transcript)
	if err != nil {
		fmt.Println("Signature data error:", err)
		return
	}
	signature := ed25519.Sign(serverIdentity, signingData)
	err = wire.WriteFrame(conn, signature)
	if err != nil {
		fmt.Println("Signature write error:", err)
		return
	}
	//receive and verify signature from client
	clientSignature, err := wire.ReadFrame(conn)
	if err != nil {
		fmt.Println("Client signature read error:", err)
		return
	}
	clientSigningData, err := handshake.SignatureData("client", transcript)
	if err != nil {
		fmt.Println("Signature data error:", err)
		return
	}
	if !ed25519.Verify(trustedClientIdentity, clientSigningData, clientSignature) {
		fmt.Println("Client authentication failed")
		return
	}
	fmt.Println("Client authenticated successfully!")

	clientToServer, serverToClient, err := handshake.DeriveKeys(sharedKey, transcript)
	if err != nil {
		fmt.Println("Key derivation failed:", err)
		return
	}
	session, err := record.NewSession(serverToClient, clientToServer)
	if err != nil {
		fmt.Println("Session creation failed:", err)
		return
	}

	for {
		var netErr net.Error
		err := conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if err != nil {
			fmt.Println("Failed to set deadline:", err)
			break
		}
		message, err := wire.ReadFrame(conn)
		if errors.Is(err, io.EOF) {
			fmt.Println("Client disconnected normally")
			break
		} else if errors.Is(err, io.ErrUnexpectedEOF) {
			fmt.Println("Client disconnected during a frame")
			break
		} else if errors.As(err, &netErr) && netErr.Timeout() {
			fmt.Println("Client timed out.")
			break
		} else if err != nil {
			fmt.Println("Other error:", err)
			break
		}
		plainText, err := session.Decrypt(message)
		if err != nil {
			fmt.Println("Decryption failed: ", err)
			break
		}
		fmt.Println("Received: ", string(plainText))
		encryptedResponse, err := session.Encrypt([]byte("ACK: " + string(plainText)))
		if err != nil {
			fmt.Println("Encrypting response failed", err)
			break
		}
		err = wire.WriteFrame(conn, encryptedResponse)
		if err != nil {
			fmt.Println("Write error: ", err) //Not panic used as a possible case is connection closing abruptly, leading to a writer error but this is not sufficient a reason to close the entire server
			break
		}
	}
}
