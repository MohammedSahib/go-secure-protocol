package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"time"

	"example.com/Cryptographic-protocol-Lab/internal/dh"

	"example.com/Cryptographic-protocol-Lab/internal/wire"
)

func main() {

	listener, err := net.Listen("tcp", "127.0.0.1:9001")
	if err != nil {
		panic(err)
	}
	defer listener.Close()
	fmt.Println("Server listening on port 9000...")
	conn, err := listener.Accept()
	if err != nil {
		panic(err)
	}
	defer conn.Close()
	receivedBytes, err := wire.ReadFrame(conn)
	if err != nil {
		panic(err)
	}
	clientPublic := new(big.Int).SetBytes(receivedBytes)
	p := big.NewInt(23)
	g := big.NewInt(5)
	privateValue, err := rand.Int(rand.Reader, big.NewInt(20))
	if err != nil {
		panic(err)
	}
	privateValue.Add(privateValue, big.NewInt(2))
	serverPublic := dh.PublicValue(p, g, privateValue)
	err = wire.WriteFrame(conn, serverPublic.Bytes())
	if err != nil {
		panic(err)
	}
	secretValue := dh.SharedSecret(clientPublic, privateValue, p)
	fmt.Println(secretValue)
	fmt.Println("Client connected!")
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
		fmt.Println("Received:", string(message))
		err = wire.WriteFrame(conn, []byte("ACK: "+string(message)))
		if err != nil {
			fmt.Println("Write error:", err) //Not panic used as a possible case is connection closing abruptly, leading to a writer error but this is not sufficient a reason to close the entire server
			break
		}
	}

}
