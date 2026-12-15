package main

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"net"

	"example.com/Cryptographic-protocol-Lab/internal/dh"
	"example.com/Cryptographic-protocol-Lab/internal/wire"
)

func main() {
	p := big.NewInt(23)
	g := big.NewInt(5)
	mitmPrivate, err := rand.Int(rand.Reader, big.NewInt(20))
	if err != nil {
		panic(err)
	}
	mitmPrivate.Add(mitmPrivate, big.NewInt(2))
	mitmPublic := dh.PublicValue(p, g, mitmPrivate)

	listener, err := net.Listen("tcp", "127.0.0.1:9000")
	if err != nil {
		panic(err)
	}
	defer listener.Close()
	conn, err := listener.Accept()
	if err != nil {
		panic(err)
	}
	defer conn.Close()

	fmt.Println("Client connected:", conn.RemoteAddr())
	serverConn, err := net.Dial("tcp", "127.0.0.1:9001")
	if err != nil {
		panic(err)
	}
	defer serverConn.Close()
	err = wire.WriteFrame(serverConn, mitmPublic.Bytes())
	if err != nil {
		panic(err)
	}
	fmt.Println("Sent substituted public value: ", mitmPublic)
	receivedBytes, err := wire.ReadFrame(conn)
	clientPublic := new(big.Int).SetBytes(receivedBytes)
	fmt.Println(clientPublic)
	err = wire.WriteFrame(conn, mitmPublic.Bytes())
	if err != nil {
		panic(err)
	}

	receivedBytes, err = wire.ReadFrame(serverConn)
	if err != nil {
		panic(err)
	}
	serverPublic := new(big.Int).SetBytes(receivedBytes)
	fmt.Println("Intercepted serverPublic value -> ", serverPublic)
	sharedKeyWithServer := dh.SharedSecret(serverPublic, mitmPrivate, p)
	sharedKeyWithClient := dh.SharedSecret(clientPublic, mitmPrivate, p)
	fmt.Println("Shared Secret with server -> ", sharedKeyWithServer)
	fmt.Println("Shared secret with client -> ", sharedKeyWithClient)
	for {
		message, err := wire.ReadFrame(conn)
		if err != nil {
			fmt.Println("Client read ended:", err)
			break
		}
		fmt.Println("Intercepted messaage: ", string(message))
		err = wire.WriteFrame(serverConn, message)
		if err != nil {
			fmt.Println("Server write ended:", err)
			break
		}
		receivedBytes, err = wire.ReadFrame(serverConn)
		if err != nil {
			fmt.Println("Server read ended:", err)
			break
		}
		err = wire.WriteFrame(conn, receivedBytes)
		if err != nil {
			fmt.Println("Client forwarding/write done:", err)
			break
		}

	}
}
