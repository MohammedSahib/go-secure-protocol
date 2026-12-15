package main

import (
	"fmt"
	"net"

	"example.com/Cryptographic-protocol-Lab/internal/wire"
)

func main() {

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
	clientPublicBytes, err := wire.ReadFrame(conn)
	if err != nil {
		panic(err)
	}
	err = wire.WriteFrame(serverConn, clientPublicBytes)
	if err != nil {
		panic(err)
	}
	fmt.Println("Forwarded client public Key")

	serverPublicBytes, err := wire.ReadFrame(serverConn)
	if err != nil {
		panic(err)
	}
	if len(serverPublicBytes) != 32 {
		panic("Invalid X25519 public key length")
	}
	//modify one bit from server public key
	serverPublicBytes[0] ^= 0x01
	err = wire.WriteFrame(conn, serverPublicBytes)
	if err != nil {
		panic(err)
	}
	fmt.Println("Forwarded modified server public key")
	serverSignature, err := wire.ReadFrame(serverConn)
	if err != nil {
		panic(err)
	}
	err = wire.WriteFrame(conn, serverSignature)
	if err != nil {
		panic(err)
	}
	fmt.Println("Forwarded server original signature")

}
