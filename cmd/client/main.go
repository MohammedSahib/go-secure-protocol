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
	conn, err := net.Dial("tcp", "127.0.0.1:9000")
	if err != nil {
		panic(err)
	}
	defer conn.Close()
	p := big.NewInt(23)
	g := big.NewInt(5)
	privateValue, err := rand.Int(rand.Reader, big.NewInt(20))
	if err != nil {
		panic(err)
	}
	privateValue.Add(privateValue, big.NewInt(2))

	publicValue := dh.PublicValue(p, g, privateValue)

	err = wire.WriteFrame(conn, publicValue.Bytes())
	if err != nil {
		panic(err)
	}
	receivedBytes, err := wire.ReadFrame(conn)
	if err != nil {
		panic(err)
	}
	serverPublic := new(big.Int).SetBytes(receivedBytes)
	secret := dh.SharedSecret(serverPublic, privateValue, p)
	fmt.Println(secret)
	messages := []string{"HELLO", "MESSAGE 2", "GOODBYE"}
	for _, message := range messages {
		err = wire.WriteFrame(conn, []byte(message))
		if err != nil {
			panic(err)
		}
		response, err := wire.ReadFrame(conn)
		if err != nil {
			panic(err)
		}
		fmt.Println(string(response))
	}

}
