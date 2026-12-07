package main

import (
	"fmt"
	"net"

	"example.com/Cryptographic-protocol-Lab/internal/wire"
)

func main() {
	conn, err := net.Dial("tcp", "127.0.0.1:9000")
	if err != nil {
		panic(err)
	}
	defer conn.Close()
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
