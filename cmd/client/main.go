package main

import (
	"bytes"
	"fmt"

	"example.com/Cryptographic-protocol-Lab/internal/wire"
)

func main() {
	// Your test code goes right inside main()
	buffer := new(bytes.Buffer)

	err := wire.WriteFrame(buffer, []byte("HELLO"))
	if err != nil {
		panic(err)
	}

	message, err := wire.ReadFrame(buffer)
	if err != nil {
		panic(err)
	}

	fmt.Println(string(message)) // Prints: HELLO
}
