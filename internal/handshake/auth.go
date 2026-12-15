package handshake

import (
	"fmt"
)

func SignatureData(role string, transcript []byte) ([]byte, error) {
	if !(role == "client" || role == "server") {
		return nil, fmt.Errorf("invalid role: %s", role)
	}
	data := []byte(role + "\x00")
	data = append(data, transcript...)
	return data, nil
}
