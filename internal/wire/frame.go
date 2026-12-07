package wire

import (
	"encoding/binary"
	"fmt"
	"io"
)

const MaxFrameSize = 65536

func WriteFrame(w io.Writer, payload []byte) error {
	payloadLength := uint32(len(payload))
	if payloadLength > MaxFrameSize {
		return fmt.Errorf("Payload of size %d exceeds max frame size %d", len(payload), MaxFrameSize)

	}
	header := make([]byte, 4)
	binary.BigEndian.PutUint32(header, payloadLength)
	if _, err := w.Write(header); err != nil {
		return err
	}
	if _, err := w.Write(payload); err != nil {
		return err
	}
	return nil
}

func ReadFrame(r io.Reader) ([]byte, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, err
	}
	payloadLength := binary.BigEndian.Uint32(header)
	if payloadLength > MaxFrameSize {
		return nil, fmt.Errorf("The payload size %d is larger than the maximum frame size %d", payloadLength, MaxFrameSize)
	}
	payload := make([]byte, payloadLength)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil

}
