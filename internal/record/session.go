package record

import (
	"crypto/cipher"
	"fmt"
)

type Session struct {
	sendGCM cipher.AEAD
	recvGCM cipher.AEAD
	sendSeq uint64
	recvSeq uint64
}

func NewSession(sendKey, recvKey []byte) (*Session, error) {
	sendGCM, err := NewAES_GCM(sendKey)
	if err != nil {
		return nil, err
	}
	recvGCM, err := NewAES_GCM(recvKey)
	if err != nil {
		return nil, err
	}
	return &Session{
		sendGCM: sendGCM,
		recvGCM: recvGCM,
	}, nil
}
func (s *Session) Encrypt(plainText []byte) ([]byte, error) {
	if s.sendSeq == ^uint64(0) {
		return nil, fmt.Errorf("Send sequence number exhausted")
	}
	encrypted := EncryptRecord(s.sendGCM, s.sendSeq, plainText)
	s.sendSeq++
	return encrypted, nil
}
func (s *Session) Decrypt(cipherText []byte) ([]byte, error) {
	if s.recvSeq == ^uint64(0) {
		return nil, fmt.Errorf("Received Sequence number exhausted")
	}
	decrypted, err := DecryptRecord(s.recvGCM, s.recvSeq, cipherText)
	if err != nil {
		return nil, err
	}
	s.recvSeq++
	return decrypted, err
}
