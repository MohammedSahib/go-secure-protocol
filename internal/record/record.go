package record

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
)

func NewAES_GCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
func EncryptRecord(gcm cipher.AEAD, seq uint64, plaintext []byte) []byte {
	nonce := make([]byte, 12)
	binary.BigEndian.PutUint64(nonce[4:], seq)

	cipherText := gcm.Seal(nil, nonce, plaintext, nonce[4:])
	record := append(nonce[4:12:12], cipherText...)
	return record
}
func DecryptRecord(gcm cipher.AEAD, expectedSeq uint64, record []byte) ([]byte, error) {
	if len(record) < 8+gcm.Overhead() {
		return nil, fmt.Errorf("record too short")
	}
	seq := binary.BigEndian.Uint64(record[:8])
	if seq != expectedSeq {
		return nil, fmt.Errorf("Unexpected sequence number: got %d, should have been %d", seq, expectedSeq)
	}
	nonce := make([]byte, 12)
	binary.BigEndian.PutUint64(nonce[4:], seq)

	plainText, err := gcm.Open(nil, nonce, record[8:], record[:8])
	if err != nil {
		return nil, fmt.Errorf("record authentication and decryptiton failed: %w", err)
	}
	return plainText, err

}
