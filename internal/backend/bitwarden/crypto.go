package bitwarden

// Bitwarden EncryptionType 2: AES-256-CBC with PKCS#7 padding, then HMAC-SHA256 over
// IV and ciphertext. Vault items and the Desktop IPC channel both use it.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

// errIntegrity is a failed MAC: the key does not belong to the data.
var errIntegrity = errors.New("message integrity check failed")

// sealCBCHMAC encrypts plain with AES-256-CBC (PKCS#7) under key[:32] and returns the
// IV, ciphertext, and HMAC-SHA256(key[32:], iv|ciphertext): Bitwarden EncryptionType 2.
func sealCBCHMAC(key, plain []byte) (iv, ct, mac []byte, err error) {
	if len(key) != 64 {
		return nil, nil, nil, errors.New("key must be 64 bytes")
	}
	block, err := aes.NewCipher(key[:32])
	if err != nil {
		return nil, nil, nil, err
	}
	iv = make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, nil, nil, err
	}
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	ct = append(bytes.Clone(plain), bytes.Repeat([]byte{byte(pad)}, pad)...)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, ct)
	return iv, ct, cbcMAC(key[32:], iv, ct), nil
}

// openCBCHMAC verifies the MAC, then decrypts and unpads.
func openCBCHMAC(key, iv, ct, mac []byte) ([]byte, error) {
	if len(key) != 64 {
		return nil, errors.New("key must be 64 bytes")
	}
	if !hmac.Equal(mac, cbcMAC(key[32:], iv, ct)) {
		return nil, errIntegrity
	}
	if len(iv) != aes.BlockSize || len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
		return nil, errors.New("malformed ciphertext")
	}
	block, err := aes.NewCipher(key[:32])
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, ct)
	pad := int(plain[len(plain)-1])
	if pad == 0 || pad > aes.BlockSize || !bytes.Equal(plain[len(plain)-pad:], bytes.Repeat([]byte{byte(pad)}, pad)) {
		return nil, errors.New("bad padding")
	}
	return plain[:len(plain)-pad], nil
}

func cbcMAC(key, iv, ct []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(iv)
	h.Write(ct)
	return h.Sum(nil)
}
