package creds

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha1"
	"errors"
	"fmt"

	"golang.org/x/crypto/pbkdf2"
)

const chromiumSalt = "saltysalt"

var errBrowserUnsupported = errors.New("browser store decryption not implemented on this platform")

func chromiumKey(secret string, iterations int) []byte {
	return pbkdf2.Key([]byte(secret), []byte(chromiumSalt), iterations, 16, sha1.New)
}

func decryptChromiumCBC(key, blob []byte) (string, error) {
	if len(blob) < 3+aes.BlockSize {
		return "", errors.New("password blob too short")
	}
	scheme := string(blob[:3])
	if scheme != "v10" && scheme != "v11" {
		if scheme == "v20" {
			return "", fmt.Errorf("%w v20", errUnsupportedScheme)
		}
		return "", errors.New("unsupported password scheme")
	}
	ciphertext := blob[3:]
	if len(ciphertext)%aes.BlockSize != 0 {
		return "", errors.New("ciphertext is not block aligned")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", errors.New("cipher unavailable")
	}
	iv := make([]byte, aes.BlockSize)
	for i := range iv {
		iv[i] = 0x20
	}
	plain := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, ciphertext)
	plain, err = unpadPKCS7(plain)
	if err != nil {
		return "", errors.New("decrypt failed")
	}
	return string(plain), nil
}

func unpadPKCS7(b []byte) ([]byte, error) {
	if len(b) == 0 {
		return nil, errors.New("empty plaintext")
	}
	n := int(b[len(b)-1])
	if n == 0 || n > aes.BlockSize || n > len(b) {
		return nil, errors.New("invalid padding")
	}
	for _, v := range b[len(b)-n:] {
		if int(v) != n {
			return nil, errors.New("invalid padding")
		}
	}
	return b[:len(b)-n], nil
}
