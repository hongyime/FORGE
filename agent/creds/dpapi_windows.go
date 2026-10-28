//go:build windows

package creds

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

const cryptProtectUIForbidden = 0x1

var (
	crypt32DLL             = syscall.NewLazyDLL("crypt32.dll")
	kernel32DLL            = syscall.NewLazyDLL("kernel32.dll")
	procCryptProtectData   = crypt32DLL.NewProc("CryptProtectData")
	procCryptUnprotectData = crypt32DLL.NewProc("CryptUnprotectData")
	procLocalFree          = kernel32DLL.NewProc("LocalFree")
)

type dataBlob struct {
	size uint32
	data *byte
}

func newDataBlob(b []byte) dataBlob {
	if len(b) == 0 {
		return dataBlob{}
	}
	return dataBlob{size: uint32(len(b)), data: &b[0]}
}

func takeBlob(blob dataBlob) []byte {
	if blob.data == nil || blob.size == 0 {
		return nil
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(blob.data)))
	out := make([]byte, blob.size)
	copy(out, unsafe.Slice(blob.data, blob.size))
	return out
}

func dpapiProtect(plain []byte) ([]byte, error) {
	in := newDataBlob(plain)
	var out dataBlob
	ret, _, callErr := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(&in)),
		0, 0, 0, 0,
		cryptProtectUIForbidden,
		uintptr(unsafe.Pointer(&out)),
	)
	runtime.KeepAlive(plain)
	if ret == 0 {
		return nil, fmt.Errorf("dpapi: protect failed: %w", callErr)
	}
	return takeBlob(out), nil
}

func dpapiUnprotect(sealed []byte) ([]byte, error) {
	in := newDataBlob(sealed)
	var out dataBlob
	ret, _, callErr := procCryptUnprotectData.Call(
		uintptr(unsafe.Pointer(&in)),
		0, 0, 0, 0,
		cryptProtectUIForbidden,
		uintptr(unsafe.Pointer(&out)),
	)
	runtime.KeepAlive(sealed)
	if ret == 0 {
		return nil, fmt.Errorf("dpapi: unprotect failed: %w", callErr)
	}
	return takeBlob(out), nil
}

func platformSupportsBrowser() bool { return true }

// unwrapBrowserKey recovers the AES-256 key Chrome/Edge keep in Local State:
// base64("DPAPI" + CryptProtectData(32-byte key)). The key lives in memory only.
func unwrapBrowserKey(localState []byte, _ string) ([]byte, error) {
	var state struct {
		OSCrypt struct {
			EncryptedKey string `json:"encrypted_key"`
		} `json:"os_crypt"`
	}
	if err := json.Unmarshal(localState, &state); err != nil {
		return nil, errors.New("local state: parse failed")
	}
	if state.OSCrypt.EncryptedKey == "" {
		return nil, errors.New("local state: os_crypt.encrypted_key missing")
	}
	raw, err := base64.StdEncoding.DecodeString(state.OSCrypt.EncryptedKey)
	if err != nil {
		return nil, errors.New("local state: encrypted_key is not valid base64")
	}
	const prefix = "DPAPI"
	if len(raw) <= len(prefix) || string(raw[:len(prefix)]) != prefix {
		return nil, errors.New("local state: unsupported key wrapper")
	}
	key, err := dpapiUnprotect(raw[len(prefix):])
	if err != nil {
		return nil, errors.New("local state: DPAPI key unwrap failed")
	}
	if len(key) != 32 {
		return nil, errors.New("local state: unexpected key length")
	}
	return key, nil
}

func decryptBrowserPassword(key, blob []byte) (string, error) {
	if len(blob) < 15+16 {
		return "", errors.New("password blob too short")
	}
	scheme := string(blob[:3])
	if scheme != "v10" && scheme != "v11" {
		if scheme == "v20" {
			return "", fmt.Errorf("%w v20", errUnsupportedScheme)
		}
		return "", errors.New("unsupported password scheme")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", errors.New("cipher unavailable")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", errors.New("cipher unavailable")
	}
	plain, err := gcm.Open(nil, blob[3:15], blob[15:], nil)
	if err != nil {
		return "", errors.New("decrypt failed")
	}
	return string(plain), nil
}
