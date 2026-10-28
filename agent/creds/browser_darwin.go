//go:build darwin

package creds

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const chromiumMacIterations = 1003

func platformSupportsBrowser() bool { return true }

func unwrapBrowserKey(_ []byte, browser string) ([]byte, error) {
	secret, err := keychainSecret(browser)
	if err != nil {
		return nil, err
	}
	return chromiumKey(secret, chromiumMacIterations), nil
}

func keychainSecret(browser string) (string, error) {
	service := "Chrome Safe Storage"
	switch browser {
	case "edge":
		service = "Microsoft Edge Safe Storage"
	case "brave":
		service = "Brave Safe Storage"
	case "chromium":
		service = "Chromium Safe Storage"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/security", "find-generic-password", "-w", "-s", service).Output()
	if err != nil {
		return "", fmt.Errorf("keychain %q: unavailable", service)
	}
	secret := strings.TrimRight(string(out), "\r\n")
	if secret == "" {
		return "", fmt.Errorf("keychain %q: empty secret", service)
	}
	return secret, nil
}

func decryptBrowserPassword(key, blob []byte) (string, error) {
	return decryptChromiumCBC(key, blob)
}

func dpapiProtect([]byte) ([]byte, error) { return nil, errBrowserUnsupported }

func dpapiUnprotect([]byte) ([]byte, error) { return nil, errBrowserUnsupported }
