//go:build linux

package creds

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

const chromiumLinuxIterations = 1

func platformSupportsBrowser() bool { return true }

func unwrapBrowserKey(_ []byte, browser string) ([]byte, error) {
	if secret, ok := libsecretSecret(browser); ok {
		return chromiumKey(secret, chromiumLinuxIterations), nil
	}
	return chromiumKey("peanuts", chromiumLinuxIterations), nil
}

func libsecretSecret(browser string) (string, bool) {
	app := "chrome"
	switch browser {
	case "edge":
		app = "microsoft-edge"
	case "brave":
		app = "brave"
	case "chromium":
		app = "chromium"
	}
	lookups := [][]string{
		{"lookup", "application", app, "xdg:schema", "chrome_libsecret_os_crypt_password_v2"},
		{"lookup", "application", app},
	}
	for _, args := range lookups {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		out, err := exec.CommandContext(ctx, "secret-tool", args...).Output()
		cancel()
		if err != nil {
			continue
		}
		if secret := strings.TrimSpace(string(out)); secret != "" {
			return secret, true
		}
	}
	return "", false
}

func decryptBrowserPassword(key, blob []byte) (string, error) {
	return decryptChromiumCBC(key, blob)
}

func dpapiProtect([]byte) ([]byte, error) { return nil, errBrowserUnsupported }

func dpapiUnprotect([]byte) ([]byte, error) { return nil, errBrowserUnsupported }
