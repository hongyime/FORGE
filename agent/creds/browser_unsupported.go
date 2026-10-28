//go:build !windows && !darwin && !linux

package creds

func platformSupportsBrowser() bool { return false }

func unwrapBrowserKey([]byte, string) ([]byte, error) { return nil, errBrowserUnsupported }

func decryptBrowserPassword([]byte, []byte) (string, error) { return "", errBrowserUnsupported }

func dpapiProtect([]byte) ([]byte, error) { return nil, errBrowserUnsupported }

func dpapiUnprotect([]byte) ([]byte, error) { return nil, errBrowserUnsupported }
