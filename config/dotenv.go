package config

import (
	"os"
	"strings"
)

// LoadDotEnv reads KEY=VALUE pairs from path into the process environment and
// returns how many variables were applied. Existing variables always win, so a
// real shell export (or docker-compose env) is never overridden by the file.
// Missing files are not an error: .env is optional.
func LoadDotEnv(path string) (int, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	applied := 0
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		if _, exists := os.LookupEnv(key); exists {
			continue
		}
		if err := os.Setenv(key, value); err != nil {
			continue
		}
		applied++
	}
	return applied, nil
}
