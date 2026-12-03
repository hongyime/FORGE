package server

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"forge/db"
)

// writeOperatorPack writes the operator take-home pack into dir (normally
// data/tasks/<id>/pack). It records whether the run landed a foothold, a masked
// replay of the commands the flow runners executed, the recovered credentials
// in a private file, and copies of any files the run pulled down. It makes no
// model call and never prints a secret to a log.
//
//   - footholdKind is "" for no foothold, otherwise "credential" or "session".
//   - commands is the ordered replay; files[i], when present, is the artifact
//     command i produced.
//   - creds rows are {protocol, user, secret, where}; a secret is masked as
//     {cred-N} (1-based) everywhere it appears in the replay.
func writeOperatorPack(dir string, footholdKind string, commands []string, creds [][4]string, files []string) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}

	var readme strings.Builder
	if strings.TrimSpace(footholdKind) == "" {
		readme.WriteString("foothold=absent\n")
	} else {
		readme.WriteString("foothold=present kind=" + footholdKind + "\n")
	}

	var retrace strings.Builder
	retrace.WriteString("# Retrace\n\n")
	for i, cmd := range commands {
		masked := cmd
		for n, c := range creds {
			if secret := c[2]; secret != "" {
				masked = strings.ReplaceAll(masked, secret, fmt.Sprintf("{cred-%d}", n+1))
			}
		}
		retrace.WriteString(fmt.Sprintf("%d. %s\n", i+1, masked))
		if i >= len(files) || strings.TrimSpace(files[i]) == "" {
			continue
		}
		path := files[i]
		if _, err := os.Stat(path); err == nil {
			base := filepath.Base(path)
			if err := copyOperatorPackFile(path, filepath.Join(dir, "files", base)); err != nil {
				return "", err
			}
			retrace.WriteString(fmt.Sprintf("   output: pack/files/%s\n", base))
		} else {
			readme.WriteString("missing: " + path + "\n")
		}
	}

	var credsBuf strings.Builder
	for _, c := range creds {
		credsBuf.WriteString(strings.Join([]string{c[0], c[1], c[2], c[3]}, "\t"))
		credsBuf.WriteByte('\n')
	}

	if err := os.WriteFile(filepath.Join(dir, "retrace.md"), []byte(retrace.String()), 0o600); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(dir, "credentials.txt"), []byte(credsBuf.String()), 0o600); err != nil {
		return "", err
	}
	// README last, so any missing-file lines appended during the replay land in it.
	if err := os.WriteFile(filepath.Join(dir, "README.txt"), []byte(readme.String()), 0o600); err != nil {
		return "", err
	}
	return dir, nil
}

// operatorPackNotice returns the ready-notification message for the pack when
// at least one notification channel is enabled, or nil when none is. It builds
// no delivery and sends nothing: the report phase decides what to emit. This
// keeps the no-channel case a quiet skip, never an error.
func operatorPackNotice(dir string, channels []*db.NotificationChannel) *string {
	for _, ch := range channels {
		if ch != nil && ch.IsEnabled() {
			msg := "operator pack ready: " + dir
			return &msg
		}
	}
	return nil
}

// copyOperatorPackFile copies src to dst mode 0600, creating dst's parent 0700.
func copyOperatorPackFile(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	return os.WriteFile(dst, data, 0o600)
}
