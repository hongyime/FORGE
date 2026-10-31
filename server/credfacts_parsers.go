package server

import (
	"path/filepath"
	"strings"
)

// Linux credential artifacts: /etc/shadow, OpenSSH/PEM private keys, and
// encrypted keyring stores. A keyring or browser database is reported as an
// encrypted store only; this parser never attempts to decrypt it. Shadow and
// private-key material is reduced to the same masked hint as every other fact.

// ParseShadow reads /etc/shadow entries. Locked or passwordless entries
// (empty, *, !, !!) are skipped because they carry no credential.
func ParseShadow(source, originTarget string, content []byte) []CredFact {
	if strings.TrimSpace(originTarget) == "" {
		return nil
	}
	sink := newCredFactSink()
	for _, raw := range strings.Split(limitCredInput(content), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 2 {
			continue
		}
		user, hash := strings.TrimSpace(fields[0]), strings.TrimSpace(fields[1])
		if user == "" || hash == "" || hash == "*" || strings.HasPrefix(hash, "!") {
			continue
		}
		sink.add(newCredFact(source, originTarget, user, "", shadowKind(hash), hash))
	}
	return sink.list()
}

// shadowKind names the crypt scheme so a reuse decision knows what it is
// dealing with without seeing the hash.
func shadowKind(hash string) string {
	switch {
	case strings.HasPrefix(hash, "$6$"):
		return "sha512crypt"
	case strings.HasPrefix(hash, "$5$"):
		return "sha256crypt"
	case strings.HasPrefix(hash, "$1$"):
		return "md5crypt"
	case strings.HasPrefix(hash, "$y$"), strings.HasPrefix(hash, "$gy$"):
		return "yescrypt"
	case strings.HasPrefix(hash, "$2a$"), strings.HasPrefix(hash, "$2b$"), strings.HasPrefix(hash, "$2y$"):
		return "bcrypt"
	}
	return "shadow-hash"
}

// ParseSSHPrivateKeys extracts every PEM/OpenSSH private-key block. The header
// and footer identify the algorithm; only the base64 body is secret material
// and only its masked hint is kept.
func ParseSSHPrivateKeys(source, originTarget string, content []byte) []CredFact {
	if strings.TrimSpace(originTarget) == "" {
		return nil
	}
	sink := newCredFactSink()
	var body []string
	inBlock := false
	for _, raw := range strings.Split(limitCredInput(content), "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(line, "-----BEGIN ") && strings.HasSuffix(line, "PRIVATE KEY-----"):
			inBlock = true
			body = body[:0]
		case inBlock && strings.HasPrefix(line, "-----END "):
			if secret := strings.Join(body, ""); secret != "" {
				sink.add(newCredFact(source, originTarget, "", "", sshKeyKind(secret), secret))
			}
			inBlock = false
		case inBlock:
			body = append(body, line)
		}
	}
	return sink.list()
}

// sshKeyKind labels the key by the RSA/EC/OpenSSH shape of the body. The body
// is base64 text, so the prefix is a stable algorithm marker, not a secret.
func sshKeyKind(body string) string {
	switch {
	case strings.HasPrefix(body, "MIIE"), strings.HasPrefix(body, "MIIJ"):
		return "ssh-rsa-private-key"
	case strings.HasPrefix(body, "LS0tLS1CRUdJTiBFQyBQUklWQVRFIEtFWQ=="):
		return "ssh-ec-private-key"
	}
	return "ssh-private-key"
}

// ParseKeyring records an encrypted keyring or browser credential database as a
// presence fact. It is explicitly not decrypted: the hint says so, and no byte
// of the store is returned.
func ParseKeyring(source, originTarget string) []CredFact {
	if strings.TrimSpace(originTarget) == "" {
		return nil
	}
	return []CredFact{{
		Source:       sanitizeCredField(source),
		Kind:         "encrypted-keyring",
		Hint:         "(encrypted store; not parsed)",
		OriginTarget: strings.TrimSpace(originTarget),
	}}
}

// isKeyringSource reports whether a path looks like a keyring or browser secret
// database, so the dispatcher can record its presence without parsing content.
func isKeyringSource(source string) bool {
	switch strings.ToLower(filepath.Base(source)) {
	case "login.keyring", "user.keystore", "key3.db", "key4.db", "logins.json", "login data":
		return true
	}
	return false
}
