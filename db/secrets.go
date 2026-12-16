package db

import (
	"errors"
	"strings"
)

// SealedSecretPrefix marks a credential stored sealed by the server vault.
// The server asserts it matches its own prefix in a test.
const SealedSecretPrefix = "enc:"

// SecretCodec seals and opens credentials at the persistence boundary. The
// server supplies it from its vault; db never owns the key.
type SecretCodec struct {
	Seal func(string) (string, error)
	Open func(string) (string, error)
}

// SetSecretCodec installs the codec used for credentials at rest.
func (d *DB) SetSecretCodec(c SecretCodec) { d.secrets.Store(&c) }

func (d *DB) codec() SecretCodec {
	if c := d.secrets.Load(); c != nil {
		return *c
	}
	return SecretCodec{}
}

func (d *DB) sealSecret(plain string) (string, error) {
	if plain == "" || strings.HasPrefix(plain, SealedSecretPrefix) {
		return plain, nil
	}
	c := d.codec()
	if c.Seal == nil {
		return plain, nil
	}
	return c.Seal(plain)
}

func (d *DB) openSecret(stored string) (string, error) {
	if stored == "" || !strings.HasPrefix(stored, SealedSecretPrefix) {
		return stored, nil
	}
	c := d.codec()
	if c.Open == nil {
		return "", errors.New("db: credential is sealed but no vault codec is configured")
	}
	return c.Open(stored)
}

// SealLegacyAPIKeys seals plaintext api_key rows in place and reports how many
// it changed. It is idempotent and a no-op without a codec.
func (d *DB) SealLegacyAPIKeys() (int, error) {
	if d.codec().Seal == nil {
		return 0, nil
	}
	rows, err := d.Query(`SELECT id, api_key FROM llm_profiles
WHERE COALESCE(api_key,'') <> '' AND api_key NOT LIKE $1`, SealedSecretPrefix+"%")
	if err != nil {
		return 0, err
	}
	type legacy struct {
		id  int64
		key string
	}
	var found []legacy
	for rows.Next() {
		var l legacy
		if err := rows.Scan(&l.id, &l.key); err != nil {
			rows.Close()
			return 0, err
		}
		found = append(found, l)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	sealed := 0
	for _, l := range found {
		key, err := d.sealSecret(l.key)
		if err != nil {
			return sealed, err
		}
		if _, err := d.Exec(`UPDATE llm_profiles SET api_key=$2 WHERE id=$1 AND api_key=$3`, l.id, key, l.key); err != nil {
			return sealed, err
		}
		sealed++
	}
	return sealed, nil
}
