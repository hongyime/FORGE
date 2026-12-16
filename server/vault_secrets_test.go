package server

import (
	"testing"

	"forge/db"
)

func TestSealedPrefixMatchesDB(t *testing.T) {
	if sealedValuePrefix != db.SealedSecretPrefix {
		t.Fatalf("server prefix %q != db prefix %q", sealedValuePrefix, db.SealedSecretPrefix)
	}
}
