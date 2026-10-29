package db

import (
	"net/url"
	"strings"
	"testing"
)

// A quote-bearing database name must come out as a single quoted identifier,
// never as raw text spliced into the DDL.
func TestCreateDatabaseStmtQuotesIdentifier(t *testing.T) {
	cases := []struct{ name, want string }{
		{"forge", `CREATE DATABASE "forge"`},
		{`we"ird`, `CREATE DATABASE "we""ird"`},
		{`x" ; DROP DATABASE postgres; --`, `CREATE DATABASE "x"" ; DROP DATABASE postgres; --"`},
	}
	for _, tc := range cases {
		if got := createDatabaseStmt(tc.name); got != tc.want {
			t.Errorf("createDatabaseStmt(%q) = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// The db name is derived from the DSN path, so a percent-encoded quote there
// must still reach the DDL as an escaped identifier.
func TestCreateDatabaseStmtFromDSNPath(t *testing.T) {
	u, err := url.Parse(`postgres://forge:pw@127.0.0.1:5432/we%22ird?sslmode=disable`)
	if err != nil {
		t.Fatal(err)
	}
	dbName := strings.TrimPrefix(u.Path, "/")
	if got := createDatabaseStmt(dbName); got != `CREATE DATABASE "we""ird"` {
		t.Fatalf("ddl = %q", got)
	}
}
