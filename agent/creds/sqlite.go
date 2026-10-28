package creds

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"

	_ "modernc.org/sqlite"
)

func readLoginRows(ctx context.Context, dbPath string) ([]loginRow, error) {
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath)+"?mode=ro")
	if err != nil {
		return nil, errors.New("open failed")
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	var tables int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='logins'").Scan(&tables); err != nil {
		return nil, errors.New("schema unreadable")
	}
	if tables == 0 {
		return nil, errors.New("no logins table")
	}
	column, err := passwordColumn(ctx, db)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, "SELECT origin_url, username_value, "+column+" FROM logins")
	if err != nil {
		return nil, errors.New("query failed")
	}
	defer rows.Close()
	var out []loginRow
	for rows.Next() {
		var origin, username sql.NullString
		var password []byte
		if err := rows.Scan(&origin, &username, &password); err != nil {
			return out, errors.New("row unreadable")
		}
		out = append(out, loginRow{origin: origin.String, password: password})
	}
	if err := rows.Err(); err != nil {
		return out, errors.New("query failed")
	}
	return out, nil
}

func passwordColumn(ctx context.Context, db *sql.DB) (string, error) {
	rows, err := db.QueryContext(ctx, "PRAGMA table_info(logins)")
	if err != nil {
		return "", errors.New("schema unreadable")
	}
	defer rows.Close()
	value, encrypted := false, false
	for rows.Next() {
		var (
			cid, notNull, pk int
			name, ctype      string
			defaultValue     sql.NullString
		)
		if err := rows.Scan(&cid, &name, &ctype, &notNull, &defaultValue, &pk); err != nil {
			return "", errors.New("schema unreadable")
		}
		switch name {
		case "password_value":
			value = true
		case "password_encrypted":
			encrypted = true
		}
	}
	if err := rows.Err(); err != nil {
		return "", errors.New("schema unreadable")
	}
	switch {
	case value:
		return "password_value", nil
	case encrypted:
		return "password_encrypted", nil
	}
	return "", errors.New("no password column")
}
