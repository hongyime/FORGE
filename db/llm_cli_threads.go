package db

import (
	"database/sql"
)

// CLI resumable-session thread anchor (decision 6 / work package C): profile x
// session key -> CLI thread ID. The adapter calls SaveCLIThread immediately on
// the first thread.started event, before the turn completes. After a process
// interruption the session can resume; persistence failure falls back to an
// in-memory cache and a fresh thread.

// SaveCLIThread upserts the CLI thread anchor for one (profile, session). The
// updated_at stamp exists for diagnostics only -- resume eligibility is decided
// by message-prefix equality at the adapter layer, never by recency.
func (d *DB) SaveCLIThread(profileID int64, sessionKey, threadID string) error {
	if threadID == "" || sessionKey == "" {
		return nil // nothing to anchor; keep the table free of empty keys
	}
	_, err := d.Exec(`INSERT INTO llm_cli_threads(profile_id, session_key, thread_id, updated_at)
VALUES ($1,$2,$3,now())
ON CONFLICT (profile_id, session_key) DO UPDATE SET thread_id=EXCLUDED.thread_id, updated_at=now()`,
		profileID, sessionKey, threadID)
	return err
}

// CLIThread returns the anchored thread id for one (profile, session).
// ok=false when no anchor exists yet (first call of a fresh session).
func (d *DB) CLIThread(profileID int64, sessionKey string) (threadID string, ok bool, err error) {
	err = d.QueryRow(`SELECT thread_id FROM llm_cli_threads WHERE profile_id=$1 AND session_key=$2`,
		profileID, sessionKey).Scan(&threadID)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return threadID, true, nil
}
