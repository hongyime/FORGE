package db

import (
	"database/sql"
)

// CLI 可恢复会话线程锚点(决策 6 / 工作包 C):profile x 会话键 -> CLI thread id.
// 适配器在首个 thread.started 事件出现时立即调用 SaveCLIThread(先于轮次完成),
// 进程中断后仍可 resume;持久化失败由调用方降级为内存缓存 + fresh thread.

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
