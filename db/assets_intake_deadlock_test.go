package db

import (
	"fmt"
	"testing"
)

func TestIntakeAssetUpsertAvoidsTaskDeleteDeadlock(t *testing.T) {
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTask("intake deadlock fixture", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	domain := fmt.Sprintf("intake-deadlock-%d.example.test", task.ID)
	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: domain, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := d.Exec(`DROP TRIGGER IF EXISTS trg_intake_deadlock_pause ON assets`); err != nil {
			t.Error(err)
		}
		if _, err := d.Exec(`DROP FUNCTION IF EXISTS intake_deadlock_pause()`); err != nil {
			t.Error(err)
		}
		if err := d.DeleteTask(task.ID); err != nil {
			t.Error(err)
		}
		if _, err := d.Exec(`DELETE FROM assets WHERE id=$1`, assetID); err != nil {
			t.Error(err)
		}
	})
	if _, err := d.Exec(`DELETE FROM task_asset_links WHERE task_id=$1 AND asset_id=$2`, task.ID, assetID); err != nil {
		t.Fatal(err)
	}

	const pauseLock = int64(737382736)
	if _, err := d.Exec(`DROP TRIGGER IF EXISTS trg_intake_deadlock_pause ON assets`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DROP FUNCTION IF EXISTS intake_deadlock_pause()`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(fmt.Sprintf(`
CREATE FUNCTION intake_deadlock_pause() RETURNS trigger AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(%d);
    RETURN NEW;
END;
$$ LANGUAGE plpgsql`, pauseLock)); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(fmt.Sprintf(`
CREATE TRIGGER trg_intake_deadlock_pause BEFORE UPDATE ON assets
FOR EACH ROW WHEN (OLD.id=%d)
EXECUTE FUNCTION intake_deadlock_pause()`, assetID)); err != nil {
		t.Fatal(err)
	}

	pauseTx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pauseTx.Exec(`SELECT pg_advisory_xact_lock($1)`, pauseLock); err != nil {
		_ = pauseTx.Rollback()
		t.Fatal(err)
	}

	deleter, deleterPID := openTaskDeleteTestDB(t, dsn)
	deleteTx, err := deleter.Begin()
	if err != nil {
		_ = pauseTx.Rollback()
		t.Fatal(err)
	}
	if _, err := deleteTx.Exec(`SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, task.ID); err != nil {
		_ = deleteTx.Rollback()
		_ = pauseTx.Rollback()
		t.Fatal(err)
	}

	writer, writerPID := openTaskDeleteTestDB(t, dsn)
	writerDone := make(chan error, 1)
	go func() {
		_, err := writer.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: domain})
		writerDone <- err
	}()
	if err := waitForBackendBlock(d, writerPID, writerDone); err != nil {
		_ = deleteTx.Rollback()
		_ = pauseTx.Rollback()
		t.Fatal(err)
	}

	deleteDone := make(chan error, 1)
	go func() {
		_, err := deleteTx.Exec(`LOCK TABLE assets IN SHARE ROW EXCLUSIVE MODE`)
		deleteDone <- err
	}()
	if err := waitForBackendBlock(d, deleterPID, deleteDone); err != nil {
		_ = deleteTx.Rollback()
		_ = pauseTx.Rollback()
		t.Fatal(err)
	}
	if err := pauseTx.Rollback(); err != nil {
		_ = deleteTx.Rollback()
		t.Fatal(err)
	}
	if err := waitForTaskDeleteResult(writerDone); err != nil {
		_ = deleteTx.Rollback()
		t.Fatal(err)
	}
	if err := waitForTaskDeleteResult(deleteDone); err != nil {
		_ = deleteTx.Rollback()
		t.Fatal(err)
	}
	if err := deleteTx.Rollback(); err != nil {
		t.Fatal(err)
	}
}
