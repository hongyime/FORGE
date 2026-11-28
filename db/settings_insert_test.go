package db

import (
	"fmt"
	"testing"
	"time"
)

func TestInsertSettingIfAbsentDoesNotOverwrite(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	defer d.Close()

	key := fmt.Sprintf("test.insert_if_absent.%d", time.Now().UnixNano())
	defer func() { _, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, key) }()

	inserted, err := d.InsertSettingIfAbsent(key, "first")
	if err != nil {
		t.Fatal(err)
	}
	if !inserted {
		t.Fatal("\uCD5C\uCD08 \uC4F0\uAE30\uB294 inserted=true \uC5EC\uC57C \uD569\uB2C8\uB2E4")
	}

	inserted, err = d.InsertSettingIfAbsent(key, "second")
	if err != nil {
		t.Fatal(err)
	}
	if inserted {
		t.Fatal("\uD0A4\uAC00 \uC774\uBBF8 \uC788\uC73C\uBA74 inserted=false \uC5EC\uC57C \uD569\uB2C8\uB2E4")
	}

	got, ok, err := d.GetSetting(key)
	if err != nil || !ok {
		t.Fatalf("GetSetting: ok=%v err=%v", ok, err)
	}
	if got != "first" {
		t.Fatalf("\uAC12\uC774 %q \uB85C \uB36E\uC600\uC2B5\uB2C8\uB2E4. %q \uB97C \uC720\uC9C0\uD574\uC57C \uD569\uB2C8\uB2E4", got, "first")
	}
}
