package db

import "testing"

func TestLogCursorQueries(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	first, err := d.InsertLog("info", "cursor", "first")
	if err != nil {
		t.Fatal(err)
	}
	second, err := d.InsertLog("info", "cursor", "second")
	if err != nil {
		t.Fatal(err)
	}
	third, err := d.InsertLog("warn", "cursor", "third")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.Exec(`DELETE FROM server_logs WHERE id IN ($1, $2, $3)`, first, second, third)
		_ = d.Close()
	}()
	oldest, err := d.OldestLogID()
	if err != nil || oldest == 0 || oldest > first {
		t.Fatalf("OldestLogID() = (%d, %v), want a retained ID at or before %d", oldest, err, first)
	}
	logs, err := d.ListLogsAfter(first, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 2 || logs[0].ID != second || logs[1].ID != third {
		t.Fatalf("ListLogsAfter(%d) = %#v, want IDs %d, %d", first, logs, second, third)
	}
}
