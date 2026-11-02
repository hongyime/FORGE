package db

import "testing"

func TestFindingSeverityCountsForTask(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { d.Close() })

	task, err := d.CreateTask("finding-severity-counts", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	for _, severity := range []string{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, "unknown"} {
		if _, err := d.AddFinding(task.ID, 0, "sev-test", "", severity, "summary", "", "test", nil); err != nil {
			t.Fatalf("AddFinding(%s): %v", severity, err)
		}
	}

	got, err := d.FindingSeverityCountsForTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := FindingSeverityCounts{Critical: 1, High: 1, Medium: 1, Low: 1}
	if got != want {
		t.Fatalf("counts=%+v, want %+v (unknown severity must be excluded)", got, want)
	}
}
