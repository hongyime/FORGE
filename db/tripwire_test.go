package db

import "testing"

func TestNextTripwireState(t *testing.T) {
	defaultCfg := DefaultTripwireConfig()
	tests := []struct {
		name    string
		current string
		hits    int
		cfg     TripwireConfig
		want    string
	}{
		{name: "no suspect facts stays normal", current: AssetStateNormal, hits: 0, want: AssetStateNormal},
		{name: "first suspect fact halts the asset", current: AssetStateNormal, hits: 1, want: AssetStateTripwireSuspect},
		{name: "same hit count is idempotent", current: AssetStateTripwireSuspect, hits: 1, want: AssetStateTripwireSuspect},
		{name: "threshold escalates to excluded", current: AssetStateNormal, hits: 2, want: AssetStateExcluded},
		{name: "suspect escalates to excluded", current: AssetStateTripwireSuspect, hits: 2, want: AssetStateExcluded},
		{name: "excluded never regresses", current: AssetStateExcluded, hits: 99, want: AssetStateExcluded},
		{name: "below current state does not regress", current: AssetStateExcluded, hits: 1, want: AssetStateExcluded},
		{name: "custom threshold one excludes immediately", current: AssetStateNormal, hits: 1, cfg: TripwireConfig{SuspectThreshold: 1}, want: AssetStateExcluded},
		{name: "custom threshold three stays suspect at two", current: AssetStateNormal, hits: 2, cfg: TripwireConfig{SuspectThreshold: 3}, want: AssetStateTripwireSuspect},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			if cfg.SuspectThreshold == 0 {
				cfg = defaultCfg
			}
			if got := nextTripwireState(tc.current, tc.hits, cfg); got != tc.want {
				t.Fatalf("nextTripwireState(%q,%d)=%q, want %q", tc.current, tc.hits, got, tc.want)
			}
		})
	}
}

func TestAssetAllowsAutonomousAction(t *testing.T) {
	tests := []struct {
		state string
		want  bool
	}{
		{AssetStateNormal, true},
		{AssetStateTripwireSuspect, false},
		{AssetStateExcluded, false},
	}
	for _, tc := range tests {
		if got := AssetAllowsAutonomousAction(tc.state); got != tc.want {
			t.Errorf("AssetAllowsAutonomousAction(%q)=%v, want %v", tc.state, got, tc.want)
		}
	}
}

func TestRecordTripwireSuspectPersistsOnce(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()

	task, err := d.CreateTask("tripwire-test", "tripwire-test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := d.DeleteTaskCascade(task.ID, true, true); err != nil {
			t.Errorf("cleanup task: %v", err)
		}
	}()
	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{
		Domain: "tripwire-test.example", TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}

	first, err := d.RecordTripwireSuspect(TripwireSuspectRequest{
		TaskID: task.ID, AssetID: assetID, Reason: "honeypot banner",
	})
	if err != nil {
		t.Fatal(err)
	}
	if first.State != AssetStateTripwireSuspect || !first.Changed || first.FindingID == 0 {
		t.Fatalf("first transition = %+v", first)
	}

	second, err := d.RecordTripwireSuspect(TripwireSuspectRequest{
		TaskID: task.ID, AssetID: assetID, Reason: "second signal",
	})
	if err != nil {
		t.Fatal(err)
	}
	if second.State != AssetStateExcluded || !second.Changed {
		t.Fatalf("second transition = %+v", second)
	}
	if second.FindingID != first.FindingID {
		t.Fatalf("finding id changed: %d -> %d", first.FindingID, second.FindingID)
	}

	third, err := d.RecordTripwireSuspect(TripwireSuspectRequest{
		TaskID: task.ID, AssetID: assetID, Reason: "repeat",
	})
	if err != nil {
		t.Fatal(err)
	}
	if third.State != AssetStateExcluded || third.Changed {
		t.Fatalf("terminal state not idempotent: %+v", third)
	}

	var findings int
	if err := d.QueryRow(
		`SELECT count(*) FROM findings WHERE task_id=$1 AND vulnclass=$2`,
		task.ID, TripwireFindingVulnClass).Scan(&findings); err != nil {
		t.Fatal(err)
	}
	if findings != 1 {
		t.Fatalf("observation findings=%d, want 1", findings)
	}
}
