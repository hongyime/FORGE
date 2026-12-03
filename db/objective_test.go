package db

import "testing"

func TestEvaluateObjective(t *testing.T) {
	tests := []struct {
		name      string
		objective Objective
		state     ObjectiveState
		wantMet   bool
	}{
		{
			name:      "default met when every asset has one confirmed high finding",
			objective: DefaultObjective(),
			state: ObjectiveState{Assets: []ObjectiveAssetState{
				{AssetID: 1, ConfirmedAtLeast: 1},
				{AssetID: 2, ConfirmedAtLeast: 2},
			}},
			wantMet: true,
		},
		{
			name:      "not met when one asset has no confirmed finding",
			objective: DefaultObjective(),
			state: ObjectiveState{Assets: []ObjectiveAssetState{
				{AssetID: 1, ConfirmedAtLeast: 1},
				{AssetID: 2, ConfirmedAtLeast: 0},
			}},
			wantMet: false,
		},
		{
			name:      "not met when no assets exist",
			objective: DefaultObjective(),
			state:     ObjectiveState{},
			wantMet:   false,
		},
		{
			name:      "critical threshold ignores high-only progress",
			objective: Objective{MinSeverity: SeverityCritical, PerAsset: 1},
			state:     ObjectiveState{Assets: []ObjectiveAssetState{{AssetID: 1, ConfirmedAtLeast: 0}}},
			wantMet:   false,
		},
		{
			name:      "per-asset two requires two confirmed findings",
			objective: Objective{MinSeverity: SeverityHigh, PerAsset: 2},
			state:     ObjectiveState{Assets: []ObjectiveAssetState{{AssetID: 1, ConfirmedAtLeast: 1}}},
			wantMet:   false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := EvaluateObjective(tc.objective, tc.state)
			if got.Met != tc.wantMet {
				t.Fatalf("Met=%v, want %v (reason=%q)", got.Met, tc.wantMet, got.Reason)
			}
			if got.Reason == "" {
				t.Fatal("reason must not be empty")
			}
		})
	}
}

func TestObjectiveBannerCVEStaysUnmet(t *testing.T) {
	obj := Objective{MinSeverity: SeverityLow, PerAsset: 1}
	bannerOnly := ObjectiveState{
		Assets:        []ObjectiveAssetState{{AssetID: 1, ConfirmedAtLeast: 1}},
		OnlyBannerCVE: true,
		FootholdFact:  false,
	}
	if res := EvaluateObjective(obj, bannerOnly); res.Met {
		t.Fatalf("banner-cve only without a foothold must be unmet: %+v", res)
	}

	withFoothold := bannerOnly
	withFoothold.FootholdFact = true
	if res := EvaluateObjective(obj, withFoothold); !res.Met {
		t.Fatalf("banner-cve with a foothold fact must be met: %+v", res)
	}
}

func TestParseObjectiveDefaults(t *testing.T) {
	got := ParseObjective(nil)
	want := DefaultObjective()
	if got != want {
		t.Fatalf("ParseObjective(nil)=%+v, want %+v", got, want)
	}
	got = ParseObjective([]byte(`{"min_severity":"critical"}`))
	if got.MinSeverity != SeverityCritical || got.PerAsset != 1 {
		t.Fatalf("partial objective not normalized: %+v", got)
	}
	got = ParseObjective([]byte(`{"per_asset":-4,"min_severity":"bogus"}`))
	if got.PerAsset != 1 || got.MinSeverity != SeverityHigh {
		t.Fatalf("invalid objective not normalized: %+v", got)
	}
}

func TestParseObjectiveIgnoresRiskBudgetKeys(t *testing.T) {
	// The risk budget is not implemented; stored objectives that still carry the
	// keys must decode and normalize without error.
	got := ParseObjective([]byte(`{"risk_budget":3,"risk_spent":2,"min_severity":"critical"}`))
	if got.MinSeverity != SeverityCritical || got.PerAsset != 1 {
		t.Fatalf("risk-budget keys must be ignored: %+v", got)
	}
}

func TestTaskObjectiveExcludesHaltedAssets(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()

	task, err := d.CreateTask("objective-halted-test", "objective-halted-test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := d.DeleteTaskCascade(task.ID, true, true); err != nil {
			t.Errorf("cleanup task: %v", err)
		}
	}()

	normalID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{
		Domain: "objective-normal.example", TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	haltedID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{
		Domain: "objective-halted.example", TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.AddFinding(task.ID, 0, "XSS", "covered", SeverityHigh, "s", "e", "w", []int64{normalID}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE assets SET tripwire_state=$1 WHERE id=$2`,
		AssetStateTripwireSuspect, haltedID); err != nil {
		t.Fatal(err)
	}

	_, res, err := d.EvaluateTaskObjective(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Met {
		t.Fatalf("halted asset must not block the objective: %+v", res)
	}
}
