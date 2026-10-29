package db

import "testing"

func TestTargetContained(t *testing.T) {
	tests := []struct {
		name         string
		originTarget string
		targets      []string
		want         bool
	}{
		{
			name:         "exact on-list target is allowed",
			originTarget: "example.com",
			targets:      []string{"example.com", "api.example.com"},
			want:         true,
		},
		{
			name:         "off-list target is rejected",
			originTarget: "evil.example",
			targets:      []string{"example.com"},
			want:         false,
		},
		{
			name:         "auto-added discovered target is allowed",
			originTarget: "scan-1.example.com",
			targets:      []string{"example.com", "scan-1.example.com"},
			want:         true,
		},
		{
			name:         "credential URL matches its hostname target",
			originTarget: "https://app.example.com/login",
			targets:      []string{"app.example.com"},
			want:         true,
		},
		{
			name:         "case and trailing dot are normalised",
			originTarget: "App.Example.COM.",
			targets:      []string{"app.example.com"},
			want:         true,
		},
		{
			name:         "host:port matches bare host",
			originTarget: "app.example.com:8443",
			targets:      []string{"app.example.com"},
			want:         true,
		},
		{
			name:         "empty origin is rejected",
			originTarget: "   ",
			targets:      []string{"example.com"},
			want:         false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := TargetContained(tc.originTarget, tc.targets); got != tc.want {
				t.Fatalf("TargetContained(%q, %v)=%v, want %v", tc.originTarget, tc.targets, got, tc.want)
			}
			d := EvaluateContainment(tc.originTarget, tc.targets)
			if d.Allowed != tc.want {
				t.Fatalf("EvaluateContainment allowed=%v, want %v", d.Allowed, tc.want)
			}
			if !d.Allowed && d.Reason == "" {
				t.Fatal("rejection must carry a reason")
			}
		})
	}
}

func TestTargetContainedAutoAddedAsset(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()

	task, err := d.CreateTask("containment-test", "containment-test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := d.DeleteTaskCascade(task.ID, true, true); err != nil {
			t.Errorf("cleanup task: %v", err)
		}
	}()

	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{
		Domain: "containment-test.example", TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = assetID

	ok, err := d.Assets().TargetContained(task.ID, "containment-test.example")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("auto-added target must be contained")
	}
	ok, err = d.Assets().TargetContained(task.ID, "outside.example")
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("off-list target must be rejected")
	}
}
