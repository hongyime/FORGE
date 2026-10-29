package server

import (
	"strings"
	"testing"

	"forge/db"
)

func TestTripwireEvidenceFromOpsecSignals(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	task, err := m.CreateTask("opsec fixture", "opsec fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{DeleteAssets: true}) })

	taskID := mustTaskID(t, task.ID)
	assetID, err := m.pg.Assets().UpsertIP(db.UpsertIPReq{IP: "203.0.113.88", TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}

	e := NewEngine(m)
	assessment := OpsecAssessment{
		Honeytoken: HoneytokenVerdict{
			Suspect: true,
			Reasons: []string{"path matches decoy marker canary"},
		},
		Service: HoneypotVerdict{
			Suspect: true,
			Score:   160,
			Reasons: []string{"Cowrie/Kippo SSH fingerprint ssh-2.0-openssh_6.0p1 debian-4+deb7u2"},
		},
	}
	results, err := e.RecordOpsecAssessment(task, assetID, assessment)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 {
		t.Fatalf("recorded %d signals, want 2", len(results))
	}
	if results[0].State != db.AssetStateTripwireSuspect || !results[0].Changed {
		t.Fatalf("first signal result = %+v, want tripwire_suspect", results[0])
	}
	if results[1].State != db.AssetStateExcluded {
		t.Fatalf("second signal result = %+v, want excluded", results[1])
	}

	var state string
	if err := m.pg.QueryRow(`SELECT tripwire_state FROM assets WHERE id=$1`, assetID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != db.AssetStateExcluded {
		t.Fatalf("asset state = %q, want %q", state, db.AssetStateExcluded)
	}

	var evidence string
	if err := m.pg.QueryRow(
		`SELECT evidence FROM findings WHERE task_id=$1 AND vulnclass=$2 ORDER BY id LIMIT 1`,
		taskID, db.TripwireFindingVulnClass).Scan(&evidence); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"canary", "Cowrie/Kippo SSH fingerprint"} {
		if !strings.Contains(evidence, want) {
			t.Fatalf("finding evidence missing %q: %q", want, evidence)
		}
	}
	t.Logf("finding evidence: %q", evidence)
	t.Logf("tripwire results: %+v", results)

	var facts int
	if err := m.pg.QueryRow(
		`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND payload->>'tripwire_suspect'='true'`,
		task.ExpID).Scan(&facts); err != nil {
		t.Fatal(err)
	}
	if facts != 2 {
		t.Fatalf("tripwire facts = %d, want 2", facts)
	}

	acts, _, err := task.Store.ActivityList(nil, 0, 200)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range acts {
		if a.Worker == "opsec" && a.Kind == "tripwire" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("no opsec tripwire activity recorded")
	}
}

func TestTripwireEvidenceRedactsRawCredentials(t *testing.T) {
	in := strings.Join([]string{
		"password=hunter2",
		"AKIAABCDEFGHIJKLMNOP",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIEsecret\n-----END RSA PRIVATE KEY-----",
	}, " ")
	out := redactOpsecEvidence(in)
	for _, raw := range []string{"hunter2", "AKIAABCDEFGHIJKLMNOP", "MIIEsecret"} {
		if strings.Contains(out, raw) {
			t.Fatalf("redacted evidence still contains %q: %q", raw, out)
		}
	}
	if !strings.Contains(out, "<redacted") {
		t.Fatalf("redaction left no marker: %q", out)
	}
}
