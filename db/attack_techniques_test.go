package db

import (
	"database/sql"
	"errors"
	"strings"
	"testing"
)

func TestAttackTechniqueValidation(t *testing.T) {
	// TechniqueID required
	if err := validateAttackTechnique(AttackTechnique{Tactic: "execution", Status: CapabilityCheckUnsupported}); err == nil {
		t.Fatal("expected error for empty technique_id")
	}

	// Tactic required
	if err := validateAttackTechnique(AttackTechnique{TechniqueID: "T1059", Status: CapabilityCheckUnsupported}); err == nil {
		t.Fatal("expected error for empty tactic")
	}

	// Valid statuses
	for _, status := range []string{CapabilityCheckImplemented, CapabilityCheckTested, CapabilityCheckUnsupported} {
		if err := validateAttackTechnique(AttackTechnique{TechniqueID: "T1059", Tactic: "execution", Status: status}); err != nil {
			t.Fatalf("expected valid status %q, got: %v", status, err)
		}
	}

	// Invalid status
	if err := validateAttackTechnique(AttackTechnique{TechniqueID: "T1059", Tactic: "execution", Status: "invalid_status"}); err == nil {
		t.Fatal("expected error for invalid status")
	}
}

func TestAttackTechniqueCRUD(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()

	techID := "T9999.TEST"
	_, _ = d.Exec(`DELETE FROM attack_techniques WHERE technique_id = $1`, techID)
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM attack_techniques WHERE technique_id = $1`, techID)
	})

	created, err := d.UpsertAttackTechnique(AttackTechnique{
		TechniqueID: techID,
		Name:        "Test In-Memory Technique",
		Tactic:      "execution,defense-evasion",
		Status:      CapabilityCheckUnsupported,
		Description: "A synthetic test technique for verification",
		URL:         "https://attack.mitre.org/techniques/T9999",
	})
	if err != nil {
		t.Fatalf("failed to upsert attack technique: %v", err)
	}
	if created.ID == 0 {
		t.Fatal("created technique has zero ID")
	}

	// Lookup technique
	got, err := d.GetAttackTechnique(techID)
	if err != nil {
		t.Fatalf("failed to get attack technique: %v", err)
	}
	if got.TechniqueID != techID || got.Tactic != "execution,defense-evasion" || got.Status != CapabilityCheckUnsupported {
		t.Fatalf("round-trip technique = %#v", got)
	}

	// Convenience lookup returning tactic + status
	tactic, status, err := d.LookupTechnique(techID)
	if err != nil {
		t.Fatalf("lookup failed: %v", err)
	}
	if tactic != "execution,defense-evasion" || status != CapabilityCheckUnsupported {
		t.Fatalf("lookup returned tactic=%q, status=%q, want execution,defense-evasion and unsupported", tactic, status)
	}

	// Update status to tested
	if err := d.UpdateAttackTechniqueStatus(techID, CapabilityCheckTested); err != nil {
		t.Fatalf("failed to update status to tested: %v", err)
	}
	tactic, status, err = d.LookupTechnique(techID)
	if err != nil || status != CapabilityCheckTested {
		t.Fatalf("after update: status=%q, err=%v, want tested", status, err)
	}

	// Update status to implemented
	if err := d.UpdateAttackTechniqueStatus(techID, CapabilityCheckImplemented); err != nil {
		t.Fatalf("failed to update status to implemented: %v", err)
	}
	_, status, _ = d.LookupTechnique(techID)
	if status != CapabilityCheckImplemented {
		t.Fatalf("after update: status=%q, want implemented", status)
	}

	// Reject invalid status update
	if err := d.UpdateAttackTechniqueStatus(techID, "unknown_status"); err == nil {
		t.Fatal("expected error for invalid status update")
	}
}

func TestLoadAttackTechniquesFromSTIXData(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()

	stixPayload := `{
		"type": "bundle",
		"id": "bundle--test-bundle",
		"objects": [
			{
				"type": "attack-pattern",
				"id": "attack-pattern--0001",
				"name": "Custom Command Injection",
				"description": "Adversary injects malicious commands",
				"revoked": false,
				"x_mitre_deprecated": false,
				"external_references": [
					{
						"source_name": "mitre-attack",
						"external_id": "T1059.999",
						"url": "https://attack.mitre.org/techniques/T1059/999"
					}
				],
				"kill_chain_phases": [
					{
						"kill_chain_name": "mitre-attack",
						"phase_name": "execution"
					}
				]
			},
			{
				"type": "attack-pattern",
				"id": "attack-pattern--revoked",
				"name": "Old Revoked Technique",
				"revoked": true,
				"external_references": [
					{
						"source_name": "mitre-attack",
						"external_id": "T9998"
					}
				]
			}
		]
	}`

	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM attack_techniques WHERE technique_id IN ('T1059.999', 'T9998')`)
	})

	count, err := d.LoadAttackTechniquesFromMITRECTI(strings.NewReader(stixPayload))
	if err != nil {
		t.Fatalf("LoadAttackTechniquesFromMITRECTI error: %v", err)
	}
	if count != 1 {
		t.Fatalf("loaded count = %d, want 1 (revoked should be ignored)", count)
	}

	tactic, status, err := d.LookupTechnique("T1059.999")
	if err != nil {
		t.Fatalf("lookup failed: %v", err)
	}
	if tactic != "execution" || status != CapabilityCheckUnsupported {
		t.Fatalf("got tactic=%q, status=%q, want execution and unsupported", tactic, status)
	}

	// Revoked should not have been inserted
	if _, _, err := d.LookupTechnique("T9998"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected sql.ErrNoRows for revoked technique, got %v", err)
	}
}

func TestLoadDefaultMITREAttackDataset(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()

	count, err := d.LoadDefaultAttackTechniques()
	if err != nil {
		t.Fatalf("LoadDefaultAttackTechniques error: %v", err)
	}
	if count < 500 {
		t.Fatalf("expected at least 500 techniques from MITRE dataset, got %d", count)
	}

	// Verify key techniques from ATT&CK enterprise catalog
	tests := []struct {
		techID     string
		wantTactic string
	}{
		{"T1059", "execution"},
		{"T1595", "reconnaissance"},
		{"T1485", "impact"},
		{"T1557", "credential-access,collection"},
	}

	for _, tc := range tests {
		tactic, status, err := d.LookupTechnique(tc.techID)
		if err != nil {
			t.Errorf("lookup for %s failed: %v", tc.techID, err)
			continue
		}
		if tactic != tc.wantTactic {
			t.Errorf("for %s got tactic %q, want %q", tc.techID, tactic, tc.wantTactic)
		}
		if status != CapabilityCheckUnsupported {
			t.Errorf("for %s got status %q, want %q", tc.techID, status, CapabilityCheckUnsupported)
		}
	}
}
