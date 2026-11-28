package notify

import (
	"errors"
	"strings"
	"testing"
)

// TestFilterValidateEnglish checks the min_severity validation error is English and
// still names the allowed enum tokens.
func TestFilterValidateEnglish(t *testing.T) {
	err := Filter{MinSeverity: "hgih"}.Validate()
	if err == nil {
		t.Fatal("invalid minimum severity should fail validation")
	}
	assertEnglish(t, "Filter.Validate", err.Error())
	for _, tok := range []string{"low", "medium", "high", "critical"} {
		if !strings.Contains(err.Error(), tok) {
			t.Errorf("severity token %q disappeared: %q", tok, err.Error())
		}
	}
	if err := (Filter{MinSeverity: "high"}).Validate(); err != nil {
		t.Errorf("high should be valid, got %v", err)
	}
	if err := (Filter{}).Validate(); err != nil {
		t.Errorf("empty minimum severity should be valid, got %v", err)
	}
}

// TestPrepareConfigUpdateUnknownKindEnglish checks the unknown-channel error is English.
func TestPrepareConfigUpdateUnknownKindEnglish(t *testing.T) {
	_, err := PrepareConfigUpdate("definitely-not-a-channel", map[string]any{}, map[string]any{})
	if err == nil {
		t.Fatal("unknown channel kind should fail")
	}
	assertEnglish(t, "PrepareConfigUpdate unknown kind", err.Error())
}

// TestDestinationChangedErrorEnglish drives ErrDestinationChangedWithoutCredentials
// through the real path and checks its message is English.
func TestDestinationChangedErrorEnglish(t *testing.T) {
	_, err := PrepareConfigUpdate("webhook",
		map[string]any{
			"url":     "https://old.example.com/hook",
			"headers": map[string]any{"Authorization": "Bearer real-token"},
		},
		map[string]any{"url": "https://attacker.example.com/hook"},
	)
	if err == nil {
		t.Fatal("changing the destination without restating credentials should fail")
	}
	var de *ErrDestinationChangedWithoutCredentials
	if !errors.As(err, &de) {
		t.Fatalf("unexpected error type: %T", err)
	}
	assertEnglish(t, "ErrDestinationChangedWithoutCredentials", err.Error())
	if !strings.Contains(err.Error(), "url") || !strings.Contains(err.Error(), "headers") {
		t.Errorf("field key names are missing: %q", err.Error())
	}
}

// TestRejectMaskedInContainersEnglish drives structured masking-marker rejection
// through the real path and checks its message is English.
func TestRejectMaskedInContainersEnglish(t *testing.T) {
	_, err := PrepareConfigUpdate("webhook",
		map[string]any{},
		map[string]any{"headers": map[string]any{"Authorization": MaskedPrefix + ":...abc123"}},
	)
	if err == nil {
		t.Fatal("a masking marker inside a structured value should be rejected")
	}
	assertEnglish(t, "rejectMaskedInContainers", err.Error())
	if !strings.Contains(err.Error(), MaskedPrefix) {
		t.Errorf("masking marker is missing from the message: %q", err.Error())
	}
}
