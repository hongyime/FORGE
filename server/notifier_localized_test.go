package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"forge/db"
)

// TestNotifierDeliveryReasonsLocalized guards F17: every delivery failure/defer
// reason that notifier.go writes into notification_deliveries.last_error -- which

// Korean (Hangul present, no Chinese Han). Diagnostic log.Printf lines stay in the
// original language (Z2) and are intentionally not covered here.
func TestNotifierDeliveryReasonsLocalized(t *testing.T) {
	// Format every constant with ASCII arguments so any leftover Han ideograph is
	// the constant's own, not injected by the test data.
	cases := []struct {
		label string
		msg   string
	}{
		{"channelKindUnregistered", fmt.Sprintf(errDeliveryChannelKindUnregistered, "webhook")},
		{"snapshotUnrenderable", errDeliverySnapshotUnrenderable},
		{"channelLengthCapped", fmt.Sprintf(errDeliveryChannelLengthCapped, 3)},
		{"noDeliveredCount", fmt.Sprintf(errDeliveryNoDeliveredCount, 0)},
		{"retryExhausted", fmt.Sprintf(errDeliveryRetryExhausted, db.MaxNotifyAttempts, errors.New("boom"))},
		{"snapshotEmpty", fmt.Sprintf(errDeliverySnapshotEmpty, 7)},
		{"snapshotParse", fmt.Errorf(errDeliverySnapshotParse, 9, errors.New("unexpected end of JSON input")).Error()},
		{"batchAllUnparseable", fmt.Sprintf(errDeliveryBatchAllUnparseable, 2)},
	}
	for _, c := range cases {
		assertEnglishOutput(t, c.label, c.msg)
	}
}

// TestNotifierParseSnapshotErrorsLocalized exercises the real parseSnapshot paths
// that surface as last_error through renderSingle -> FailDeliveries. parseSnapshot is
// a package-level pure function, so no DB or Server is needed.
func TestNotifierParseSnapshotErrorsLocalized(t *testing.T) {
	// Empty snapshot.
	if _, err := parseSnapshot(&db.NotificationDelivery{ID: 7}); err == nil {
		t.Fatal("\uBE48 \uC2A4\uB0C5\uC0F7\uC774 \uC624\uB958 \uC5C6\uC774 \uD1B5\uACFC\uD574\uC11C\uB294 \uC548 \uB429\uB2C8\uB2E4")
	} else {
		assertEnglishOutput(t, "parseSnapshot.empty", err.Error())
		if !strings.Contains(err.Error(), "7") {
			t.Fatalf("parseSnapshot.empty: \uC804\uB2EC \uD56D\uBAA9 ID 7 \uC774 \uBA54\uC2DC\uC9C0\uC5D0 \uC5C6\uC2B5\uB2C8\uB2E4: %q", err.Error())
		}
	}
	// Malformed JSON snapshot.
	if _, err := parseSnapshot(&db.NotificationDelivery{ID: 9, Snapshot: []byte("{bad")}); err == nil {
		t.Fatal("\uAE68\uC9C4 JSON \uC2A4\uB0C5\uC0F7\uC774 \uC624\uB958 \uC5C6\uC774 \uD1B5\uACFC\uD574\uC11C\uB294 \uC548 \uB429\uB2C8\uB2E4")
	} else {
		assertEnglishOutput(t, "parseSnapshot.malformed", err.Error())
	}
}

// TestNotifierRenderBatchAllUnparseableLocalized drives the real renderBatch "every
// snapshot is unparseable" branch. With all snapshots empty, every delivery is
// skipped before itemFor (and thus before n.pg), so a zero-value Notifier reaches
// the errDeliveryBatchAllUnparseable return without touching the database.
func TestNotifierRenderBatchAllUnparseableLocalized(t *testing.T) {
	n := &Notifier{}
	deliveries := []*db.NotificationDelivery{{ID: 1}, {ID: 2}}
	if _, _, err := n.renderBatch(context.Background(), deliveries, "", 30); err == nil {
		t.Fatal("\uBAA8\uB4E0 \uC2A4\uB0C5\uC0F7\uC774 \uD574\uC11D \uBD88\uAC00\uC77C \uB54C \uC624\uB958\uAC00 \uB098\uC640\uC57C \uD569\uB2C8\uB2E4")
	} else {
		assertEnglishOutput(t, "renderBatch.allUnparseable", err.Error())
	}
}
