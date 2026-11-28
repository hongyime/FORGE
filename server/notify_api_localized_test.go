package server

import (
	"fmt"
	"net/http/httptest"
	"testing"

	"forge/db"
)

func TestNotifyErrorConstantsLocalized(t *testing.T) {
	cases := map[string]string{
		"notifyErrBadJSON":         notifyErrBadJSON,
		"notifyErrKindInvalidFmt":  fmt.Sprintf(notifyErrKindInvalidFmt, "email / webhook"),
		"notifyErrNameMissing":     notifyErrNameMissing,
		"notifyErrNameEmpty":       notifyErrNameEmpty,
		"notifyErrModeInvalid":     notifyErrModeInvalid,
		"notifyErrRateNegative":    notifyErrRateNegative,
		"notifyErrChannelID":       notifyErrChannelID,
		"notifyErrKindUnregFmt":    fmt.Sprintf(notifyErrKindUnregFmt, "bogus"),
		"notifyErrDeliveryID":      notifyErrDeliveryID,
		"notifyErrChannelNotFound": notifyErrChannelNotFound,
		"notifyTestName":           notifyTestName,
		"notifyTestClass":          notifyTestClass,
		"notifyTestSummary":        notifyTestSummary,
	}
	for label, msg := range cases {
		assertEnglishOutput(t, label, msg)
	}
}

func TestNotifyChannelLookupErrLocalized(t *testing.T) {
	rec := httptest.NewRecorder()
	notifyChannelLookupErr(rec, db.ErrNotificationChannelNotFound)
	if rec.Code != 404 {
		t.Fatalf("\uC0C1\uD0DC \uCF54\uB4DC = %d, \uAE30\uB300 = 404 (\uBCF8\uBB38 %q)", rec.Code, rec.Body.String())
	}
	got := decodeErrorField(t, rec.Body.Bytes())
	if got != notifyErrChannelNotFound {
		t.Fatalf("\uC751\uB2F5 \uBB38\uAD6C = %q, \uAE30\uB300 = %q", got, notifyErrChannelNotFound)
	}
	assertEnglishOutput(t, "channel_not_found", got)
}

func TestNotifyTestMessageLocalized(t *testing.T) {
	const base = "https://forge.example.test"
	msg := notifyTestMessage(base)
	if len(msg.Items) != 1 {
		t.Fatalf("\uD14C\uC2A4\uD2B8 \uBA54\uC2DC\uC9C0 \uD56D\uBAA9 \uC218 = %d, \uAE30\uB300 = 1", len(msg.Items))
	}
	item := msg.Items[0]
	assertEnglishOutput(t, "test.name", item.Name)
	assertEnglishOutput(t, "test.class", item.VulnClass)
	assertEnglishOutput(t, "test.summary", item.Summary)
	if msg.HomeURL != base || item.DetailURL != base {
		t.Fatalf("\uB9C1\uD06C \uBCF4\uC874 \uC2E4\uD328: HomeURL=%q DetailURL=%q (\uAE30\uB300 %q)", msg.HomeURL, item.DetailURL, base)
	}
}
