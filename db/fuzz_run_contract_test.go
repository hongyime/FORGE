package db

import (
	"encoding/json"
	"testing"
)

// Pure fuzz target: malformed payloads must error, never panic.

func FuzzSafeEventPayloadCanonical(f *testing.F) {
	f.Add([]byte(`{"refs":["a"],"counts":{"x":1},"attributes":{"k":"v"}}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`[]`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		var p SafeEventPayload
		if err := json.Unmarshal(raw, &p); err != nil {
			return
		}
		out, err := canonicalPayload(p)
		if err != nil {
			return
		}
		var back SafeEventPayload
		if err := json.Unmarshal(out, &back); err != nil {
			t.Fatalf("canonical payload not decodable: %v", err)
		}
	})
}

func FuzzValidateRunID(f *testing.F) {
	f.Add("run_abc123")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		_ = validateRunID(s)
	})
}
