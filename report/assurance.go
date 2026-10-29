package report

import (
	"fmt"
	"strings"
	"time"

	"forge/db"
)

// PoC is the reproduction standard every reported finding must carry: the
// clean starting state, the minimal request or command, and the observable
// before/after evidence.
type PoC struct {
	CleanState string `json:"clean_state,omitempty"`
	Request    string `json:"request,omitempty"`
	Before     string `json:"before,omitempty"`
	After      string `json:"after,omitempty"`
}

// Validate returns one problem per missing PoC element.
func (p *PoC) Validate() []string {
	if p == nil {
		return []string{
			"clean-state reproduction steps are required",
			"the minimal request or command is required",
			"before evidence is required",
			"after evidence is required",
		}
	}
	var out []string
	add := func(v, msg string) {
		if strings.TrimSpace(v) == "" {
			out = append(out, msg)
		}
	}
	add(p.CleanState, "clean-state reproduction steps are required")
	add(p.Request, "the minimal request or command is required")
	add(p.Before, "before evidence is required")
	add(p.After, "after evidence is required")
	return out
}

// EvidenceArtifact is one hashed item in a finding's evidence bundle.
type EvidenceArtifact struct {
	Kind       string    `json:"kind"` // transcript, output, request, response, file
	Path       string    `json:"path"`
	SHA256     string    `json:"sha256"`
	Size       int64     `json:"size"`
	CapturedAt time.Time `json:"captured_at"`
}

func (a EvidenceArtifact) problems(index int) []string {
	var out []string
	label := fmt.Sprintf("evidence artifact %d", index+1)
	if strings.TrimSpace(a.Kind) == "" {
		out = append(out, label+" has no kind")
	}
	if strings.TrimSpace(a.Path) == "" {
		out = append(out, label+" has no path")
	}
	if !validSHA256(a.SHA256) {
		out = append(out, label+" has no valid SHA-256")
	}
	if a.CapturedAt.IsZero() {
		out = append(out, label+" has no capture timestamp")
	}
	return out
}

func validSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return true
}

// ControlRun records one side of the false-positive gate: an independent re-run
// or a negative control. A negative control sets Blocked when the exploit fails.
type ControlRun struct {
	At             time.Time `json:"at"`
	ArtifactSHA256 string    `json:"artifact_sha256"`
	Command        string    `json:"command,omitempty"`
	Reproduced     bool      `json:"reproduced,omitempty"`
	Blocked        bool      `json:"blocked,omitempty"`
}

func (c *ControlRun) problems(label string) []string {
	if c == nil {
		return []string{label + " is not recorded"}
	}
	var out []string
	if c.At.IsZero() {
		out = append(out, label+" has no timestamp")
	}
	if !validSHA256(c.ArtifactSHA256) {
		out = append(out, label+" has no valid SHA-256")
	}
	return out
}

// Verification is the independent evidence that keeps a finding out of the
// false-positive bucket.
type Verification struct {
	ReRun           *ControlRun `json:"rerun,omitempty"`
	NegativeControl *ControlRun `json:"negative_control,omitempty"`
}

// CustodyEntry is one link in a finding's chain of custody.
type CustodyEntry struct {
	At             time.Time `json:"at"`
	Actor          string    `json:"actor"`
	Action         string    `json:"action"`
	ArtifactSHA256 string    `json:"artifact_sha256"`
}

func (e CustodyEntry) problems(index int) []string {
	var out []string
	label := fmt.Sprintf("custody entry %d", index+1)
	if e.At.IsZero() {
		out = append(out, label+" has no timestamp")
	}
	if strings.TrimSpace(e.Actor) == "" {
		out = append(out, label+" has no actor")
	}
	if strings.TrimSpace(e.Action) == "" {
		out = append(out, label+" has no action")
	}
	if !validSHA256(e.ArtifactSHA256) {
		out = append(out, label+" has no valid SHA-256")
	}
	return out
}

// GateResult is the false-positive gate verdict. A finding only counts as
// confirmed when it has a complete PoC, a hashed evidence bundle with custody,
// an independent re-run that reproduced, and a negative control that blocked.
type GateResult struct {
	Confirmed bool
	Reasons   []string
}

// FalsePositiveGate evaluates the confirmation gate without any tool output
// being able to grant confirmation by itself.
func (f *Finding) FalsePositiveGate() GateResult {
	if f == nil {
		return GateResult{Reasons: []string{"finding is empty"}}
	}
	var reasons []string
	reasons = append(reasons, f.PoC.Validate()...)
	if len(f.Artifacts) == 0 {
		reasons = append(reasons, "no evidence artifacts recorded")
	}
	for i, a := range f.Artifacts {
		reasons = append(reasons, a.problems(i)...)
	}
	if len(f.Custody) == 0 {
		reasons = append(reasons, "no chain of custody recorded")
	}
	for i, e := range f.Custody {
		reasons = append(reasons, e.problems(i)...)
	}
	reasons = append(reasons, f.Verification.ReRun.problems("independent re-run")...)
	if f.Verification.ReRun != nil && !f.Verification.ReRun.Reproduced {
		reasons = append(reasons, "independent re-run did not reproduce")
	}
	reasons = append(reasons, f.Verification.NegativeControl.problems("negative control")...)
	if f.Verification.NegativeControl != nil && !f.Verification.NegativeControl.Blocked {
		reasons = append(reasons, "negative control did not block the exploit")
	}
	return GateResult{Confirmed: len(reasons) == 0, Reasons: reasons}
}

// FindingStatusConfirmed and FindingStatusUnconfirmed are the only statuses the
// generator emits; the gate owns the decision.
const (
	FindingStatusConfirmed   = "confirmed"
	FindingStatusUnconfirmed = "unconfirmed"
)

// EvidenceFromBinding adapts a bound traffic record into the report's evidence
// bundle. It reuses the SHA-256, length and capture time the evidence store
// already persisted instead of re-reading or re-hashing the bodies.
func EvidenceFromBinding(b db.FindingTrafficBinding) []EvidenceArtifact {
	captured := b.CreatedAt
	if captured.IsZero() && b.Snapshot.CapturedAt > 0 {
		captured = time.Unix(b.Snapshot.CapturedAt, 0).UTC()
	}
	s := b.Snapshot
	return []EvidenceArtifact{
		{Kind: "request", Path: fmt.Sprintf("evidence/%d/%d/request.http", b.FindingID, b.ID),
			SHA256: s.ReqHash, Size: s.ReqLen, CapturedAt: captured},
		{Kind: "response", Path: fmt.Sprintf("evidence/%d/%d/response.http", b.FindingID, b.ID),
			SHA256: s.RespHash, Size: s.RespLen, CapturedAt: captured},
	}
}
