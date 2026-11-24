package server

import (
	"fmt"

	"forge/server/phase"
)

// Gated evidence strings shared by the emitters and the consumers. Runners must
// reference these symbols instead of literals so a gate can never drift from the
// string a prior phase actually recorded. Purely informational evidence (for
// example "roe recorded") stays a literal.
const (
	// EvidenceExploitationSucceeded is the exploit-phase evidence that a
	// foothold-producing recipe completed; the post gate accepts it.
	EvidenceExploitationSucceeded = "exploitation succeeded"
	// EvidenceTargetAuthorizationConfirmed is recorded by scope and accepted by
	// the exploit gate.
	EvidenceTargetAuthorizationConfirmed = "target-authorization-confirmed"
	// EvidenceFoothold is the metadata value that marks a fact/finding as a
	// confirmed foothold.
	EvidenceFoothold = "foothold"

	// SkipEvidencePrefix is the shared marker inside a skip evidence string.
	SkipEvidencePrefix = "skipped: "

	// Gate reasons are the skip causes the phaseGate helper returns.
	GateReasonNoAuth              = "target authorization not confirmed"
	GateReasonNoEnumeration       = "no enumeration service evidence"
	GateReasonNoScope             = "task scope is missing or uninitialized"
	GateReasonNoVulnCandidates    = "no vulnerability candidates"
	GateReasonNoExploitCandidates = "no exploit candidates"
	GateReasonNoFoothold          = "no foothold"
	GateReasonNoWebTarget         = "no web target"
)

// phaseSkipEvidence renders the one skip-evidence shape every runner returns:
// "[<phase> skipped: <reason>]". Returning it with a nil error lets the autopilot
// advance the phase to Done instead of blocking the ladder.
func phaseSkipEvidence(p phase.Phase, reason string) string {
	return fmt.Sprintf("[%s %s%s]", p, SkipEvidencePrefix, reason)
}

// The runner-level skip evidence for each phase, keyed to the same gate reason
// the helper returns.
var (
	typedVulnSkipEvidence    = phaseSkipEvidence(phase.PhaseVuln, GateReasonNoVulnCandidates)
	typedExploitSkipEvidence = phaseSkipEvidence(phase.PhaseExploit, GateReasonNoExploitCandidates)
	typedPostSkipEvidence    = phaseSkipEvidence(phase.PhasePost, GateReasonNoFoothold)
)
