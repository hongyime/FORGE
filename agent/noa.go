package agent

import (
	"log"
	"path/filepath"

	"forge/internal/norma/agentcore"
	"forge/internal/norma/noaadapter"
)

// noaWarn returns a diagnostics sink tagging non-fatal noa messages with the
// session, routed through the package logger (agents have no per-instance one).
func noaWarn(session string) func(string) {
	return func(msg string) { log.Printf("[noa] %s: %s", session, msg) }
}

// noa is the model-driven context compaction mechanism introduced in norma v0.4.0,
// toggled as an experimental platform feature in system settings. It is mutually exclusive
// with built-in compaction: noaadapter.Enable is the sole entry point, attaching the
// Compactor, Compress tool, and persistent prompts in one call; omitting Enable leaves it
// disabled (built-in compaction functions normally). The toggle is evaluated via noaEnabledFn
// per run, so switching only affects subsequent runs without recreating agents.

// enableNoa wires noa into opts when the resolver reports it is enabled. archiveRoot is
// the persistent base directory for original uncompressed context (under global workDir/noa),
// and sessionID names the unique archive subdirectory.
//
// noa is experimental: failures must not abort real tasks. Errors fall back to built-in
// compaction via onWarn. On success, opts.Compaction is cleared to avoid duplicate manager warnings.
func enableNoa(opts *agentcore.Options, enabled func() bool, archiveRoot, sessionID string, onWarn func(string)) {
	if enabled == nil || !enabled() {
		return
	}
	if opts.OnWarn == nil {
		opts.OnWarn = onWarn
	}
	if err := noaadapter.Enable(opts, noaadapter.Options{
		ArchiveBaseDir: filepath.Join(archiveRoot, "noa"),
		SessionID:      sessionID,
		OnWarn:         onWarn,
	}); err != nil {
		if onWarn != nil {
			onWarn("failed to enable noa compression, falling back to built-in compaction: " + err.Error())
		}
		return
	}
	// Compactor overrides Compaction, but agentcore logs a warning if both are set; explicitly clear it.
	opts.Compaction = nil
}
