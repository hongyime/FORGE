package server

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// cleanupUndoScriptVar is the recipe placeholder the engine fills with the
// reverse-order undo script. The cleanup recipe never reads the database itself:
// it receives the rendered script as one target-scope command.
const cleanupUndoScriptVar = "cleanup_undo_script"

// cleanupUndoRecipeID is the one recipe in the cleanup pack that performs the
// undo pass; the residual audit is recorded from its step output.
const cleanupUndoRecipeID = "cleanup-undo"

// cleanupInverseSet is the cleanup input: the recorded inverses in application
// order plus the gaps that made a record unusable. A gap is reported by the
// rendered script and counted as a residual; it is never skipped.
type cleanupInverseSet struct {
	Records []recipeInverseRecord
	Gaps    []string
}

// cleanupVerify is how one undo is proven. A bash probe is run on the target;
// Negate flips success (an iptables rule is restored when its check fails). A
// command without a portable state probe is verified by its own exit status and
// says so instead of pretending a state was observed.
type cleanupVerify struct {
	Shell  string // bash | powershell | exit
	Probe  string
	Negate bool
	Mode   string // state-restored | exit-status
}

var (
	cleanupSystemctlInverse  = regexp.MustCompile(`^systemctl\s+(?:unmask|start|enable)\s+(\S+)(?:\s*&&\s*systemctl\s+\S+\s+\S+)?$`)
	cleanupIptablesInverse   = regexp.MustCompile(`^iptables\s+-D\s+(\S+)(.*)$`)
	cleanupPowerShellInverse = regexp.MustCompile(
		`(?i)^(remove-mppreference|set-service|start-service|stop-service|add-mppreference|remove-item|get-service)\b`)
)

// cleanupVerifyFor picks the verification for one recorded inverse.
func cleanupVerifyFor(rec recipeInverseRecord) cleanupVerify {
	inv := strings.TrimSpace(rec.Inverse)
	if m := cleanupSystemctlInverse.FindStringSubmatch(inv); m != nil {
		return cleanupVerify{Shell: "bash", Probe: "systemctl is-active " + shellQuote(m[1]), Mode: "state-restored"}
	}
	if m := cleanupIptablesInverse.FindStringSubmatch(inv); m != nil {
		return cleanupVerify{Shell: "bash", Probe: "iptables -C " + m[1] + m[2], Negate: true, Mode: "state-restored"}
	}
	if cleanupPowerShellInverse.MatchString(inv) {
		return cleanupVerify{Shell: "powershell", Mode: "exit-status"}
	}
	return cleanupVerify{Shell: "exit", Mode: "exit-status"}
}

// cleanupUndoScript renders the executable undo pass. Records run in the reverse
// of application order; each one is followed by its verification probe; the log
// policy is appended last. The script exits non-zero when any undo or
// verification failed, which the recipe step reports as a residual.
func cleanupUndoScript(set cleanupInverseSet, allowLogTampering bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# forge cleanup undo: %d inverse record(s), %d gap(s), reverse order\n", len(set.Records), len(set.Gaps))
	b.WriteString("cleanup_undo_failed=0\ncleanup_verify_failed=0\n")
	b.WriteString("cleanup_ps=\"$(command -v powershell.exe 2>/dev/null || command -v powershell 2>/dev/null || true)\"\n")
	fmt.Fprintf(&b, "echo 'cleanup_start records=%d gaps=%d order=reverse'\n", len(set.Records), len(set.Gaps))
	for _, gap := range set.Gaps {
		fmt.Fprintf(&b, "echo %s\n", shellQuote("cleanup_inverse_gap="+gap))
		b.WriteString("cleanup_undo_failed=$((cleanup_undo_failed+1))\n")
	}
	for i := len(set.Records) - 1; i >= 0; i-- {
		renderCleanupUndo(&b, i, set.Records[i])
	}
	b.WriteString("echo \"cleanup_summary undo_failed=$cleanup_undo_failed verify_failed=$cleanup_verify_failed\"\n")
	if allowLogTampering {
		b.WriteString("echo 'cleanup_logs=wipe_gated allow_log_tampering=true'\n")
		b.WriteString("journalctl --rotate >/dev/null 2>&1 || true\n")
		b.WriteString("journalctl --vacuum-time=1s >/dev/null 2>&1 || true\n")
		b.WriteString(": > /var/log/auth.log 2>/dev/null || true\n")
		b.WriteString(": > /var/log/syslog 2>/dev/null || true\n")
		b.WriteString("if [ -f /var/log/audit/audit.log ]; then : > /var/log/audit/audit.log 2>/dev/null || true; fi\n")
		b.WriteString("echo 'cleanup_logs=wiped'\n")
	} else {
		b.WriteString("echo 'cleanup_logs=preserved allow_log_tampering=false'\n")
	}
	b.WriteString("[ \"$cleanup_undo_failed\" -eq 0 ] && [ \"$cleanup_verify_failed\" -eq 0 ]\n")
	return b.String()
}

// renderCleanupUndo writes one undo plus its verification. index is the
// application index, so the markers stay stable across re-runs.
func renderCleanupUndo(b *strings.Builder, index int, rec recipeInverseRecord) {
	v := cleanupVerifyFor(rec)
	fmt.Fprintf(b, "# undo index=%d target=%s\n", index, oneLine(rec.Target))
	fmt.Fprintf(b, "echo %s\n", shellQuote(fmt.Sprintf("cleanup_undo_begin index=%d target=%s", index, oneLine(rec.Target))))
	switch v.Shell {
	case "powershell":
		b.WriteString("cleanup_status=skipped\n")
		b.WriteString("if [ -n \"$cleanup_ps\" ]; then\n")
		fmt.Fprintf(b, "  if \"$cleanup_ps\" -NoProfile -NonInteractive -Command %s >/dev/null 2>&1; then cleanup_status=ok; else cleanup_status=failed; fi\n", powerShellQuote(rec.Inverse))
		b.WriteString("fi\n")
	default:
		fmt.Fprintf(b, "if ( %s ) >/dev/null 2>&1; then cleanup_status=ok; else cleanup_status=failed; fi\n", rec.Inverse)
	}
	fmt.Fprintf(b, "echo %s\n", shellQuote(fmt.Sprintf("cleanup_undo index=%d status=", index))+"\"$cleanup_status\"")
	b.WriteString("[ \"$cleanup_status\" = ok ] || cleanup_undo_failed=$((cleanup_undo_failed+1))\n")
	switch {
	case v.Shell == "exit" || v.Shell == "powershell":
		b.WriteString("cleanup_verify=\"$cleanup_status\"\n")
	case v.Negate:
		fmt.Fprintf(b, "if ( %s ) >/dev/null 2>&1; then cleanup_verify=failed; else cleanup_verify=ok; fi\n", v.Probe)
	default:
		fmt.Fprintf(b, "if ( %s ) >/dev/null 2>&1; then cleanup_verify=ok; else cleanup_verify=failed; fi\n", v.Probe)
	}
	fmt.Fprintf(b, "echo %s\n", shellQuote(fmt.Sprintf("cleanup_verify index=%d mode=%s status=", index, v.Mode))+"\"$cleanup_verify\"")
	b.WriteString("[ \"$cleanup_verify\" = ok ] || cleanup_verify_failed=$((cleanup_verify_failed+1))\n")
}

// parseCleanupMarkers reads one marker family (cleanup_undo / cleanup_verify)
// from the step output into index -> status.
func parseCleanupMarkers(output, prefix string) map[int]string {
	out := map[int]string{}
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, prefix+" ") {
			continue
		}
		index, status := -1, ""
		for _, field := range strings.Fields(line) {
			if v, ok := strings.CutPrefix(field, "index="); ok {
				index, _ = strconv.Atoi(v)
			}
			if v, ok := strings.CutPrefix(field, "status="); ok {
				status = v
			}
		}
		if index >= 0 && status != "" {
			out[index] = status
		}
	}
	return out
}

// cleanupResidual is what happened to every recorded action: touched is the
// number the cleanup pass consumed, restored and verified are the successes,
// remains and unverified are the work that needs an operator.
type cleanupResidual struct {
	Touched    int      `json:"touched"`
	Restored   int      `json:"restored"`
	Verified   int      `json:"verified"`
	Remains    []string `json:"remains"`
	Unverified []string `json:"unverified"`
	Logs       string   `json:"logs"`
}

func (r cleanupResidual) Summary() string {
	return fmt.Sprintf(
		"Cleanup touched %d recorded action(s): restored %d, verified %d, remaining %d, unverified %d, logs=%s",
		r.Touched, r.Restored, r.Verified, len(r.Remains), len(r.Unverified), r.Logs)
}

// buildCleanupResidual joins the planned inverse set with the markers the target
// printed. A missing marker is a residual, never a success.
func buildCleanupResidual(set cleanupInverseSet, output string) cleanupResidual {
	undo := parseCleanupMarkers(output, "cleanup_undo")
	verify := parseCleanupMarkers(output, "cleanup_verify")
	r := cleanupResidual{Touched: len(set.Records) + len(set.Gaps), Logs: "preserved",
		Remains: []string{}, Unverified: []string{}}
	r.Remains = append(r.Remains, set.Gaps...)
	for i, rec := range set.Records {
		if undo[i] == "ok" {
			r.Restored++
		} else {
			r.Remains = append(r.Remains, rec.Target)
		}
		if verify[i] == "ok" {
			r.Verified++
		} else {
			r.Unverified = append(r.Unverified, rec.Target)
		}
	}
	if strings.Contains(output, "cleanup_logs=wiped") {
		r.Logs = "wiped"
	}
	if strings.Contains(output, "cleanup_exit=residual") {
		r.Remains = append(r.Remains, "silent-exit: forge process or listener remains")
	}
	return r
}

// powerShellQuote single-quotes a command for powershell -Command.
func powerShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// oneLine keeps a target readable on the undo comment line.
func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
