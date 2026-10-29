package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"forge/db"
)

const linuxPrivescFixtureOrigin = "host.example.test"

func readLinuxPrivescFixture(t *testing.T, name string) string {
	t.Helper()
	content, err := os.ReadFile(filepath.Join("testdata", "privesc", "linux", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return string(content)
}

func linuxPrivescIndex(findings []LinuxPrivescFinding, technique, subject, cve string) (LinuxPrivescFinding, bool) {
	for _, f := range findings {
		if f.Technique == technique && strings.EqualFold(f.Subject, subject) && f.CVE == cve {
			return f, true
		}
	}
	return LinuxPrivescFinding{}, false
}

// TestLinuxPrivescLinpeasFindings is the linpeas fixture matrix: SUID/GTFOBins,
// capabilities, sudo, cron, PATH, kernel/pwnkit and container markers all
// become findings with a severity and one evidence line.
func TestLinuxPrivescLinpeasFindings(t *testing.T) {
	findings := ParseLinpeas(readLinuxPrivescFixture(t, "linpeas.txt"))
	if len(findings) == 0 {
		t.Fatal("no findings parsed from the linpeas fixture")
	}
	cases := []struct {
		technique string
		subject   string
		severity  string
		cve       string
		handoff   bool
	}{
		{"suid-gtfobins", "/usr/bin/find", db.SeverityHigh, "", true},
		{"suid-gtfobins", "/usr/bin/vim", db.SeverityHigh, "", true},
		{"suid-gtfobins", "/usr/bin/passwd", db.SeverityLow, "", false},
		{"pwnkit", "/usr/bin/pkexec", db.SeverityCritical, "CVE-2021-4034", true},
		{"capabilities", "/usr/bin/python3.8", db.SeverityHigh, "", true},
		{"capabilities", "/usr/bin/ping", db.SeverityMedium, "", true},
		{"sudo-misconfig", "(root) NOPASSWD: /usr/bin/systemctl", db.SeverityMedium, "", true},
		{"cron", "/etc/cron.d/backup", db.SeverityHigh, "", true},
		{"kernel-cve", "5.15.0-91-generic", db.SeverityCritical, "CVE-2022-0847", true},
		{"kernel-cve", "5.15.0-91-generic", db.SeverityCritical, "CVE-2023-0386", true},
		{"container-escape", "docker-socket", db.SeverityHigh, "", true},
		{"container-escape", "cap-sys-admin", db.SeverityHigh, "", true},
		{"container-escape", "containerized", db.SeverityLow, "", false},
	}
	for _, tc := range cases {
		f, ok := linuxPrivescIndex(findings, tc.technique, tc.subject, tc.cve)
		if !ok {
			t.Errorf("missing finding %s/%s", tc.technique, tc.subject)
			continue
		}
		if f.Severity != tc.severity {
			t.Errorf("%s/%s severity = %q, want %q", tc.technique, tc.subject, f.Severity, tc.severity)
		}
		if f.CVE != tc.cve {
			t.Errorf("%s/%s cve = %q, want %q", tc.technique, tc.subject, f.CVE, tc.cve)
		}
		if f.Handoff != tc.handoff {
			t.Errorf("%s/%s handoff = %v, want %v", tc.technique, tc.subject, f.Handoff, tc.handoff)
		}
		if strings.TrimSpace(f.Evidence) == "" {
			t.Errorf("%s/%s has empty evidence", tc.technique, tc.subject)
		}
	}
	if strings.Contains(readLinuxPrivescFixture(t, "linpeas.txt"), "not writable") {
		if _, ok := linuxPrivescIndex(findings, "cron", "/var/spool/cron/crontabs/root", ""); ok {
			t.Error("a non-writable cron path must not be reported")
		}
	}
	for _, f := range findings {
		if strings.ContainsRune(f.Evidence, '\x1b') {
			t.Fatalf("finding evidence still contains an ANSI escape: %q", f.Evidence)
		}
	}
}

func TestLinuxPrivescGTFOBinsFindings(t *testing.T) {
	findings := ParseGTFOBins(readLinuxPrivescFixture(t, "gtfobins.txt"))
	if len(findings) != 3 {
		t.Fatalf("findings = %d, want 3 (%v)", len(findings), findings)
	}
	for _, f := range findings {
		if f.Technique != "suid-gtfobins" || f.Severity != db.SeverityHigh || !f.Handoff {
			t.Errorf("finding = %+v, want a high suid-gtfobins handoff", f)
		}
		if !strings.Contains(f.Evidence, "|") {
			t.Errorf("evidence %q does not carry the canonical command", f.Evidence)
		}
	}
	if _, ok := linuxPrivescIndex(findings, "suid-gtfobins", "/usr/bin/ls", ""); ok {
		t.Error("a file-read-only GTFOBins function must not be reported")
	}
}

func TestLinuxPrivescContainerEscapeFindings(t *testing.T) {
	findings := ParseContainerEscape(readLinuxPrivescFixture(t, "container-escape.txt"))
	want := map[string]string{
		"privileged-container": db.SeverityCritical,
		"host-mount":           db.SeverityHigh,
		"docker-socket":        db.SeverityHigh,
		"cap-sys-admin":        db.SeverityHigh,
		"containerized":        db.SeverityLow,
	}
	if len(findings) != len(want) {
		t.Fatalf("findings = %d, want %d (%v)", len(findings), len(want), findings)
	}
	for subject, severity := range want {
		f, ok := linuxPrivescIndex(findings, "container-escape", subject, "")
		if !ok {
			t.Errorf("missing container-escape/%s", subject)
			continue
		}
		if f.Severity != severity {
			t.Errorf("%s severity = %q, want %q", subject, f.Severity, severity)
		}
	}
}

// TestLinuxPrivescKernelCVECorpus proves the corpus path: the same kernel is
// filtered to the CVEs the supplied corpus actually mentions.
func TestLinuxPrivescKernelCVECorpus(t *testing.T) {
	kernel := readLinuxPrivescFixture(t, "kernel.txt")
	all := ParseLinuxKernelCVE(kernel, nil)
	if len(all) != 2 {
		t.Fatalf("table candidates = %d, want 2 (%v)", len(all), all)
	}
	filtered := ParseLinuxKernelCVE(kernel, []string{"DirtyPipe is CVE-2022-0847."})
	if len(filtered) != 1 || filtered[0].CVE != "CVE-2022-0847" {
		t.Fatalf("corpus filter = %v, want only CVE-2022-0847", filtered)
	}
	if got := ParseLinuxKernelCVE("Linux version 6.5.0-generic\n", nil); len(got) != 0 {
		t.Fatalf("6.5.0 candidates = %v, want none", got)
	}
	if got := ParseLinuxKernelCVE("not a version", nil); got != nil {
		t.Fatalf("unparseable kernel = %v, want nil", got)
	}
}

func TestLinuxPrivescDispatchRequiresOrigin(t *testing.T) {
	if _, err := ParseLinuxPrivesc("linpeas", "", "x"); err == nil {
		t.Fatal("want an error when origin_target is empty")
	}
	if _, err := ParseLinuxPrivesc("unknown", linuxPrivescFixtureOrigin, "x"); err == nil {
		t.Fatal("want an error for an unknown source")
	}
	got, err := ParseLinuxPrivesc("linpeas", linuxPrivescFixtureOrigin, readLinuxPrivescFixture(t, "linpeas.txt"))
	if err != nil || len(got) == 0 {
		t.Fatalf("dispatch returned %d findings, err=%v", len(got), err)
	}
	for _, f := range got {
		if f.OriginTarget != linuxPrivescFixtureOrigin {
			t.Fatalf("finding %s/%s origin = %q, want %q", f.Technique, f.Subject, f.OriginTarget, linuxPrivescFixtureOrigin)
		}
	}
}

func TestLinuxPrivescBoundedOutput(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 1000; i++ {
		b.WriteString("-rwsr-xr-x 1 root root 1 Jan  1  2024 /usr/bin/tool")
		b.WriteString(string(rune('a' + i%26)))
		b.WriteString("\n")
	}
	findings := ParseLinpeas(b.String())
	if len(findings) > linuxPrivescMaxFindings {
		t.Fatalf("findings = %d, want <= %d", len(findings), linuxPrivescMaxFindings)
	}
}

// TestLinuxPrivescFixtureReport logs the parsed findings for manual QA.
func TestLinuxPrivescFixtureReport(t *testing.T) {
	for _, f := range ParseLinpeas(readLinuxPrivescFixture(t, "linpeas.txt")) {
		t.Logf("%s | %s | %s | cve=%s | handoff=%v | %s",
			f.Technique, f.Subject, f.Severity, f.CVE, f.Handoff, f.Evidence)
	}
}
