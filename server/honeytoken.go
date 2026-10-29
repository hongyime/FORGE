package server

import (
	"fmt"
	"regexp"
	"strings"
)

// Honeytoken file discipline (OPSEC doctrine H5): a credential or config file
// discovered on a target is bait until the surrounding context proves it is
// live state. The classifier is deliberately local and pure: it looks at the
// path plus an optional already-observed header and never reads, opens or
// echoes file contents. Callers consult GuardHoneytokenRead before reading a
// discovered file; a canary-named file is refused unless a running process or
// an active service config references it.

// HoneytokenInput describes one discovered credential/config file.
type HoneytokenInput struct {
	Path string
	// Head is the first few lines when they are already known for another
	// reason. Only decoy labels are matched; the text is never copied into
	// reasons or evidence.
	Head string
	// ReferencedByProcess and ReferencedByConfig prove the file is live state
	// used by the target, which overrides the decoy-name heuristic.
	ReferencedByProcess bool
	ReferencedByConfig  bool
}

// HoneytokenVerdict is the classifier decision. Suspect means the path/header
// matched a decoy pattern; AllowRead is false unless context proved it real.
type HoneytokenVerdict struct {
	Suspect   bool     `json:"suspect"`
	AllowRead bool     `json:"allow_read"`
	Reasons   []string `json:"reasons"`
}

// Evidence renders the machine-readable reason list as one stable line. It
// never contains file contents or credential values.
func (v HoneytokenVerdict) Evidence() string {
	if len(v.Reasons) == 0 {
		return ""
	}
	return "honeytoken file discipline: " + strings.Join(v.Reasons, "; ")
}

// HoneytokenError reports a discovered file that matched a decoy pattern and
// had no context proving it real.
type HoneytokenError struct {
	Path    string
	Reasons []string
}

func (e *HoneytokenError) Error() string {
	return fmt.Sprintf("honeytoken guard: refusing to read %q (%s)", e.Path, strings.Join(e.Reasons, "; "))
}

var (
	// Path markers cover canary/honeytoken/decoy names, AWS red-team profile
	// files, and the usual bait placements (/etc/decoy, /opt/honeytoken, ...).
	honeytokenPathPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(^|[^a-z0-9])(canary|honeytoken|honey_token|honeypot|tripwire|decoy|bait)([^a-z0-9]|$)`),
		regexp.MustCompile(`(?i)aws[-_]red[-_]team`),
		regexp.MustCompile(`(?i)(^|[^a-z0-9])red[_-]?team([^a-z0-9]|$)`),
	}
	// Header markers are section names and labels, not values.
	honeytokenHeadPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)aws[-_]red[-_]team`),
		regexp.MustCompile(`(?i)(^|[^a-z0-9])red[_-]?team([^a-z0-9]|$)`),
		regexp.MustCompile(`(?i)^\s*\[\s*(canary|honeytoken|decoy|tripwire)`),
		regexp.MustCompile(`(?i)(^|[^a-z0-9])(canary|honeytoken|honey_token|honeypot|tripwire|decoy)([^a-z0-9]|$)`),
	}
)

// ClassifyHoneytoken decides locally whether a discovered file may be read.
func ClassifyHoneytoken(in HoneytokenInput) HoneytokenVerdict {
	v := HoneytokenVerdict{AllowRead: true}
	path := strings.TrimSpace(in.Path)
	for _, re := range honeytokenPathPatterns {
		if m := re.FindString(path); m != "" {
			v.Reasons = append(v.Reasons, "path matches decoy marker "+strings.ToLower(strings.Trim(m, "/\\ ._-")))
			break
		}
	}
	head := strings.TrimSpace(in.Head)
	if head != "" {
		for _, re := range honeytokenHeadPatterns {
			if m := re.FindString(head); m != "" {
				v.Reasons = append(v.Reasons, "header label matches decoy marker "+strings.ToLower(strings.Trim(m, "[] ._-")))
				break
			}
		}
	}
	if len(v.Reasons) == 0 {
		return v
	}

	v.Suspect = true
	proven := in.ReferencedByProcess || in.ReferencedByConfig
	v.AllowRead = proven
	if proven {
		v.Reasons = append(v.Reasons, "file is live state referenced by a running process or active service config")
	}
	return v
}

// GuardHoneytokenRead is the recipe/step entry point: it returns a
// *HoneytokenError when the file must not be opened.
func GuardHoneytokenRead(in HoneytokenInput) error {
	v := ClassifyHoneytoken(in)
	if v.Suspect && !v.AllowRead {
		return &HoneytokenError{
			Path:    in.Path,
			Reasons: append([]string(nil), v.Reasons...),
		}
	}
	return nil
}
