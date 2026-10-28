package server

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"forge/db"
)

const (
	maxIOCEvidenceBytes = 1 << 20
	maxIOCEvidenceFiles = 500
)

var (
	reEmail       = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	reAccountLine = regexp.MustCompile(`(?im)^[\s"'{,-]*(?:username|user|account|login|user_name)["']?\s*[:=]\s*["']?([A-Za-z0-9._\-\\]{2,64})["']?`)
)

var iocTextExtensions = map[string]bool{
	".txt": true, ".log": true, ".json": true, ".jsonl": true, ".ndjson": true,
	".csv": true, ".tsv": true, ".md": true, ".html": true, ".htm": true, ".xml": true,
	".yaml": true, ".yml": true, ".ini": true, ".conf": true, ".cfg": true, ".env": true,
	".sql": true, ".js": true, ".py": true, ".sh": true, ".php": true, ".asp": true,
	".aspx": true, ".jsp": true, ".hdr": true, ".req": true, ".resp": true, ".http": true,
	".out": true, ".err": true, ".har": true, ".toml": true, ".properties": true,
}

// extractedIOC is one observable parsed out of an evidence file. SourceRef is
// the evidence path the UI links back to.
type extractedIOC struct {
	Type      string
	Value     string
	Canonical string
	SourceRef string
}

// extractEvidenceIOCs walks a task's evidence files and returns the emails and
// account names they mention. Files are capped so a large HTTP dump cannot stall
// the graph endpoint, and anything that looks binary is skipped rather than
// scanned for coincidental matches.
func extractEvidenceIOCs(root string, files []iocEvidenceFile) []extractedIOC {
	seen := map[string]extractedIOC{}
	if len(files) > maxIOCEvidenceFiles {
		files = files[:maxIOCEvidenceFiles]
	}
	for _, f := range files {
		if !iocTextExtensions[strings.ToLower(filepath.Ext(f.Path))] {
			continue
		}
		if f.Size > maxIOCEvidenceBytes {
			continue
		}
		body, ok := readTextEvidence(filepath.Join(root, filepath.FromSlash(f.Path)))
		if !ok {
			continue
		}
		for _, raw := range reEmail.FindAllString(string(body), -1) {
			addExtractedIOC(seen, "email", raw, f.Path)
		}
		for _, m := range reAccountLine.FindAllStringSubmatch(string(body), -1) {
			if len(m) < 2 || strings.Contains(m[1], "@") {
				continue
			}
			addExtractedIOC(seen, "account", m[1], f.Path)
		}
	}
	out := make([]extractedIOC, 0, len(seen))
	for _, v := range seen {
		out = append(out, v)
	}
	return out
}

func addExtractedIOC(seen map[string]extractedIOC, typ, raw, sourceRef string) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return
	}
	canonical := canonValue(typ, value)
	if canonical == "" {
		return
	}
	key := typ + "|" + canonical
	if _, ok := seen[key]; ok {
		return
	}
	seen[key] = extractedIOC{Type: typ, Value: value, Canonical: canonical, SourceRef: sourceRef}
}

func readTextEvidence(path string) ([]byte, bool) {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() || info.Size() > maxIOCEvidenceBytes {
		return nil, false
	}
	body, err := os.ReadFile(path)
	if err != nil || len(body) == 0 {
		return nil, false
	}
	head := body
	if len(head) > 512 {
		head = head[:512]
	}
	if bytes.IndexByte(head, 0) >= 0 {
		return nil, false
	}
	return body, true
}

// syncEvidenceIOCs extracts entities from the task's evidence files and upserts
// them so the IOC graph can render them on the next read.
func (s *Server) syncEvidenceIOCs(taskID int64, root string, files []iocEvidenceFile) (int, error) {
	if s.m == nil || s.m.pg == nil {
		return 0, nil
	}
	items := extractEvidenceIOCs(root, files)
	for _, it := range items {
		if _, err := s.m.pg.UpsertIOCEntity(iocEntityInputFor(taskID, it)); err != nil {
			return 0, err
		}
	}
	return len(items), nil
}

func iocEntityInputFor(taskID int64, it extractedIOC) db.IOCEntityInput {
	return db.IOCEntityInput{
		TaskID:     taskID,
		Type:       it.Type,
		Value:      it.Value,
		Canonical:  it.Canonical,
		RawValue:   it.Value,
		Attrs:      map[string]any{"evidence_path": it.SourceRef},
		Source:     "evidence",
		SourceRef:  it.SourceRef,
		Confidence: 0.6,
	}
}
