package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"forge/db"
)

type caseEvent struct {
	ID      int64  `json:"id"`
	Time    string `json:"time"`
	Worker  string `json:"worker,omitempty"`
	Kind    string `json:"kind,omitempty"`
	Tool    string `json:"tool,omitempty"`
	Summary string `json:"summary,omitempty"`
	Error   bool   `json:"error,omitempty"`
}

type casePivotItem struct {
	ID    int64  `json:"id"`
	Label string `json:"label"`
}

type casePivot struct {
	Type  string          `json:"type"`
	Count int             `json:"count"`
	Items []casePivotItem `json:"items"`
}

type caseIOCs struct {
	Domains []string `json:"domains"`
	IPs     []string `json:"ips"`
	Hashes  []string `json:"hashes"`
}

type caseNotes struct {
	Notes     string `json:"notes"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

type caseWorkspace struct {
	TaskID         string           `json:"task_id"`
	Notes          string           `json:"notes"`
	NotesUpdatedAt string           `json:"notes_updated_at,omitempty"`
	Timeline       []caseEvent      `json:"timeline"`
	HasMore        bool             `json:"has_more"`
	Pivots         []casePivot      `json:"pivots"`
	IOCs           caseIOCs         `json:"iocs"`
	Evidence       evidenceManifest `json:"evidence"`
}

var caseAssetTypes = []string{"root_domain", "subdomain", "ip", "service", "endpoint", "app", "tenant", "repo", "runner", "mobile_app", "vendor_org"}

func (s *Server) taskCase(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	ws := caseWorkspace{TaskID: t.ID, Timeline: []caseEvent{}, Pivots: []casePivot{}, IOCs: caseIOCs{}}
	if notes, err := s.readCaseNotes(t.ID); err == nil {
		ws.Notes = notes.Notes
		ws.NotesUpdatedAt = notes.UpdatedAt
	}
	if t.Store != nil {
		before := int64(atoiDefault(r.URL.Query().Get("before"), 0))
		if acts, hasMore, err := t.Store.ActivityPage(db.ActivitySessionFilter{}, before, 200); err == nil {
			ws.HasMore = hasMore
			for i := len(acts) - 1; i >= 0; i-- {
				a := acts[i]
				ws.Timeline = append(ws.Timeline, caseEvent{
					ID: a.ID, Time: a.CreatedAt.UTC().Format(time.RFC3339), Worker: a.Worker, Kind: a.Kind, Tool: a.Tool, Summary: a.Summary, Error: a.IsError,
				})
			}
		}
	}
	as := s.assetStore()
	seenDomains := map[string]bool{}
	seenIPs := map[string]bool{}
	if as != nil {
		taskID, _ := parseTaskID(t.ID)
		for _, typ := range caseAssetTypes {
			total, err := as.CountByTask(taskID, typ)
			if err != nil || total == 0 {
				continue
			}
			assets, err := as.QueryByTask(taskID, typ, 20, 0)
			if err != nil {
				continue
			}
			p := casePivot{Type: typ, Count: total}
			for _, a := range assets {
				if a == nil {
					continue
				}
				label := a.Domain
				if label == "" {
					label = a.URL
				}
				if label == "" {
					label = a.IP
				}
				p.Items = append(p.Items, casePivotItem{ID: a.ID, Label: label})
				if d := strings.TrimSpace(a.Domain); d != "" && !seenDomains[d] {
					seenDomains[d] = true
					ws.IOCs.Domains = append(ws.IOCs.Domains, d)
				}
				if d := strings.TrimSpace(a.RootDomain); d != "" && !seenDomains[d] {
					seenDomains[d] = true
					ws.IOCs.Domains = append(ws.IOCs.Domains, d)
				}
				if ip := strings.TrimSpace(a.IP); ip != "" && !seenIPs[ip] {
					seenIPs[ip] = true
					ws.IOCs.IPs = append(ws.IOCs.IPs, ip)
				}
				if u, err := url.Parse(a.URL); err == nil && u.Hostname() != "" && !seenDomains[u.Hostname()] {
					seenDomains[u.Hostname()] = true
					ws.IOCs.Domains = append(ws.IOCs.Domains, u.Hostname())
				}
			}
			ws.Pivots = append(ws.Pivots, p)
		}
	}
	man, err := s.buildEvidenceManifest(t)
	if err == nil {
		ws.Evidence = man
		for _, f := range man.Files {
			if f.SHA256 != "" {
				ws.IOCs.Hashes = append(ws.IOCs.Hashes, f.SHA256)
			}
		}
	}
	sort.Slice(ws.IOCs.Domains, func(i, j int) bool { return ws.IOCs.Domains[i] < ws.IOCs.Domains[j] })
	sort.Slice(ws.IOCs.IPs, func(i, j int) bool { return ws.IOCs.IPs[i] < ws.IOCs.IPs[j] })
	writeJSON(w, http.StatusOK, ws)
}

func (s *Server) taskCaseNotes(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	var body caseNotes
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	body.Notes = strings.TrimSpace(body.Notes)
	body.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	path := s.caseNotesPath(t.ID)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		writeErr(w, http.StatusInternalServerError, "notes unavailable")
		return
	}
	raw, _ := json.MarshalIndent(body, "", "  ")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		writeErr(w, http.StatusInternalServerError, "notes not saved")
		return
	}
	writeJSON(w, http.StatusOK, body)
}

func (s *Server) caseNotesPath(taskID string) string {
	return filepath.Join(s.m.dir, "tasks", taskID, "notes.json")
}

func (s *Server) readCaseNotes(taskID string) (caseNotes, error) {
	var out caseNotes
	raw, err := os.ReadFile(s.caseNotesPath(taskID))
	if err != nil {
		return out, err
	}
	err = json.Unmarshal(raw, &out)
	return out, err
}
