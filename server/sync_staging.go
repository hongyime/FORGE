package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"forge/agent/recipes"
)

// SyncOutcome is the terminal manifest of one staged recipe sync (S1/S2).
// The cron runner persists it as a sync_runs row and emits the matching
// run events; handlers fill it through their LastOutcome pointer.
type SyncOutcome struct {
	FeedKind           string
	SourceID           string
	SourceSHA256       string
	TransformerVersion string
	InputCount         int64
	OutputCount        int64
	CandidateSHA256    string
	PriorSHA256        string
	PromotedSHA256     string
	Outcome            string // promoted|no_op|validated|quarantined|failed
	RetryClass         string
	ValidationRef      string
	DurationMS         int64
}

// TreeHash returns the content hash and file count of a recipe directory:
// SHA-256 over sorted "relpath\n<file-sha256>\n" entries. A missing or empty
// directory hashes as the empty tree.
func TreeHash(dir string) (string, int, error) {
	empty := sha256.Sum256(nil)
	var rels []string
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return filepath.SkipDir
			}
			return err
		}
		if info.IsDir() {
			return nil
		}
		rel, rerr := filepath.Rel(dir, path)
		if rerr != nil {
			return rerr
		}
		rels = append(rels, rel)
		return nil
	})
	if err != nil && !os.IsNotExist(err) {
		return "", 0, err
	}
	sort.Strings(rels)
	h := sha256.New()
	for _, rel := range rels {
		raw, rerr := os.ReadFile(filepath.Join(dir, rel))
		if rerr != nil {
			return "", 0, rerr
		}
		sum := sha256.Sum256(raw)
		fmt.Fprintf(h, "%s\n%s\n", rel, hex.EncodeToString(sum[:]))
	}
	if len(rels) == 0 {
		return hex.EncodeToString(empty[:]), 0, nil
	}
	return hex.EncodeToString(h.Sum(nil)), len(rels), nil
}

// SeedCandidate copies the active tree's recipe files into a fresh private
// candidate directory so generation overlays new files without mutating the
// active tree. Non-recipe files are not copied.
func SeedCandidate(activeDir, candidateDir string) error {
	if err := os.MkdirAll(candidateDir, 0700); err != nil {
		return err
	}
	entries, err := os.ReadDir(activeDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		switch strings.ToLower(filepath.Ext(e.Name())) {
		case ".yaml", ".yml":
		default:
			continue
		}
		raw, err := os.ReadFile(filepath.Join(activeDir, e.Name()))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(candidateDir, e.Name()), raw, 0600); err != nil {
			return err
		}
	}
	return nil
}

// ValidateCandidateDir runs the strict existing recipe loader over a
// candidate tree. An empty tree is a valid no-op candidate.
func ValidateCandidateDir(dir string) error {
	_, count, err := TreeHash(dir)
	if err != nil {
		return err
	}
	if count == 0 {
		return nil
	}
	_, err = recipes.LoadDir(dir)
	return err
}

// PromoteCandidate atomically swaps a validated candidate tree into the
// active directory: the prior tree is renamed aside first and restored if
// the candidate rename fails, so an interruption before the swap leaves the
// old active tree byte-identical.
func PromoteCandidate(candidateDir, activeDir string) error {
	if err := os.MkdirAll(filepath.Dir(activeDir), 0755); err != nil {
		return err
	}
	backup := fmt.Sprintf("%s.old-%d", activeDir, time.Now().UnixNano())
	hadActive := false
	if _, err := os.Stat(activeDir); err == nil {
		hadActive = true
		if err := os.Rename(activeDir, backup); err != nil {
			return fmt.Errorf("promote: set aside active tree: %w", err)
		}
	}
	if err := os.Rename(candidateDir, activeDir); err != nil {
		if hadActive {
			_ = os.Rename(backup, activeDir)
		}
		return fmt.Errorf("promote: install candidate tree: %w", err)
	}
	if hadActive {
		_ = os.RemoveAll(backup)
	}
	return nil
}

func pruneQuarantine(root string, keep int) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	type item struct {
		path string
		mod  time.Time
	}
	var items []item
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || !e.IsDir() {
			continue
		}
		items = append(items, item{filepath.Join(root, e.Name()), info.ModTime()})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].mod.After(items[j].mod) })
	if len(items) <= keep {
		return
	}
	for _, it := range items[keep:] {
		_ = os.RemoveAll(it.path)
	}
}

// runStagedSync executes generate against a seeded private candidate tree,
// validates the result, and either promotes it atomically, records a no-op
// (identical content hash), quarantines it bounded, or leaves the active
// tree untouched. DryRun validates but never promotes.
func runStagedSync(activeDir string, dryRun bool, feedKind, sourceID, transformer string, generate func(candidateDir string) (int64, error)) (SyncOutcome, error) {
	start := time.Now()
	out := SyncOutcome{FeedKind: feedKind, SourceID: sourceID, TransformerVersion: transformer, Outcome: "failed", RetryClass: "transient"}
	priorHash, _, err := TreeHash(activeDir)
	if err != nil {
		return out, fmt.Errorf("staged sync prior hash: %w", err)
	}
	out.PriorSHA256 = priorHash
	out.SourceSHA256 = priorHash // canonical content identity when no fetcher hash exists

	stagingRoot := filepath.Join(filepath.Dir(activeDir), ".forge-sync-staging")
	if err := os.MkdirAll(stagingRoot, 0700); err != nil {
		return out, err
	}
	_ = os.Chmod(stagingRoot, 0700)
	runDir, err := os.MkdirTemp(stagingRoot, "run-*")
	if err != nil {
		return out, err
	}
	defer os.RemoveAll(runDir) //nolint:errcheck
	candidate := filepath.Join(runDir, "candidate")
	if err := SeedCandidate(activeDir, candidate); err != nil {
		return out, err
	}
	generated, gerr := generate(candidate)
	out.InputCount = generated
	out.OutputCount = generated
	out.DurationMS = time.Since(start).Milliseconds()
	if gerr != nil {
		out.ValidationRef = boundedSyncRef(gerr.Error())
		return out, gerr
	}
	candHash, _, err := TreeHash(candidate)
	if err != nil {
		return out, err
	}
	out.CandidateSHA256 = candHash
	out.PromotedSHA256 = priorHash
	if candHash == priorHash {
		out.Outcome = "no_op"
		out.RetryClass = "none"
		return out, nil
	}
	if verr := ValidateCandidateDir(candidate); verr != nil {
		out.Outcome = "quarantined"
		out.RetryClass = "validation"
		out.ValidationRef = boundedSyncRef(verr.Error())
		out.PromotedSHA256 = priorHash
		qdir := filepath.Join(stagingRoot, "quarantine", filepath.Base(runDir))
		if err := os.MkdirAll(filepath.Dir(qdir), 0700); err == nil {
			if rerr := os.Rename(candidate, qdir); rerr == nil {
				pruneQuarantine(filepath.Dir(qdir), 3)
			}
		}
		return out, verr
	}
	if dryRun {
		out.Outcome = "validated"
		out.RetryClass = "none"
		return out, nil
	}
	if err := PromoteCandidate(candidate, activeDir); err != nil {
		out.ValidationRef = boundedSyncRef(err.Error())
		return out, err
	}
	promotedHash, _, err := TreeHash(activeDir)
	if err != nil {
		return out, err
	}
	out.PromotedSHA256 = promotedHash
	out.Outcome = "promoted"
	out.RetryClass = "none"
	out.DurationMS = time.Since(start).Milliseconds()
	return out, nil
}

func boundedSyncRef(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' {
			return ' '
		}
		return r
	}, s)
	if len(s) > 160 {
		return s[:160]
	}
	return s
}
