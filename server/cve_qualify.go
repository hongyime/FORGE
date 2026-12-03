package server

import (
	"encoding/json"
	"regexp"
	"strings"

	"forge/agent/recipes"
	"forge/db"
)

var cveRecipeID = regexp.MustCompile(`^cve-\d{4}-\d{4,}$`)

func cveBlobs(facts []*db.Node, t *Task) []string {
	var blobs []string
	add := func(n *db.Node) {
		if n != nil && len(n.Payload) > 0 {
			blobs = append(blobs, strings.ToLower(string(n.Payload)))
		}
	}
	for _, n := range facts {
		add(n)
	}
	if t != nil && t.Store != nil {
		if findings, err := t.Store.ListByKind(db.KindFinding, 200); err == nil {
			for _, n := range findings {
				add(n)
			}
		}
	}
	return blobs
}

// qualifyCVECandidates keeps KEV recipes that name a CVE, require target
// authorization, and match a recorded finding or fact. Destructive commands
// stay out unless the destructive gate is on.
func qualifyCVECandidates(in []recipes.Recipe, blobs []string) ([]recipes.Recipe, []string) {
	var usable []recipes.Recipe
	var skipped []string
	for _, rec := range in {
		ok, reason := qualifyCVERecipe(rec, blobs)
		if !ok {
			skipped = append(skipped, "exploit "+rec.ID+" unqualified: "+reason)
			continue
		}
		usable = append(usable, rec)
	}
	return usable, skipped
}

// selectedExploitTemplateIDs returns the nuclei template ids recorded on the
// task's finding nodes. A finding contributes its template_id (or template-id)
// when matcher-status is not explicitly false, so a scanner hit can select an
// existing CVE recipe without adding a yaml file under skills/cve-recipes.
func selectedExploitTemplateIDs(findings []*db.Node) []string {
	var ids []string
	seen := map[string]bool{}
	for _, n := range findings {
		if n == nil {
			continue
		}
		for _, ev := range findingEvidenceObjects(n) {
			tid, ok := templateIDFromEvidence(ev)
			if !ok || seen[tid] {
				continue
			}
			seen[tid] = true
			ids = append(ids, tid)
		}
	}
	return ids
}

// templateIDFromEvidence reads a nuclei template id from one evidence object.
// A non-empty template_id (or template-id) qualifies unless matcher-status is
// explicitly false.
func templateIDFromEvidence(ev map[string]any) (string, bool) {
	if ev == nil {
		return "", false
	}
	if ms, ok := ev["matcher-status"].(bool); ok && !ms {
		return "", false
	}
	tid, _ := ev["template_id"].(string)
	if strings.TrimSpace(tid) == "" {
		tid, _ = ev["template-id"].(string)
	}
	tid = strings.TrimSpace(tid)
	if tid == "" {
		return "", false
	}
	return tid, true
}

// findingEvidenceObjects returns the candidate evidence JSON objects of a finding
// node: the node payload itself and any nested evidence.poc JSON string.
func findingEvidenceObjects(n *db.Node) []map[string]any {
	var out []map[string]any
	var payload map[string]any
	if json.Unmarshal(n.Payload, &payload) != nil {
		return out
	}
	out = append(out, payload)
	if ev, _ := payload["evidence"].(map[string]any); ev != nil {
		if poc, _ := ev["poc"].(string); strings.TrimSpace(poc) != "" {
			var inner map[string]any
			if json.Unmarshal([]byte(poc), &inner) == nil {
				out = append(out, inner)
			}
		}
	}
	return out
}

func qualifyCVERecipe(rec recipes.Recipe, blobs []string) (bool, string) {
	id := strings.ToLower(strings.TrimSpace(rec.ID))
	if !cveRecipeID.MatchString(id) {
		return false, "id is not a CVE recipe"
	}
	if !recipeHasPrecondition(rec, "target-authorization-confirmed") {
		return false, "missing target authorization precondition"
	}
	if !cveMentioned(id, blobs) {
		return false, "no matching finding or fact"
	}
	if recipeCommandDestructive(rec) && !typedPostDestructiveGate() {
		return false, "destructive command blocked"
	}
	return true, ""
}

func recipeHasPrecondition(rec recipes.Recipe, want string) bool {
	for _, p := range rec.Preconditions {
		if strings.EqualFold(strings.TrimSpace(p), want) {
			return true
		}
	}
	return false
}

func cveMentioned(id string, blobs []string) bool {
	upper := strings.ToUpper(id)
	for _, blob := range blobs {
		if strings.Contains(blob, id) || strings.Contains(strings.ToUpper(blob), upper) {
			return true
		}
	}
	return false
}

func recipeCommandDestructive(rec recipes.Recipe) bool {
	raw, _ := json.Marshal(rec.Steps)
	text := strings.ToLower(string(raw))
	for _, needle := range []string{"rm -rf", "mkfs", "dd if=", ":(){", "shutdown", "format c:"} {
		if strings.Contains(text, needle) {
			return true
		}
	}
	return false
}
