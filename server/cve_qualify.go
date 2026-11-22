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
