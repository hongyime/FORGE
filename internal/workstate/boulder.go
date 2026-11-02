package workstate

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type boulderFile struct {
	ActiveWorkID string `json:"active_work_id"`
	Works        map[string]struct {
		ActivePlan string `json:"active_plan"`
		PlanName   string `json:"plan_name"`
		Status     string `json:"status"`
	} `json:"works"`
}

// ActivePlan resolves the active plan from .omo/boulder.json. The recorded
// active_plan may be absolute from another checkout (including Windows paths),
// so an existing relative path resolved against root wins, with a
// .omo/plans/<plan_name>.md fallback.
func ActivePlan(root string) (path, name string, err error) {
	data, err := os.ReadFile(filepath.Join(root, ".omo", "boulder.json"))
	if err != nil {
		return "", "", fmt.Errorf("read boulder: %w", err)
	}
	var b boulderFile
	if err := json.Unmarshal(data, &b); err != nil {
		return "", "", fmt.Errorf("parse boulder: %w", err)
	}
	if b.ActiveWorkID == "" {
		return "", "", fmt.Errorf("boulder has no active_work_id")
	}
	w, ok := b.Works[b.ActiveWorkID]
	if !ok {
		return "", "", fmt.Errorf("boulder active_work_id %q has no works entry", b.ActiveWorkID)
	}

	name = w.PlanName
	if name == "" {
		name = strings.TrimSuffix(filepath.Base(w.ActivePlan), ".md")
	}

	candidates := make([]string, 0, 2)
	if w.ActivePlan != "" {
		c := w.ActivePlan
		if !filepath.IsAbs(c) {
			c = filepath.Join(root, c)
		}
		candidates = append(candidates, c)
	}
	if w.PlanName != "" {
		candidates = append(candidates, filepath.Join(root, ".omo", "plans", w.PlanName+".md"))
	}
	for _, c := range candidates {
		if fileExists(c) {
			return c, name, nil
		}
	}
	return "", "", fmt.Errorf("active plan %q not found", w.ActivePlan)
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
