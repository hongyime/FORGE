package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMITRECoverage(t *testing.T) {
	rec := httptest.NewRecorder()
	(&Server{}).mitreCoverage(rec, httptest.NewRequest(http.MethodGet, "/api/mitre/coverage", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
	}
	var body struct {
		MappedRecipes int            `json:"mapped_recipes"`
		ByTactic      map[string]int `json:"by_tactic"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body.MappedRecipes == 0 || len(body.ByTactic) == 0 {
		t.Fatalf("unexpected coverage response: %s", rec.Body.String())
	}
}

func TestMITRETechniqueRecipes(t *testing.T) {
	s := &Server{}
	for _, tc := range []struct {
		path string
		want int
	}{
		{"/api/mitre/techniques/T1190/recipes", http.StatusOK},
		{"/api/mitre/techniques/nope/recipes", http.StatusBadRequest},
		{"/api/mitre/techniques/T9999/recipes", http.StatusNotFound},
	} {
		t.Run(tc.path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			req.SetPathValue("id", strings.TrimSuffix(strings.TrimPrefix(tc.path, "/api/mitre/techniques/"), "/recipes"))
			s.mitreTechniqueRecipes(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d, body=%s", rec.Code, tc.want, rec.Body.String())
			}
			if tc.want == http.StatusOK && !strings.Contains(rec.Body.String(), `"technique":"T1190"`) {
				t.Fatalf("missing technique in response: %s", rec.Body.String())
			}
		})
	}
}
