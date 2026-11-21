package server

import (
	"net/http"
	"regexp"
	"strings"

	"forge/agent"
)

var mitreTechniquePattern = regexp.MustCompile(`^T[0-9]{4}(?:\.[0-9]{3})?$`)

func (s *Server) mitreCoverage(w http.ResponseWriter, _ *http.Request) {
	mapper, err := agent.NewMITREMapper()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	mappedTechniques, totalTechniques, byTactic := mapper.Coverage()
	writeJSON(w, http.StatusOK, map[string]any{
		"mapped_recipes":    mapper.MappingCount(),
		"mapped_techniques": mappedTechniques,
		"total_techniques":  totalTechniques,
		"by_tactic":         byTactic,
	})
}

func (s *Server) mitreTechniqueRecipes(w http.ResponseWriter, r *http.Request) {
	technique := strings.ToUpper(r.PathValue("id"))
	if !mitreTechniquePattern.MatchString(technique) {
		writeErr(w, http.StatusBadRequest, "invalid MITRE technique ID")
		return
	}
	mapper, err := agent.NewMITREMapper()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	mappings := mapper.RecipesForTechnique(technique)
	if len(mappings) == 0 {
		writeErr(w, http.StatusNotFound, "no recipes mapped to MITRE technique")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"technique": technique, "recipes": mappings})
}
