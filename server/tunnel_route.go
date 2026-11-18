package server

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"

	"forge/db"
	"forge/server/tunnel"
)

// serveTunnelWS mounts the authenticated WebSocket tunnel on the existing mux.
// requireAuth wraps the whole mux, so this route is JWT-gated like every other
// /api route and deliberately NOT exempted.
func (s *Server) serveTunnelWS(w http.ResponseWriter, r *http.Request) {
	s.tunnelServer().ServeHTTP(w, r)
}

func (s *Server) tunnelServer() *tunnel.Server {
	s.tunnelOnce.Do(func() {
		var store tunnel.Store
		if s.m != nil && s.m.PG() != nil {
			store = tunnelDBStore{db: s.m.PG()}
		}
		s.tunnelSrv = tunnel.New(tunnel.ConfigFromEnv(), store)
	})
	return s.tunnelSrv
}

// tunnelDBStore adapts PostgreSQL to the tunnel's Store contract.
type tunnelDBStore struct{ db *db.DB }

func (s tunnelDBStore) TaskRunnable(id int64) (bool, error) {
	t, err := s.db.GetTask(id)
	if err != nil {
		return false, err
	}
	if t == nil {
		return false, nil
	}
	return !db.IsTerminal(t.Status), nil
}

func (s tunnelDBStore) RecordActivity(taskID int64, summary string) error {
	t, err := s.db.GetTask(taskID)
	if err != nil {
		return err
	}
	if t == nil {
		return nil
	}
	_, err = s.db.Exploration(t.ExplorationID).AppendActivity(db.Activity{
		Worker:  "tunnel",
		Kind:    "tunnel",
		Summary: summary,
	})
	return err
}

// ScopeDecision checks the operator-maintained feed immediately before the
// tunnel's target socket connects and writes one audit row for every decision.
func (s tunnelDBStore) ScopeDecision(taskID int64, target string) (bool, error) {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return false, err
	}
	host, _, err = normalizeIntakeTarget(host)
	if err != nil {
		return false, err
	}
	feedFileMu.Lock()
	raw, readErr := os.ReadFile(targetFeedPath())
	feedFileMu.Unlock()
	allowed := false
	if readErr == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			candidate, _, err := normalizeIntakeTarget(strings.TrimSpace(line))
			if err == nil && candidate == host {
				allowed = true
				break
			}
		}
	}
	task, err := s.db.GetTask(taskID)
	if err != nil {
		return false, err
	}
	if task == nil {
		return false, nil
	}
	decision := "blocked"
	if allowed {
		decision = "allowed"
	}
	meta, _ := json.Marshal(map[string]any{
		"decision":    decision,
		"target_hash": hashFeedTarget(host),
	})
	_, err = s.db.Exploration(task.ExplorationID).AppendActivity(db.Activity{
		Worker: "tunnel", Kind: "scope_decision",
		Summary:  fmt.Sprintf("ScopeDecision %s for target %s", decision, hashFeedTarget(host)),
		Metadata: meta,
	})
	return allowed, err
}
