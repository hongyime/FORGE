package server

import (
	"net/http"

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
