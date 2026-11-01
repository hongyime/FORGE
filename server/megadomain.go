package server

import (
	"context"
	"os"
	"strings"
	"time"
)

const (
	megadomainNeverStartEnv = "FORGE_NEVER_START_APEXES"
	// megadomainOldAge and megadomainLargeSurface are the starting thresholds
	// from the throughput plan: old roots with a large observed surface are the
	// only ones skipped; everything uncertain is engaged (fail-open ROE *).
	megadomainOldAge       = 365 * 24 * time.Hour
	megadomainLargeSurface = 1000
)

// megaDomainSignals is the injected signal source. Both signals may be unknown;
// an unknown signal never causes a skip.
type megaDomainSignals interface {
	FirstSeen(ctx context.Context, root string) (time.Time, bool)
	SubdomainCount(ctx context.Context, root string) (int, bool)
}

// megaDomainDecision is the combined rule outcome.
type megaDomainDecision struct {
	Skip   bool
	Reason string
}

// megaDomainNeverStart returns the configured apex list.
func megaDomainNeverStart() []string {
	raw := strings.TrimSpace(os.Getenv(megadomainNeverStartEnv))
	if raw == "" {
		return nil
	}
	var out []string
	for _, item := range strings.Split(raw, ",") {
		if item = strings.ToLower(strings.TrimSpace(item)); item != "" {
			out = append(out, item)
		}
	}
	return out
}

// megaDomainDecide applies: never-start always skips; otherwise skip only when
// the age and surface signals are both known and both old/large. Any unknown
// signal engages the root.
func megaDomainDecide(ctx context.Context, root string, signals megaDomainSignals) megaDomainDecision {
	root = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(root), "."))
	if root == "" {
		return megaDomainDecision{}
	}
	for _, apex := range megaDomainNeverStart() {
		if root == apex || strings.HasSuffix(root, "."+apex) {
			return megaDomainDecision{Skip: true, Reason: "never_start_apex"}
		}
	}
	if signals == nil {
		return megaDomainDecision{}
	}
	firstSeen, ageKnown := signals.FirstSeen(ctx, root)
	if !ageKnown || firstSeen.IsZero() || time.Since(firstSeen) < megadomainOldAge {
		return megaDomainDecision{}
	}
	count, surfaceKnown := signals.SubdomainCount(ctx, root)
	if !surfaceKnown || count < megadomainLargeSurface {
		return megaDomainDecision{}
	}
	return megaDomainDecision{Skip: true, Reason: "old_and_large"}
}

func (s *Server) megaDomainSignals() megaDomainSignals {
	if s != nil && s.megaDomainSignalFn != nil {
		return s.megaDomainSignalFn
	}
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil
	}
	return managerMegaDomainSignals{m: s.m}
}

func (s *Server) megaDomainDecisionFor(ctx context.Context, root string) megaDomainDecision {
	return megaDomainDecide(ctx, root, s.megaDomainSignals())
}

// managerMegaDomainSignals provides the surface signal from recorded assets; the
// age signal is unknown here (no CT/WHOIS source is wired), which fails open.
type managerMegaDomainSignals struct{ m *Manager }

func (managerMegaDomainSignals) FirstSeen(context.Context, string) (time.Time, bool) {
	return time.Time{}, false
}

func (m managerMegaDomainSignals) SubdomainCount(_ context.Context, root string) (int, bool) {
	if m.m == nil || m.m.pg == nil {
		return 0, false
	}
	var count int
	if err := m.m.pg.QueryRow(`SELECT count(*) FROM assets
WHERE type='subdomain' AND (domain=$1 OR root_domain=$1)`, root).Scan(&count); err != nil {
		return 0, false
	}
	return count, true
}
