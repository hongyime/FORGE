package server

import (
	"context"
	"encoding/json"
	"net"

	"forge/db"
	actool "forge/internal/norma/tool"
	"forge/server/ptr"
)

// ptrAssets returns the asset store, or nil when the server has no database
// (the DNS result is still returned, the graph write is skipped).
func (s *Server) ptrAssets() *db.AssetStore {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil
	}
	return s.m.pg.Assets()
}

// ptrCorrelateTools is the host tool set for PTR/A/AAAA correlation.
func (s *Server) ptrCorrelateTools() []actool.CoreTool {
	return []actool.CoreTool{s.ptrCorrelateTool()}
}

// ptrCorrelateTool returns `ptr_correlate` bound to the default net.Resolver.
func (s *Server) ptrCorrelateTool() actool.CoreTool {
	return s.ptrCorrelateToolWith(net.DefaultResolver)
}

// ptrCorrelateToolWith builds the tool around an injectable resolver so tests
// exercise the real pairing/recording path without network access.
func (s *Server) ptrCorrelateToolWith(res ptr.Resolver) actool.CoreTool {
	return wrTool("ptr_correlate",
		"Bounded PTR/A/AAAA correlation (DNS only, no HTTP). "+
			"With ip: reverse-resolve it (PTR), then forward-resolve each returned name; a name is a confirmed pair only when it resolves back to that IP, and unconfirmed PTR names are reported without a graph link. "+
			"With domain: forward-resolve A/AAAA and pair the domain with each address. "+
			"Confirmed pairs are written into the asset graph through the existing subdomain/IP upsert path (idempotent, no duplicates). "+
			"Returns {ptr_names, forwards, pairs[{domain, ips, confirmed, source}], graph, note}. "+
			"Record conclusions with record_fact and keep provenance=ptr_correlate.",
		objSchema(map[string]any{
			"ip":     strParam("IPv4/IPv6 address to reverse-resolve (PTR)"),
			"domain": strParam("Hostname to forward-resolve (A/AAAA)"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IP     string `json:"ip"`
				Domain string `json:"domain"`
			}
			_ = json.Unmarshal(in, &a)
			var sink func(domain string)
			if s != nil {
				sink = func(domain string) {
					s.enqueueDiscoveredTargets([]string{domain}, "subdomain")
				}
			}
			c := ptr.New(res, s.ptrAssets(), sink, ptr.LookupTimeout)
			out, err := c.Correlate(ctx, a.IP, a.Domain)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(out)
		})
}

// seedPTRCorrelate seeds the tool into the tools table (first-insert only, like
// the other host tools) and default-binds it to the worker. Re-running is a
// no-op, so a user-edited binding is never overwritten on restart.
func (s *Server) seedPTRCorrelate() error {
	for _, t := range s.ptrCorrelateTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal([]string{"worker"})
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
	}
	return nil
}

// containsString is retained for root-package callers (endpoint promoter);
// the ptr package carries its own copy.
func containsString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
