package server

import (
	"bytes"
	"container/heap"
	"encoding/csv"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"forge/db"
)

// Attack-path computation over the asset graph.
//
// The heuristic is deliberately small and read-only:
//
//   - A node is "tier zero" when an asset's Category or AppName contains one of
//     the configured keywords with a non-alphanumeric boundary on both sides.
//     Keywords are case-insensitive and default to defaultTierZeroKeywords.
//     This is a naming heuristic, not an authoritative tier-zero inventory:
//     assets are labelled by whoever discovered them, so a missed keyword only
//     hides a path instead of producing a false one.
//   - Every non-company asset node (other than the tier-zero targets themselves)
//     is treated as a possible entry point. For each entry we return the cheapest
//     route to the nearest tier-zero target.
//   - Scores are cumulative edge costs: lower is better. Edge costs encode how
//     strong the observed relation is (an observed service is more work to pivot
//     through than two addresses in the same /24).
//   - Paths are capped at maxAttackHops edges and maxAttackPaths results.
//     Dijkstra tie-breaks on cost, then hop count, then node id so repeated runs
//     produce byte-identical output.

const (
	maxAttackPaths = 200
	maxAttackHops  = 12
	attackEps      = 1e-9
)

// defaultTierZeroKeywords is the built-in tier-zero naming heuristic.
var defaultTierZeroKeywords = []string{
	"domain-controller",
	"dc",
	"admin",
	"vpn",
	"jump-host",
	"ci",
	"kubernetes",
}

// attackPath is one entry-to-target route through the asset graph.
type attackPath struct {
	From    string   `json:"from"`
	To      string   `json:"to"`
	Hops    []string `json:"hops"`
	Score   float64  `json:"score"`
	Reasons []string `json:"reasons"`
}

type attackNode struct {
	ID    string
	Label string
	Type  string
}

type attackEdge struct {
	From   string
	To     string
	Weight float64
	Reason string
}

type attackGraph struct {
	nodes   map[string]attackNode
	adj     map[string][]attackEdge
	edgeSet map[string]attackEdge
}

func newAttackGraph() *attackGraph {
	return &attackGraph{
		nodes:   map[string]attackNode{},
		adj:     map[string][]attackEdge{},
		edgeSet: map[string]attackEdge{},
	}
}

func (g *attackGraph) ensureNode(id, label, typ string) {
	if id == "" {
		return
	}
	if _, ok := g.nodes[id]; ok {
		return
	}
	g.nodes[id] = attackNode{ID: id, Label: label, Type: typ}
}

func (g *attackGraph) addEdge(from, to string, weight float64, reason string) {
	if from == "" || to == "" || from == to {
		return
	}
	key := from + "\x00" + to + "\x00" + reason
	if _, ok := g.edgeSet[key]; ok {
		return
	}
	e := attackEdge{From: from, To: to, Weight: weight, Reason: reason}
	g.edgeSet[key] = e
	g.adj[from] = append(g.adj[from], e)
}

// finalize sorts adjacency so traversal never depends on asset input order.
func (g *attackGraph) finalize() {
	for from := range g.adj {
		edges := g.adj[from]
		sort.Slice(edges, func(i, j int) bool {
			if edges[i].To != edges[j].To {
				return edges[i].To < edges[j].To
			}
			if edges[i].Reason != edges[j].Reason {
				return edges[i].Reason < edges[j].Reason
			}
			return edges[i].Weight < edges[j].Weight
		})
		g.adj[from] = edges
	}
}

func assetNodeID(a *db.Asset) string {
	if a == nil {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(a.Type)) {
	case "root_domain", "subdomain":
		host := strings.ToLower(strings.TrimSpace(a.Domain))
		if host == "" {
			host = strings.ToLower(strings.TrimSpace(a.RootDomain))
		}
		if host == "" {
			return ""
		}
		return "domain:" + host
	case "ip":
		ip := strings.TrimSpace(a.IP)
		if ip == "" {
			return ""
		}
		return "ip:" + ip
	case "service":
		if u := strings.TrimSpace(a.URL); u != "" {
			return "service:" + strings.ToLower(u)
		}
		host := strings.ToLower(strings.TrimSpace(a.Domain))
		if host == "" {
			host = strings.TrimSpace(a.IP)
		}
		if host == "" {
			return ""
		}
		port := 0
		if a.Port != nil {
			port = *a.Port
		}
		return "service:" + host + ":" + strconv.Itoa(port) + ":" + strings.ToLower(strings.TrimSpace(a.ServiceName))
	case "endpoint":
		u := strings.TrimSpace(a.URL)
		if u == "" {
			return ""
		}
		return "endpoint:" + strings.ToUpper(strings.TrimSpace(a.Method)) + " " + strings.ToLower(u)
	case "app":
		if b := strings.TrimSpace(a.BundleID); b != "" {
			return "app:" + b
		}
		if n := strings.ToLower(strings.TrimSpace(a.AppName)); n != "" {
			return "app:" + n
		}
	}
	return ""
}

func assetNodeLabel(a *db.Asset) string {
	switch strings.ToLower(strings.TrimSpace(a.Type)) {
	case "root_domain", "subdomain":
		if a.Domain != "" {
			return a.Domain
		}
		return a.RootDomain
	case "ip":
		return a.IP
	case "service", "endpoint":
		if a.URL != "" {
			return a.URL
		}
		return a.Domain
	case "app":
		if a.AppName != "" {
			return a.AppName
		}
		return a.BundleID
	}
	return ""
}

func assetNodeType(a *db.Asset) string {
	typ := strings.ToLower(strings.TrimSpace(a.Type))
	switch typ {
	case "root_domain", "subdomain":
		return "domain"
	case "ip", "service", "endpoint", "app":
		return typ
	}
	return typ
}

func buildAttackGraph(assets []*db.Asset) *attackGraph {
	g := newAttackGraph()
	var ipAssets []*db.Asset

	for _, a := range assets {
		id := assetNodeID(a)
		if id == "" {
			continue
		}
		g.ensureNode(id, assetNodeLabel(a), assetNodeType(a))

		switch strings.ToLower(strings.TrimSpace(a.Type)) {
		case "root_domain", "subdomain":
			host := strings.ToLower(strings.TrimSpace(a.Domain))
			parent := strings.ToLower(strings.TrimSpace(a.RootDomain))
			if parent != "" && parent != host {
				pid := "domain:" + parent
				g.ensureNode(pid, parent, "domain")
				g.addEdge(pid, id, 0.5, "subdomain_of")
			}
		case "service", "endpoint":
			host := strings.ToLower(strings.TrimSpace(a.Domain))
			if host == "" {
				host = hostOfURL(a.URL)
			}
			if host != "" {
				hid := "domain:" + host
				g.ensureNode(hid, host, "domain")
				g.addEdge(hid, id, 0.8, "hosts")
			}
			if ip := strings.TrimSpace(a.IP); ip != "" {
				iid := "ip:" + ip
				g.ensureNode(iid, ip, "ip")
				g.addEdge(id, iid, 0.7, "hosted_on")
			}
		case "ip":
			ipAssets = append(ipAssets, a)
		}

		if a.CompanyID != nil {
			cid := "company:" + strconv.FormatInt(*a.CompanyID, 10)
			g.ensureNode(cid, fmt.Sprintf("company %d", *a.CompanyID), "company")
			// Bidirectional so assets owned by the same company can pivot through
			// the shared company node.
			g.addEdge(id, cid, 0.9, "owned_by_company")
			g.addEdge(cid, id, 0.9, "company_asset")
		}
	}

	bySegment := map[string][]string{}
	for _, a := range ipAssets {
		ip := strings.TrimSpace(a.IP)
		seg := strings.TrimSpace(a.CSegment)
		if ip == "" || seg == "" {
			continue
		}
		bySegment[seg] = append(bySegment[seg], "ip:"+ip)
	}
	for _, ids := range bySegment {
		sort.Strings(ids)
		ids = dedupeStrings(ids)
		if len(ids) < 2 {
			continue
		}
		if len(ids) > 100 {
			// shortcut: very large segments use a bidirectional chain instead of
			// all peer pairs; upgrade to peer edges if exact per-pair costs matter.
			for i := 1; i < len(ids); i++ {
				g.addEdge(ids[i-1], ids[i], 0.4, "same_segment")
				g.addEdge(ids[i], ids[i-1], 0.4, "same_segment")
			}
			continue
		}
		for i := range ids {
			for j := range ids {
				if i == j {
					continue
				}
				g.addEdge(ids[i], ids[j], 0.4, "same_segment")
			}
		}
	}

	g.finalize()
	return g
}

func dedupeStrings(in []string) []string {
	if len(in) < 2 {
		return in
	}
	out := in[:1]
	for _, s := range in[1:] {
		if s != out[len(out)-1] {
			out = append(out, s)
		}
	}
	return out
}

// containsTierZeroKeyword reports whether value contains keyword at a
// non-alphanumeric boundary, case-insensitively.
func containsTierZeroKeyword(value, keyword string) bool {
	v := strings.ToLower(strings.TrimSpace(value))
	k := strings.ToLower(strings.TrimSpace(keyword))
	if v == "" || k == "" {
		return false
	}
	for start := 0; start <= len(v)-len(k); {
		i := strings.Index(v[start:], k)
		if i < 0 {
			return false
		}
		i += start
		before := i == 0 || !isAlphaNum(v[i-1])
		after := i+len(k) == len(v) || !isAlphaNum(v[i+len(k)])
		if before && after {
			return true
		}
		start = i + 1
	}
	return false
}

func isAlphaNum(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= '0' && b <= '9'
}

func matchesTierZero(value string, keywords []string) bool {
	for _, k := range keywords {
		if containsTierZeroKeyword(value, k) {
			return true
		}
	}
	return false
}

// tierZeroNodeIDs returns the sorted asset-node ids whose Category or AppName
// matches the keyword heuristic. An empty keyword list uses the defaults.
func tierZeroNodeIDs(assets []*db.Asset, keywords []string) []string {
	if len(keywords) == 0 {
		keywords = defaultTierZeroKeywords
	}
	seen := map[string]bool{}
	var out []string
	for _, a := range assets {
		if a == nil {
			continue
		}
		if !matchesTierZero(a.Category, keywords) && !matchesTierZero(a.AppName, keywords) {
			continue
		}
		id := assetNodeID(a)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

type dijkstraItem struct {
	node  string
	dist  float64
	hops  int
	index int
}

type dijkstraQueue []*dijkstraItem

func (q dijkstraQueue) Len() int { return len(q) }
func (q dijkstraQueue) Less(i, j int) bool {
	if math.Abs(q[i].dist-q[j].dist) > attackEps {
		return q[i].dist < q[j].dist
	}
	if q[i].hops != q[j].hops {
		return q[i].hops < q[j].hops
	}
	return q[i].node < q[j].node
}
func (q dijkstraQueue) Swap(i, j int) {
	q[i], q[j] = q[j], q[i]
	q[i].index = i
	q[j].index = j
}
func (q *dijkstraQueue) Push(x any) {
	item := x.(*dijkstraItem)
	item.index = len(*q)
	*q = append(*q, item)
}
func (q *dijkstraQueue) Pop() any {
	old := *q
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	item.index = -1
	*q = old[:n-1]
	return item
}

// shortestPath returns the cheapest route from start to any target within the
// hop cap. Ties are broken deterministically by hop count and node id.
func shortestPath(g *attackGraph, start string, targets map[string]bool) (attackPath, bool) {
	dist := map[string]float64{start: 0}
	hops := map[string]int{start: 0}
	prev := map[string]string{}
	prevReason := map[string]string{}
	settled := map[string]bool{}

	q := &dijkstraQueue{{node: start}}
	heap.Init(q)
	for q.Len() > 0 {
		item := heap.Pop(q).(*dijkstraItem)
		if settled[item.node] {
			continue
		}
		settled[item.node] = true
		if item.node != start && targets[item.node] {
			return reconstructAttackPath(start, item.node, dist, prev, prevReason), true
		}
		for _, e := range g.adj[item.node] {
			nh := hops[item.node] + 1
			if nh > maxAttackHops {
				continue
			}
			nd := dist[item.node] + e.Weight
			old, seen := dist[e.To]
			if !seen || nd < old-attackEps {
				dist[e.To] = nd
				hops[e.To] = nh
				prev[e.To] = item.node
				prevReason[e.To] = e.Reason
				heap.Push(q, &dijkstraItem{node: e.To, dist: nd, hops: nh})
			}
		}
	}
	return attackPath{}, false
}

func reconstructAttackPath(start, target string, dist map[string]float64, prev map[string]string, prevReason map[string]string) attackPath {
	hops := []string{target}
	reasons := []string{}
	cur := target
	for cur != start {
		p, ok := prev[cur]
		if !ok {
			break
		}
		reasons = append([]string{prevReason[cur]}, reasons...)
		hops = append([]string{p}, hops...)
		cur = p
	}
	return attackPath{From: start, To: target, Hops: hops, Score: dist[target], Reasons: reasons}
}

// computeAttackPaths returns at most limit (default maxAttackPaths) entry-to-
// tier-zero paths. tierZero is the keyword heuristic list; empty means defaults.
func computeAttackPaths(assets []*db.Asset, tierZero []string, limit int) []attackPath {
	paths, _ := computeAttackPathsLimited(assets, tierZero, limit)
	return paths
}

func computeAttackPathsLimited(assets []*db.Asset, tierZero []string, limit int) ([]attackPath, bool) {
	g := buildAttackGraph(assets)
	targets := tierZeroNodeIDs(assets, tierZero)
	if len(targets) == 0 {
		return []attackPath{}, false
	}
	targetSet := make(map[string]bool, len(targets))
	for _, id := range targets {
		targetSet[id] = true
	}

	entries := make([]string, 0, len(g.nodes))
	for id, n := range g.nodes {
		if n.Type == "company" || targetSet[id] {
			continue
		}
		entries = append(entries, id)
	}
	sort.Strings(entries)

	paths := make([]attackPath, 0, len(entries))
	for _, entry := range entries {
		if p, ok := shortestPath(g, entry, targetSet); ok {
			paths = append(paths, p)
		}
	}
	sort.Slice(paths, func(i, j int) bool {
		if math.Abs(paths[i].Score-paths[j].Score) > attackEps {
			return paths[i].Score < paths[j].Score
		}
		if paths[i].From != paths[j].From {
			return paths[i].From < paths[j].From
		}
		return paths[i].To < paths[j].To
	})

	if limit <= 0 || limit > maxAttackPaths {
		limit = maxAttackPaths
	}
	truncated := len(paths) > limit
	if truncated {
		paths = paths[:limit]
	}
	return paths, truncated
}

// =====================================================================
// Graph export
// =====================================================================

type graphExportNode struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Type  string `json:"type"`
}

type graphExportEdge struct {
	Source string  `json:"source"`
	Target string  `json:"target"`
	Type   string  `json:"type"`
	Weight float64 `json:"weight"`
}

type graphExport struct {
	Nodes []graphExportNode `json:"nodes"`
	Edges []graphExportEdge `json:"edges"`
}

func buildGraphExport(assets []*db.Asset) graphExport {
	g := buildAttackGraph(assets)
	nodes := make([]graphExportNode, 0, len(g.nodes))
	for _, n := range g.nodes {
		nodes = append(nodes, graphExportNode{ID: n.ID, Label: n.Label, Type: n.Type})
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })

	edges := make([]graphExportEdge, 0, len(g.edgeSet))
	for _, e := range g.edgeSet {
		edges = append(edges, graphExportEdge{Source: e.From, Target: e.To, Type: e.Reason, Weight: e.Weight})
	}
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].Source != edges[j].Source {
			return edges[i].Source < edges[j].Source
		}
		if edges[i].Target != edges[j].Target {
			return edges[i].Target < edges[j].Target
		}
		return edges[i].Type < edges[j].Type
	})
	if nodes == nil {
		nodes = []graphExportNode{}
	}
	if edges == nil {
		edges = []graphExportEdge{}
	}
	return graphExport{Nodes: nodes, Edges: edges}
}

func neo4jNodesCSV(exp graphExport) string {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{":ID", ":LABEL"})
	for _, n := range exp.Nodes {
		_ = w.Write([]string{n.ID, n.Type})
	}
	w.Flush()
	return buf.String()
}

func neo4jEdgesCSV(exp graphExport) string {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{":START_ID", ":END_ID", ":TYPE"})
	for _, e := range exp.Edges {
		_ = w.Write([]string{e.Source, e.Target, e.Type})
	}
	w.Flush()
	return buf.String()
}

// =====================================================================
// HTTP handlers
// =====================================================================

type attackPathsResponse struct {
	TaskID    string       `json:"task_id"`
	TierZero  []string     `json:"tier_zero"`
	Paths     []attackPath `json:"paths"`
	Truncated bool         `json:"truncated"`
}

// GET /api/attack-paths?task=<id>[&tier_zero=a,b][&limit=n]
func (s *Server) taskAttackPaths(w http.ResponseWriter, r *http.Request) {
	raw := strings.TrimSpace(r.URL.Query().Get("task"))
	if raw == "" {
		writeErr(w, http.StatusBadRequest, "task id required")
		return
	}
	t, ok := s.m.Task(raw)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, err := parseTaskID(t.ID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad task id")
		return
	}
	as := s.assetStore()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}

	var assets []*db.Asset
	for _, typ := range caseAssetTypes {
		if got, err := as.QueryByTask(taskID, typ, 5000, 0); err == nil {
			assets = append(assets, got...)
		}
	}

	keywords := defaultTierZeroKeywords
	if raw := strings.TrimSpace(r.URL.Query().Get("tier_zero")); raw != "" {
		keywords = nil
		for _, part := range strings.Split(raw, ",") {
			if p := strings.TrimSpace(part); p != "" {
				keywords = append(keywords, p)
			}
		}
	}

	limit := 0
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			limit = n
		}
	}

	paths, truncated := computeAttackPathsLimited(assets, keywords, limit)
	writeJSON(w, http.StatusOK, attackPathsResponse{
		TaskID:    t.ID,
		TierZero:  tierZeroNodeIDs(assets, keywords),
		Paths:     paths,
		Truncated: truncated,
	})
}

// GET /api/graph/export?format=json|neo4j|neo4j-nodes|neo4j-edges
//
//	json         -> {"nodes":[...],"edges":[...]}
//	neo4j-nodes  -> one CSV document with :ID,:LABEL
//	neo4j-edges  -> one CSV document with :START_ID,:END_ID,:TYPE
//	neo4j        -> the two CSV documents above, separated by a line containing --
//
// Separate node/edge streams are preferred for large imports; the combined
// "neo4j" form exists because some one-shot importers only accept a single file.
func (s *Server) graphExport(w http.ResponseWriter, r *http.Request) {
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "json"
	}
	switch format {
	case "json", "neo4j", "neo4j-nodes", "neo4j-edges":
	default:
		writeErr(w, http.StatusBadRequest, "unsupported format: "+format)
		return
	}

	as := s.assetStore()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	var assets []*db.Asset
	for _, typ := range caseAssetTypes {
		if got, err := as.QueryByType(typ, 100000, 0); err == nil {
			assets = append(assets, got...)
		}
	}
	exp := buildGraphExport(assets)

	switch format {
	case "json":
		writeJSON(w, http.StatusOK, exp)
	case "neo4j-nodes":
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		_, _ = w.Write([]byte(neo4jNodesCSV(exp)))
	case "neo4j-edges":
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		_, _ = w.Write([]byte(neo4jEdgesCSV(exp)))
	default:
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(neo4jNodesCSV(exp) + "--\n" + neo4jEdgesCSV(exp)))
	}
}
