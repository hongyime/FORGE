package server

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"forge/db"
)

type iocNode struct {
	ID        string         `json:"id"`
	Type      string         `json:"type"`
	Value     string         `json:"value"`
	Canonical string         `json:"canonical"`
	FirstSeen string         `json:"first_seen,omitempty"`
	LastSeen  string         `json:"last_seen,omitempty"`
	Attrs     map[string]any `json:"attrs,omitempty"`
	Source    string         `json:"source,omitempty"`
}

type iocEvidenceRef struct {
	AssetID    *int64 `json:"asset_id,omitempty"`
	ActivityID *int64 `json:"activity_id,omitempty"`
	FilePath   string `json:"file_path,omitempty"`
}

type iocEdge struct {
	Source     string          `json:"source"`
	Target     string          `json:"target"`
	Relation   string          `json:"relation"`
	Confidence float64         `json:"confidence"`
	Evidence   *iocEvidenceRef `json:"evidence,omitempty"`
}

type iocRejected struct {
	Type   string `json:"type"`
	Value  string `json:"value"`
	Reason string `json:"reason"`
}

type iocGraph struct {
	TaskID    string        `json:"task_id"`
	Nodes     []iocNode     `json:"nodes"`
	Edges     []iocEdge     `json:"edges"`
	Rejected  []iocRejected `json:"rejected"`
	Truncated bool          `json:"truncated"`
}

// iocEvidenceFile is one evidence file available to the graph; ModTime seeds the
// node's last_seen because a hash has no intrinsic observation time.
type iocEvidenceFile struct {
	Path    string
	Size    int64
	SHA256  string
	ModTime time.Time
}

type iocBuildInput struct {
	TaskID   string
	Assets   []*db.Asset
	Entities []*db.IOCEntity
	Evidence []iocEvidenceFile
	Pivots   []*db.RejectedPivot
	Seed     string
	Hops     int
}

const maxIOCEdges = 500

type iocBuilder struct {
	nodes       map[string]*iocNode
	edges       map[string]*iocEdge
	order       []string
	rejected    map[string]iocRejected
	rejectOrder []string
}

func newIOCBuilder() *iocBuilder {
	return &iocBuilder{
		nodes:    map[string]*iocNode{},
		edges:    map[string]*iocEdge{},
		rejected: map[string]iocRejected{},
	}
}

func (b *iocBuilder) reject(typ, value, reason string) {
	key := typ + "|" + value
	if _, ok := b.rejected[key]; ok {
		return
	}
	b.rejected[key] = iocRejected{Type: typ, Value: value, Reason: reason}
	b.rejectOrder = append(b.rejectOrder, key)
}

// node adds or merges a node. It returns "" when the value is empty or the node
// is shared infrastructure that must not be expanded.
func (b *iocBuilder) node(typ, raw string, attrs map[string]any, source, firstSeen, lastSeen string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	canonical := canonValue(typ, raw)
	if canonical == "" {
		return ""
	}
	if typ == "domain" || typ == "ip" {
		org, _ := attrs["org"].(string)
		asn, _ := attrs["asn"].(string)
		if isCDNOrSharedHost(canonical, org, asn) {
			b.reject(typ, canonical, "cdn_or_shared_host")
			return ""
		}
	}
	id := typ + ":" + canonical
	existing, ok := b.nodes[id]
	if !ok {
		b.nodes[id] = &iocNode{
			ID:        id,
			Type:      typ,
			Value:     raw,
			Canonical: canonical,
			FirstSeen: firstSeen,
			LastSeen:  lastSeen,
			Attrs:     cloneAttrs(attrs),
			Source:    source,
		}
		return id
	}
	mergeSeen(existing, firstSeen, lastSeen)
	for k, v := range attrs {
		if _, present := existing.Attrs[k]; !present {
			if existing.Attrs == nil {
				existing.Attrs = map[string]any{}
			}
			existing.Attrs[k] = v
		}
	}
	return id
}

func (b *iocBuilder) edge(source, target, relation string, confidence float64, ref *iocEvidenceRef) {
	if source == "" || target == "" || source == target {
		return
	}
	key := source + "|" + relation + "|" + target
	if existing, ok := b.edges[key]; ok {
		if existing.Evidence == nil && ref != nil {
			existing.Evidence = ref
		}
		if confidence > existing.Confidence {
			existing.Confidence = confidence
		}
		return
	}
	b.edges[key] = &iocEdge{Source: source, Target: target, Relation: relation, Confidence: confidence, Evidence: ref}
	b.order = append(b.order, key)
}

func buildIOCGraph(in iocBuildInput) iocGraph {
	b := newIOCBuilder()
	taskNode := b.node("task", in.TaskID, nil, "task", "", "")
	for _, p := range in.Pivots {
		if p != nil {
			b.reject(p.EntityType, p.EntityValue, p.Reason)
		}
	}

	for _, a := range in.Assets {
		addAssetNode(b, a, taskNode)
	}
	for _, e := range in.Entities {
		addEntityNode(b, e, taskNode)
	}
	for _, f := range in.Evidence {
		if strings.TrimSpace(f.SHA256) == "" {
			continue
		}
		seen := ""
		if !f.ModTime.IsZero() {
			seen = f.ModTime.UTC().Format(time.RFC3339)
		}
		h := b.node("hash", f.SHA256, nil, "evidence", seen, seen)
		b.edge(h, taskNode, "observed_in", 1.0, &iocEvidenceRef{FilePath: f.Path})
	}

	if tn, ok := b.nodes[taskNode]; ok {
		for _, n := range b.nodes {
			mergeSeen(tn, n.FirstSeen, n.LastSeen)
		}
	}

	nodes := make([]iocNode, 0, len(b.nodes))
	if seed := strings.TrimSpace(in.Seed); seed != "" && in.Hops > 0 {
		reachable := reachableNodes(b.edges, seed, in.Hops)
		for id, n := range b.nodes {
			if reachable[id] {
				nodes = append(nodes, *n)
			}
		}
	} else {
		for _, n := range b.nodes {
			nodes = append(nodes, *n)
		}
	}
	visible := map[string]bool{}
	for _, n := range nodes {
		visible[n.ID] = true
	}
	edges := make([]iocEdge, 0, len(b.order))
	truncated := false
	for _, key := range b.order {
		e := b.edges[key]
		if !visible[e.Source] || !visible[e.Target] {
			continue
		}
		if len(edges) >= maxIOCEdges {
			truncated = true
			break
		}
		edges = append(edges, *e)
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].Source != edges[j].Source {
			return edges[i].Source < edges[j].Source
		}
		return edges[i].Relation < edges[j].Relation
	})
	rejected := make([]iocRejected, 0, len(b.rejectOrder))
	for _, key := range b.rejectOrder {
		rejected = append(rejected, b.rejected[key])
	}
	return iocGraph{TaskID: in.TaskID, Nodes: nodes, Edges: edges, Rejected: rejected, Truncated: truncated}
}

func addAssetNode(b *iocBuilder, a *db.Asset, taskNode string) {
	if a == nil {
		return
	}
	assetID := a.ID
	ref := &iocEvidenceRef{AssetID: &assetID}
	last := normalizeSeen(a.LastSeen)
	first := normalizeSeen(a.CreatedAt)
	domain := strings.TrimSpace(a.Domain)
	if domain == "" {
		domain = strings.TrimSpace(a.RootDomain)
	}
	ip := strings.TrimSpace(a.IP)
	switch strings.ToLower(strings.TrimSpace(a.Type)) {
	case "root_domain", "subdomain":
		d := b.node("domain", domain, a.Extra, "asset", first, last)
		if d == "" {
			return
		}
		b.edge(d, taskNode, "observed_in", 0.7, ref)
		if ip != "" {
			b.edge(d, b.node("ip", ip, nil, "asset", first, last), "resolves_to", 0.9, ref)
		}
	case "ip":
		i := b.node("ip", ip, a.Extra, "asset", first, last)
		if i == "" {
			return
		}
		b.edge(i, taskNode, "observed_in", 0.7, ref)
		for _, bd := range a.BoundDomains {
			b.edge(b.node("domain", bd, nil, "asset", first, last), i, "resolves_to", 0.8, ref)
		}
	case "service", "endpoint":
		if a.URL == "" {
			return
		}
		u := b.node("url", a.URL, nil, "asset", first, last)
		if u == "" {
			return
		}
		b.edge(u, taskNode, "observed_in", 0.7, ref)
		if h := hostOfURL(a.URL); h != "" {
			b.edge(u, b.node("domain", h, nil, "asset", first, last), "belongs_to", 0.9, ref)
		}
		if ip != "" {
			b.edge(u, b.node("ip", ip, nil, "asset", first, last), "hosted_on", 0.95, ref)
		}
	case "app":
		if a.AppName != "" {
			b.node("app", a.AppName, a.Extra, "asset", first, last)
		}
	}
}

func addEntityNode(b *iocBuilder, e *db.IOCEntity, taskNode string) {
	if e == nil {
		return
	}
	first := e.FirstSeen.UTC().Format(time.RFC3339)
	last := e.LastSeen.UTC().Format(time.RFC3339)
	id := b.node(e.Type, e.Canonical, e.Attrs, e.Source, first, last)
	if id == "" {
		return
	}
	ref := &iocEvidenceRef{}
	if e.SourceRef != "" {
		ref.FilePath = e.SourceRef
	}
	switch e.Type {
	case "tls_cert":
		if host, _ := e.Attrs["host"].(string); host != "" {
			if d := b.node("domain", host, nil, e.Source, first, last); d != "" {
				b.edge(id, d, "issued_for", 0.95, ref)
			}
		}
	case "org":
		if ip, _ := e.Attrs["ip"].(string); ip != "" {
			if n := b.node("ip", ip, nil, e.Source, first, last); n != "" {
				b.edge(n, id, "owned_by", 0.8, ref)
			}
		}
	case "asn":
		if ip, _ := e.Attrs["ip"].(string); ip != "" {
			if n := b.node("ip", ip, nil, e.Source, first, last); n != "" {
				b.edge(n, id, "announced_by", 0.8, ref)
			}
		}
	case "registrar":
		if domain, _ := e.Attrs["domain"].(string); domain != "" {
			if d := b.node("domain", domain, nil, e.Source, first, last); d != "" {
				b.edge(d, id, "registered_with", 0.7, ref)
			}
		}
	case "email", "account":
		if ref.FilePath != "" {
			b.edge(id, taskNode, "observed_in", 0.6, ref)
			return
		}
	}
	b.edge(id, taskNode, "observed_in", 0.6, ref)
}

func normalizeSeen(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05.999999-07",
		"2006-01-02 15:04:05-07",
		"2006-01-02 15:04:05",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC().Format(time.RFC3339)
		}
	}
	return s
}

func mergeSeen(n *iocNode, first, last string) {
	if first != "" && (n.FirstSeen == "" || first < n.FirstSeen) {
		n.FirstSeen = first
	}
	if last != "" && last > n.LastSeen {
		n.LastSeen = last
	}
}

func cloneAttrs(attrs map[string]any) map[string]any {
	if len(attrs) == 0 {
		return nil
	}
	out := make(map[string]any, len(attrs))
	for k, v := range attrs {
		out[k] = v
	}
	return out
}

func reachableNodes(edges map[string]*iocEdge, seed string, hops int) map[string]bool {
	adj := map[string][]string{}
	for _, e := range edges {
		adj[e.Source] = append(adj[e.Source], e.Target)
		adj[e.Target] = append(adj[e.Target], e.Source)
	}
	seen := map[string]bool{seed: true}
	frontier := []string{seed}
	for h := 0; h < hops && len(frontier) > 0; h++ {
		var next []string
		for _, cur := range frontier {
			for _, nb := range adj[cur] {
				if !seen[nb] {
					seen[nb] = true
					next = append(next, nb)
				}
			}
		}
		frontier = next
	}
	return seen
}

func hostOfURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func (s *Server) taskIOCGraph(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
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
	var assets []*db.Asset
	if as != nil {
		for _, typ := range caseAssetTypes {
			if got, err := as.QueryByTask(taskID, typ, 500, 0); err == nil {
				assets = append(assets, got...)
			}
		}
	}

	root := filepath.Join(s.m.dir, "tasks", t.ID)
	var evidence []iocEvidenceFile
	if man, err := s.buildEvidenceManifest(t); err == nil {
		for _, f := range man.Files {
			item := iocEvidenceFile{Path: f.Path, Size: f.Size, SHA256: f.SHA256}
			if info, err := os.Stat(filepath.Join(root, filepath.FromSlash(f.Path))); err == nil {
				item.ModTime = info.ModTime()
			}
			evidence = append(evidence, item)
		}
	}

	var entities []*db.IOCEntity
	var pivots []*db.RejectedPivot
	if s.m.pg != nil {
		_, _ = s.syncEvidenceIOCs(taskID, root, evidence)
		entities, _ = s.m.pg.ListIOCEntities(taskID, "", 2000)
		pivots, _ = s.m.pg.ListRejectedPivots(taskID)
	}

	hops, _ := strconv.Atoi(r.URL.Query().Get("hops"))
	if hops <= 0 || hops > 4 {
		hops = 3
	}
	writeJSON(w, http.StatusOK, buildIOCGraph(iocBuildInput{
		TaskID:   t.ID,
		Assets:   assets,
		Entities: entities,
		Evidence: evidence,
		Pivots:   pivots,
		Seed:     r.URL.Query().Get("seed"),
		Hops:     hops,
	}))
}
