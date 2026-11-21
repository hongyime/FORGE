package db

import (
	"container/heap"
	"context"
	"math"
	"sort"
)

// DefaultMaxAttackHops defines the standard 12-hop radius for attack path exploration.
const DefaultMaxAttackHops = 12

// CentralityScore represents an asset's betweenness centrality score.
type CentralityScore struct {
	AssetID int64   `json:"asset_id"`
	Score   float64 `json:"score"`
}

type centralityEdge struct {
	to     int64
	weight float64
}

type dijkstraNode struct {
	id    int64
	dist  float64
	hops  int
	index int
}

type dijkstraHeap []*dijkstraNode

func (h dijkstraHeap) Len() int { return len(h) }
func (h dijkstraHeap) Less(i, j int) bool {
	if math.Abs(h[i].dist-h[j].dist) > 1e-9 {
		return h[i].dist < h[j].dist
	}
	if h[i].hops != h[j].hops {
		return h[i].hops < h[j].hops
	}
	return h[i].id < h[j].id
}
func (h dijkstraHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index = i
	h[j].index = j
}
func (h *dijkstraHeap) Push(x any) {
	n := x.(*dijkstraNode)
	n.index = len(*h)
	*h = append(*h, n)
}
func (h *dijkstraHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	item.index = -1
	*h = old[:n-1]
	return item
}

// ComputeBetweennessCentrality calculates bounded Dijkstra betweenness centrality
// over a set of asset relationships using Brandes' algorithm.
// maxHops restricts the maximum number of edges in any shortest path (default 12 if <= 0).
// No path longer than maxHops is traversed or accumulated.
func ComputeBetweennessCentrality(edges []AssetRelationship, maxHops int, directed bool) map[int64]float64 {
	if maxHops <= 0 {
		maxHops = DefaultMaxAttackHops
	}

	adj := make(map[int64][]centralityEdge)
	nodeSet := make(map[int64]bool)

	for _, e := range edges {
		u, v := e.FromAssetID, e.ToAssetID
		w := e.Weight
		if w <= 0 {
			w = 1.0
		}
		nodeSet[u] = true
		nodeSet[v] = true
		adj[u] = append(adj[u], centralityEdge{to: v, weight: w})
		if !directed {
			adj[v] = append(adj[v], centralityEdge{to: u, weight: w})
		}
	}

	nodes := make([]int64, 0, len(nodeSet))
	for n := range nodeSet {
		nodes = append(nodes, n)
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i] < nodes[j] })

	cb := make(map[int64]float64, len(nodes))
	for _, n := range nodes {
		cb[n] = 0.0
	}

	const eps = 1e-9

	for _, s := range nodes {
		stack := make([]int64, 0, len(nodes))
		pred := make(map[int64][]int64, len(nodes))
		sigma := make(map[int64]float64, len(nodes))
		dist := make(map[int64]float64, len(nodes))
		hops := make(map[int64]int, len(nodes))

		for _, n := range nodes {
			dist[n] = math.Inf(1)
			hops[n] = -1
			sigma[n] = 0
		}
		dist[s] = 0
		hops[s] = 0
		sigma[s] = 1.0

		pq := &dijkstraHeap{{id: s, dist: 0, hops: 0}}
		heap.Init(pq)

		settled := make(map[int64]bool, len(nodes))

		for pq.Len() > 0 {
			item := heap.Pop(pq).(*dijkstraNode)
			v := item.id
			if settled[v] {
				continue
			}
			settled[v] = true
			stack = append(stack, v)

			// If current hops reached maxHops, do not explore further outward edges
			if hops[v] >= maxHops {
				continue
			}

			for _, edge := range adj[v] {
				w := edge.to
				edgeWeight := edge.weight
				candDist := dist[v] + edgeWeight
				candHops := hops[v] + 1

				if candHops > maxHops {
					continue
				}

				if candDist < dist[w]-eps {
					dist[w] = candDist
					hops[w] = candHops
					sigma[w] = sigma[v]
					pred[w] = []int64{v}
					heap.Push(pq, &dijkstraNode{id: w, dist: candDist, hops: candHops})
				} else if math.Abs(candDist-dist[w]) <= eps {
					sigma[w] += sigma[v]
					pred[w] = append(pred[w], v)
					if candHops < hops[w] {
						hops[w] = candHops
					}
				}
			}
		}

		delta := make(map[int64]float64, len(nodes))
		for _, n := range nodes {
			delta[n] = 0.0
		}

		for i := len(stack) - 1; i >= 0; i-- {
			w := stack[i]
			for _, v := range pred[w] {
				if sigma[w] > 0 {
					delta[v] += (sigma[v] / sigma[w]) * (1.0 + delta[w])
				}
			}
			if w != s {
				cb[w] += delta[w]
			}
		}
	}

	if !directed {
		for n := range cb {
			cb[n] /= 2.0
		}
	}

	return cb
}

// RankBetweennessCentrality converts a centrality score map into a sorted list,
// ordered descending by score with deterministic tie-breaking on AssetID ascending.
func RankBetweennessCentrality(scores map[int64]float64) []CentralityScore {
	out := make([]CentralityScore, 0, len(scores))
	for id, score := range scores {
		out = append(out, CentralityScore{AssetID: id, Score: score})
	}
	sort.Slice(out, func(i, j int) bool {
		if math.Abs(out[i].Score-out[j].Score) > 1e-9 {
			return out[i].Score > out[j].Score
		}
		return out[i].AssetID < out[j].AssetID
	})
	return out
}

// ComputeAssetBetweennessCentrality loads relationships from the database and returns
// ranked betweenness centrality scores.
func (d *DB) ComputeAssetBetweennessCentrality(ctx context.Context, maxHops int, directed bool) ([]CentralityScore, error) {
	rels, err := d.ListAssetRelationships(0, 0, "")
	if err != nil {
		return nil, err
	}
	var edgeList []AssetRelationship
	for _, r := range rels {
		edgeList = append(edgeList, *r)
	}
	scores := ComputeBetweennessCentrality(edgeList, maxHops, directed)
	return RankBetweennessCentrality(scores), nil
}

// PathFindingEdgeTypes defines edge types used for trust and supply-chain path finding.
var PathFindingEdgeTypes = map[string]bool{
	EdgeTypeBuilds:        true,
	EdgeTypePublishesTo:   true,
	EdgeTypeTrusts:        true,
	EdgeTypeFederatesWith: true,
	EdgeTypeDelegatesTo:   true,
	EdgeTypePivotsTo:      true,
	EdgeTypeDependsOn:     true,
	EdgeTypeAccesses:      true,
}

// FindAssetPath finds a path from source to target asset using bounded Dijkstra
// over trust and supply-chain edge types. Returns the node ID path or empty if none.
// Uses DefaultMaxAttackHops as the hop cap.
func (d *DB) FindAssetPath(sourceAssetID, targetAssetID int64) ([]int64, error) {
	if sourceAssetID <= 0 || targetAssetID <= 0 {
		return nil, nil
	}
	if sourceAssetID == targetAssetID {
		return []int64{sourceAssetID}, nil
	}

	// Load all relationships and filter by path-finding edge types
	rels, err := d.ListAssetRelationships(0, 0, "")
	if err != nil {
		return nil, err
	}

	adj := make(map[int64][]centralityEdge)
	for _, r := range rels {
		if !PathFindingEdgeTypes[r.EdgeType] {
			continue
		}
		w := r.Weight
		if w <= 0 {
			w = 1.0
		}
		adj[r.FromAssetID] = append(adj[r.FromAssetID], centralityEdge{to: r.ToAssetID, weight: w})
	}

	// Bounded Dijkstra
	maxHops := DefaultMaxAttackHops
	dist := make(map[int64]float64)
	hops := make(map[int64]int)
	prev := make(map[int64]int64)

	for k := range adj {
		for _, e := range adj[k] {
			dist[e.to] = math.Inf(1)
		}
	}
	dist[sourceAssetID] = 0
	hops[sourceAssetID] = 0

	pq := &dijkstraHeap{{id: sourceAssetID, dist: 0, hops: 0}}
	heap.Init(pq)

	settled := make(map[int64]bool)

	for pq.Len() > 0 {
		item := heap.Pop(pq).(*dijkstraNode)
		u := item.id
		if settled[u] {
			continue
		}
		settled[u] = true

		if u == targetAssetID {
			// Reconstruct path
			var path []int64
			cur := targetAssetID
			for cur != 0 {
				path = append([]int64{cur}, path...)
				cur = prev[cur]
			}
			return path, nil
		}

		if hops[u] >= maxHops {
			continue
		}

		for _, edge := range adj[u] {
			v := edge.to
			candDist := dist[u] + edge.weight
			candHops := hops[u] + 1

			if candHops > maxHops {
				continue
			}

			if d, ok := dist[v]; !ok || candDist < d {
				dist[v] = candDist
				hops[v] = candHops
				prev[v] = u
				heap.Push(pq, &dijkstraNode{id: v, dist: candDist, hops: candHops})
			}
		}
	}

	return nil, nil // No path found
}
