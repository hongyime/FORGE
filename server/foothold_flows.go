package server

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"forge/db"
)

// Foothold flow names returned by selectFootholdFlows. These are the only
// strings the router may emit.
const (
	flowCredential = "credential"
	flowConfig     = "config"
	flowCode       = "code"
)

// Foothold fact kinds stored on the produces=foothold fact.
const (
	footholdKindCredential = "credential"
	footholdKindSession    = "session"
)

// footholdFlowKind is the activity Kind recordFootholdFlow writes and
// flowExecuted reads.
const footholdFlowKind = "foothold_flow"

// footholdFactPayload builds the payload for a foothold fact. kind is
// credential or session (anything else normalizes to credential). produces is
// set to foothold so typedPostPayloadFoothold returns true. The password is
// never a field on this payload; the raw secret stays in the recipe's private
// evidence file.
func footholdFactPayload(kind, proto, user string) map[string]any {
	k := strings.ToLower(strings.TrimSpace(kind))
	if k != footholdKindSession {
		k = footholdKindCredential
	}
	return map[string]any{
		"kind":     k,
		"proto":    strings.TrimSpace(proto),
		"user":     strings.TrimSpace(user),
		"produces": EvidenceFoothold,
	}
}

// recordFootholdFact stores one foothold fact in the task graph so the post
// gate and the objective predicate see a real foothold.
func recordFootholdFact(store *db.ExplorationStore, kind, proto, user string) error {
	if store == nil {
		return fmt.Errorf("record foothold fact: nil store")
	}
	_, err := store.AddNode(db.KindFact, footholdFactPayload(kind, proto, user), 5, "confirmed", "foothold", nil)
	return err
}

// parseLeakedCredentials extracts credential pairs from configuration-leak text
// (an SNMP walk or an exposed config file). Each pair is username, secret. A
// line may carry a username (username= or user=) and a secret (password= or
// community=). The secret is never logged. An empty parse is not an error.
func parseLeakedCredentials(text string) [][2]string {
	var pairs [][2]string
	for _, line := range strings.Split(text, "\n") {
		user := leakTokenValue(line, "username=", "user=")
		secret := leakTokenValue(line, "password=", "community=")
		if user == "" && secret == "" {
			continue
		}
		pairs = append(pairs, [2]string{user, secret})
	}
	return pairs
}

// leakTokenValue returns the value after the first matching key= on a line, up
// to the next whitespace or delimiter. Keys are matched case-insensitively.
func leakTokenValue(line string, keys ...string) string {
	lower := strings.ToLower(line)
	for _, k := range keys {
		i := strings.Index(lower, k)
		if i < 0 {
			continue
		}
		rest := strings.TrimLeft(line[i+len(k):], "\"'")
		if j := strings.IndexAny(rest, " \t\"',;"); j >= 0 {
			rest = rest[:j]
		}
		if rest != "" {
			return rest
		}
	}
	return ""
}

// flowExecuted reports whether the named foothold flow left an activity row
// proving it ran: a foothold_flow row whose metadata flow matches and whose
// status is executed or foothold. A row whose summary names a model_error does
// not count, so a model outage mid-flow never looks like completion.
func flowExecuted(records []db.Activity, flow string) bool {
	for _, r := range records {
		if r.Kind != footholdFlowKind {
			continue
		}
		if strings.Contains(strings.ToLower(r.Summary), "model_error") {
			continue
		}
		var meta struct {
			Flow   string `json:"flow"`
			Status string `json:"status"`
		}
		if len(r.Metadata) == 0 || json.Unmarshal(r.Metadata, &meta) != nil {
			continue
		}
		if meta.Flow == flow && (meta.Status == "executed" || meta.Status == "foothold") {
			return true
		}
	}
	return false
}

// selectFootholdFlows is the deterministic foothold router. Given the enumerate
// evidence already on a target -- the task's assets and finding nodes -- it
// returns the sorted, unique set of attack flows to run: a subset of
// credential, config, and code. It performs no I/O and makes no model call, so
// a model outage can never change which flows run. See
// .kiro/specs/foothold-flows/design.md.
func selectFootholdFlows(assets []*db.Asset, findings []*db.Node) []string {
	set := map[string]bool{}

	// Open ports pick the credential and config flows. The credential ports come
	// from the credentialServices table (ssh, rdp, postgres, mysql, mongodb,
	// redis, ftp, telnet) so the router and the spray never drift apart.
	credPorts := make(map[int]bool)
	for _, p := range credentialServicePorts() {
		credPorts[p] = true
	}
	for _, port := range footholdAssetPorts(assets) {
		if credPorts[port] {
			set[flowCredential] = true
		}
		switch port {
		case 161, 2049:
			set[flowConfig] = true
		}
	}

	// A leaked password in any asset text also selects the credential flow.
	if strings.Contains(footholdAssetText(assets), "password=") {
		set[flowCredential] = true
	}

	for _, n := range findings {
		if n == nil || len(n.Payload) == 0 {
			continue
		}
		text := strings.ToLower(string(n.Payload))
		if strings.Contains(text, "password=") {
			set[flowCredential] = true
		}
		if strings.Contains(text, "exposed-config") {
			set[flowConfig] = true
		}
		if findingSelectsCodeFlow(n) {
			set[flowCode] = true
		}
	}

	flows := make([]string, 0, len(set))
	for name := range set {
		flows = append(flows, name)
	}
	sort.Strings(flows)
	return flows
}

// footholdAssetPorts collects every open port recorded on the assets, from both
// the scalar Port field and the OpenPorts list.
func footholdAssetPorts(assets []*db.Asset) []int {
	var ports []int
	for _, a := range assets {
		if a == nil {
			continue
		}
		if a.Port != nil && *a.Port > 0 && *a.Port <= 65535 {
			ports = append(ports, *a.Port)
		}
		for _, row := range a.OpenPorts {
			if p, ok := typedOpenPortFromMap(row); ok {
				ports = append(ports, p.Port)
			}
		}
	}
	return ports
}

// footholdAssetText returns the lower-cased free-text fields and open-port
// banners of the assets, so a leaked `password=` in a banner is visible to the
// router.
func footholdAssetText(assets []*db.Asset) string {
	var b strings.Builder
	for _, a := range assets {
		if a == nil {
			continue
		}
		for _, s := range []string{a.PageTitle, a.ServiceName, a.ServiceType, a.AppName, a.AppDescription} {
			if s != "" {
				b.WriteString(s)
				b.WriteByte('\n')
			}
		}
		for _, row := range a.OpenPorts {
			if banner := typedStringValue(row["banner"]); banner != "" {
				b.WriteString(banner)
				b.WriteByte('\n')
			}
			if version := typedStringValue(row["version"]); version != "" {
				b.WriteString(version)
				b.WriteByte('\n')
			}
		}
	}
	return strings.ToLower(b.String())
}

// findingSelectsCodeFlow reports whether a finding node selects the code flow.
// It requires an evidence object that carries a non-empty nuclei template id
// and an exploit or rce tag. A finding whose class is banner-cve is never a
// code-flow selector: a version banner is not a foothold.
func findingSelectsCodeFlow(n *db.Node) bool {
	if findingVulnClass(n) == bannerConfirmVulnClass {
		return false
	}
	for _, ev := range findingEvidenceObjects(n) {
		if _, ok := templateIDFromEvidence(ev); !ok {
			continue
		}
		if evidenceTagsHaveExploit(ev) {
			return true
		}
	}
	return false
}

// footholdFactKind returns the kind recorded on a foothold fact payload --
// credential or session -- or "" when the node carries neither.
func footholdFactKind(n *db.Node) string {
	if n == nil || len(n.Payload) == 0 {
		return ""
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) != nil {
		return ""
	}
	k, _ := p["kind"].(string)
	k = strings.ToLower(strings.TrimSpace(k))
	if k == footholdKindCredential || k == footholdKindSession {
		return k
	}
	return ""
}

// findingVulnClass reads the vulnclass recorded on a finding node payload.
func findingVulnClass(n *db.Node) string {
	if n == nil || len(n.Payload) == 0 {
		return ""
	}
	var payload map[string]any
	if json.Unmarshal(n.Payload, &payload) != nil {
		return ""
	}
	vc, _ := payload["vulnclass"].(string)
	return strings.TrimSpace(vc)
}

// evidenceTagsHaveExploit reports whether an evidence object's tags name an
// exploit or rce check. The tags value may be a string or a list of strings.
func evidenceTagsHaveExploit(ev map[string]any) bool {
	tags := strings.ToLower(evidenceTagsString(ev))
	return strings.Contains(tags, "exploit") || strings.Contains(tags, "rce")
}

func evidenceTagsString(ev map[string]any) string {
	switch v := ev["tags"].(type) {
	case string:
		return v
	case []any:
		parts := make([]string, 0, len(v))
		for _, it := range v {
			if s, ok := it.(string); ok {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ",")
	}
	return ""
}
