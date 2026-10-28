// Package honeypot scores cheap, observable signals that a target is analysis
// infrastructure rather than a real system.
package honeypot

import "strings"

// Observation is what a worker collected about one target.
type Observation struct {
	Host                 string   `json:"host"`
	Banners              []string `json:"banners"`
	OpenPorts            int      `json:"open_ports"`
	LatencyMS            int      `json:"latency_ms"`
	DefaultCredsAccepted bool     `json:"default_creds_accepted"`
}

// Verdict is the scored decision. Flagged means "skip this target".
type Verdict struct {
	Flagged bool     `json:"flagged"`
	Score   int      `json:"score"`
	Reasons []string `json:"reasons"`
}

var bannerMarkers = []string{
	"kippo", "cowrie", "honeyd", "glastopf", "dionaea", "amun",
	"honeypot", "honeynet", "elastic-honeypot", "t-pot",
}

const threshold = 60

// Assess scores the observation. The heuristics are deliberately conservative:
// a normal host with an ordinary banner never crosses the threshold.
func Assess(o Observation) Verdict {
	v := Verdict{}
	add := func(points int, reason string) {
		v.Score += points
		v.Reasons = append(v.Reasons, reason)
	}
	blob := strings.ToLower(o.Host + " " + strings.Join(o.Banners, " "))
	for _, marker := range bannerMarkers {
		if strings.Contains(blob, marker) {
			add(60, "banner/host contains "+marker)
			break
		}
	}
	if o.DefaultCredsAccepted {
		add(60, "default credentials accepted")
	}
	switch {
	case o.OpenPorts >= 500:
		add(30, "implausibly many open ports")
	case o.OpenPorts >= 100:
		add(20, "many open ports")
	}
	switch {
	case o.LatencyMS >= 10000:
		add(30, "tarpit-like latency")
	case o.LatencyMS >= 3000:
		add(20, "high latency")
	}
	v.Flagged = v.Score >= threshold
	return v
}
