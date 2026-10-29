package report

import (
	"fmt"
	"strings"
	"time"
)

// ThreatIntel is the EPSS/KEV context attached to a finding when a provider
// supplies it. It is advisory: it never changes the confirmation gate.
type ThreatIntel struct {
	CVE         string    `json:"cve"`
	EPSS        float64   `json:"epss"`
	Percentile  float64   `json:"percentile"`
	KEV         bool      `json:"kev"`
	KEVDueDate  string    `json:"kev_due_date,omitempty"`
	Source      string    `json:"source,omitempty"`
	RetrievedAt time.Time `json:"retrieved_at,omitempty"`
}

// ThreatIntelProvider is the injectable seam for EPSS/KEV lookups. Production
// may fetch from a local cache; tests inject fixtures and never touch a network.
type ThreatIntelProvider interface {
	Lookup(cve string) (ThreatIntel, bool)
}

func renderThreatIntel(b *strings.Builder, t *ThreatIntel) {
	if t == nil {
		return
	}
	label := t.CVE
	if label == "" {
		label = "unknown CVE"
	}
	fmt.Fprintf(b, "- **EPSS (%s)**: %.3f (percentile %.2f)\n", label, t.EPSS, t.Percentile)
	if t.KEV {
		due := ""
		if t.KEVDueDate != "" {
			due = " (due " + t.KEVDueDate + ")"
		}
		fmt.Fprintf(b, "- **CISA KEV**: listed%s\n", due)
	} else {
		b.WriteString("- **CISA KEV**: not listed\n")
	}
	if t.Source != "" {
		fmt.Fprintf(b, "- **Threat intel source**: %s\n", t.Source)
	}
}
