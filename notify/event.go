package notify

// Snapshot is the contract for the notification_events.snapshot JSONB column. The writer is
// the db-layer finding transaction; readers are the server-layer delivery engine and filter
// matcher. Defined in this package because it is a "notification domain" payload: db only
// serialises it without understanding the field semantics.
//
// Why redundantly store finding fields rather than re-querying at render time: findings can
// later be renamed, re-severitied, or status-changed, but a push should reflect the conclusion
// at the time of the event -- a re-query would return "severity was later downgraded to low",
// a dangerous mislabel. Fan-out and rendering also need not JOIN findings/tasks/assets.
type Snapshot struct {
	Kind      string  `json:"kind"`
	FindingID int64   `json:"finding_id"`
	TaskID    int64   `json:"task_id"`
	VulnClass string  `json:"vulnclass"`
	Name      string  `json:"name"`
	Severity  string  `json:"severity"`
	Summary   string  `json:"summary"`
	AssetIDs  []int64 `json:"asset_ids"`
	// Non-empty only when kind=finding_status_changed.
	FromStatus string `json:"from_status,omitempty"`
	ToStatus   string `json:"to_status,omitempty"`
}

type Item struct {
	FindingID int64
	Name      string
	VulnClass string
	Severity  string
	Summary   string
	// Assets is the resolved asset display names (e.g. domain/IP). Populated by the server
	// layer -- this package does not touch the database.
	Assets []string
	// DetailURL is the finding detail deep-link; empty means public_base_url is not configured
	// and the link is omitted from rendering.
	DetailURL string
	// Status-change event fields; both non-empty renders as "Open -> Fixed".
	FromStatus string
	ToStatus   string
}

func (i Item) IsStatusChange() bool { return i.FromStatus != "" || i.ToStatus != "" }

// Title returns the display title: prefers a human-assigned name, falls back to vuln class,
// then a placeholder -- never returns an empty string.
func (i Item) Title() string {
	if i.Name != "" {
		return i.Name
	}
	if i.VulnClass != "" {
		return i.VulnClass
	}
	return "(Unnamed vulnerability)"
}

type Message struct {
	// Single-item push: len 1; digest push: a full batch.
	// An empty slice is illegal; callers must ensure at least one item.
	Items []Item

	Batch bool
	// WindowMinutes is the digest period in minutes, only used in Batch=true messages for the
	// "last N minutes" copy. Passed explicitly from config rather than computed as time.Since
	// so rendering stays deterministic (and testable).
	WindowMinutes int
	// HomeURL is the platform dashboard address (global public_base_url); empty means the
	// platform entry point is not included in the message.
	HomeURL string
}
