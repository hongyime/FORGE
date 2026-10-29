// Package capability holds the scheduling metadata shared by deterministic
// rules and skill recipes. It records how a capability behaves without saying
// anything about when it should run: ordering is the planner's job, not this
// package's.
package capability

import (
	"fmt"

	"gopkg.in/yaml.v3"
)

// Entry values for Meta.Entry. They name the access a capability needs.
const (
	EntryNone         = "none"
	EntrySSRF         = "ssrf"
	EntryCodeExec     = "code-exec"
	EntryLowPrivCreds = "low-priv-creds"
	EntryAdmin        = "admin"
)

// Produce values for Meta.Produces. They name what a capability yields.
const (
	ProduceCreds       = "creds"
	ProduceFoothold    = "foothold"
	ProduceData        = "data"
	ProducePersistence = "persistence"
)

var entries = map[string]bool{
	EntryNone:         true,
	EntrySSRF:         true,
	EntryCodeExec:     true,
	EntryLowPrivCreds: true,
	EntryAdmin:        true,
}

var produces = map[string]bool{
	ProduceCreds:       true,
	ProduceFoothold:    true,
	ProduceData:        true,
	ProducePersistence: true,
}

// Meta describes the side effects and prerequisites of a rule or recipe.
//
// Noise runs from 0 (silent) to 5 (loud). The default is 3 (unknown/noticeable)
// so an unannotated capability is never treated as passive. Entry is one of the
// Entry* constants, Produces is a subset of the Produce* constants,
// Reversible says whether the action can be undone, and Preconditions lists
// free-form facts that must hold first. This type only validates the values;
// planner ordering and scheduling are enforced elsewhere.
type Meta struct {
	Noise         int      `yaml:"noise"`
	Entry         string   `yaml:"entry"`
	Produces      []string `yaml:"produces"`
	Reversible    bool     `yaml:"reversible"`
	Preconditions []string `yaml:"preconditions"`
}

// Default returns the documented defaults. The zero value needs no constructor;
// this exists for callers that want the defaults filled in explicitly.
func Default() Meta {
	return Meta{Noise: 3, Entry: EntryNone, Reversible: true}
}

// ApplyDefaults fills fields omitted from a decoded YAML mapping with Default's
// values. It inspects the node's keys so an explicit zero value such as
// noise: 0 or reversible: false is preserved. A nil or non-mapping node is
// treated as fully omitted.
func (m *Meta) ApplyDefaults(node *yaml.Node) {
	d := Default()
	set := map[string]bool{}
	if node != nil && node.Kind == yaml.AliasNode {
		node = node.Alias
	}
	if node != nil && node.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(node.Content); i += 2 {
			set[node.Content[i].Value] = true
		}
	}
	if !set["noise"] {
		m.Noise = d.Noise
	}
	if !set["entry"] {
		m.Entry = d.Entry
	}
	if !set["produces"] {
		m.Produces = d.Produces
	}
	if !set["reversible"] {
		m.Reversible = d.Reversible
	}
	if !set["preconditions"] {
		m.Preconditions = d.Preconditions
	}
}

// Validate checks the metadata. The zero value is valid: an empty entry means
// EntryNone and nil slices are empty sets. Callers wrap the error with the
// rule or recipe id; the field name is always included here.
func (m Meta) Validate() error {
	if m.Noise < 0 || m.Noise > 5 {
		return fmt.Errorf("noise %d out of range 0..5", m.Noise)
	}
	if m.Entry != "" && !entries[m.Entry] {
		return fmt.Errorf("unknown entry %q (want none, ssrf, code-exec, low-priv-creds or admin)", m.Entry)
	}
	for _, p := range m.Produces {
		if !produces[p] {
			return fmt.Errorf("unknown produces value %q (want creds, foothold, data or persistence)", p)
		}
	}
	return nil
}
