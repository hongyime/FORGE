package server

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"forge/db"
)

// A credential fact is the only representation of a harvested secret that may
// leave a parser. The raw value is masked at construction: the hint keeps at
// most the first two characters and never the whole value. A fact is valid only
// with an on-list origin_target, which the ticket-3 containment check enforces
// on the record path.
const (
	credFactKind  = "credential"
	credFactLimit = 512
)

// ErrCredFactOrigin marks a fact that cannot be recorded because it has no
// on-list origin target or no containment checker.
var ErrCredFactOrigin = errors.New("credential fact requires an on-list origin_target")

// CredFact is one masked credential observation.
type CredFact struct {
	Username     string `json:"username,omitempty"`
	Domain       string `json:"domain,omitempty"`
	Source       string `json:"source"`
	Kind         string `json:"cred_kind"`
	Hint         string `json:"hint"`
	OriginTarget string `json:"origin_target"`
}

// String renders the fact for logs and summaries. Every secret-bearing field is
// already masked, so this can never print a raw value.
func (f CredFact) String() string {
	var b strings.Builder
	b.WriteString("credential ")
	b.WriteString(f.Kind)
	b.WriteString(" source=")
	b.WriteString(f.Source)
	if f.Domain != "" {
		b.WriteString(" domain=")
		b.WriteString(f.Domain)
	}
	if f.Username != "" {
		b.WriteString(" user=")
		b.WriteString(f.Username)
	}
	b.WriteString(" hint=")
	b.WriteString(f.Hint)
	b.WriteString(" origin=")
	b.WriteString(f.OriginTarget)
	return b.String()
}

// FactPayload builds the exploration-graph payload used by record_fact: kind
// credential plus origin_target, which the rule layer already understands. It
// refuses a fact without an origin target.
func (f CredFact) FactPayload() (map[string]any, error) {
	if strings.TrimSpace(f.OriginTarget) == "" {
		return nil, ErrCredFactOrigin
	}
	p := map[string]any{
		"summary":       f.String(),
		"detail":        "Masked credential fact: raw secret values are never written to the graph, activity log, reports or stdout.",
		"kind":          credFactKind,
		"cred_kind":     f.Kind,
		"source":        f.Source,
		"hint":          f.Hint,
		"origin_target": strings.TrimSpace(f.OriginTarget),
		"confidence":    "observed",
	}
	if f.Username != "" {
		p["username"] = f.Username
	}
	if f.Domain != "" {
		p["domain"] = f.Domain
	}
	return p, nil
}

// credFactWriter is the exploration-graph write path, narrowed so tests can use
// a fake.
type credFactWriter interface {
	AddNode(kind string, payload map[string]any, priority int, state, origin string, anchors []int64) (int64, error)
}

// OriginChecker answers the ticket-3 containment question for one origin.
type OriginChecker func(originTarget string) (bool, error)

// Record validates the fact, confirms its origin is on the task's target list,
// and writes it as a credential fact. A nil checker is a hard error: a fact must
// never be recorded without containment.
func (f CredFact) Record(rec credFactWriter, anchors []int64, checker OriginChecker) ([]int64, error) {
	payload, err := f.FactPayload()
	if err != nil {
		return nil, err
	}
	if checker == nil {
		return nil, fmt.Errorf("%w: containment checker is required", ErrCredFactOrigin)
	}
	ok, err := checker(f.OriginTarget)
	if err != nil {
		return nil, fmt.Errorf("containment check failed: %w", err)
	}
	if !ok {
		return nil, fmt.Errorf("%w: origin_target %q is not on this task's target list", ErrCredFactOrigin, f.OriginTarget)
	}
	if rec == nil {
		return nil, nil
	}
	id, err := rec.AddNode(db.KindFact, payload, 5, "confirmed", "credfacts", anchors)
	if err != nil {
		return nil, err
	}
	return []int64{id}, nil
}

// credFactSink accumulates parser output with a dedupe key and a hard cap, so a
// pathological input cannot grow the fact set without bound.
type credFactSink struct {
	facts []CredFact
	seen  map[string]bool
}

func newCredFactSink() *credFactSink {
	return &credFactSink{seen: map[string]bool{}}
}

func (s *credFactSink) add(f CredFact) {
	if s == nil || f.Hint == "" || len(s.facts) >= credFactLimit {
		return
	}
	key := strings.Join([]string{f.Source, f.Username, f.Domain, f.Kind, f.Hint, f.OriginTarget}, "\x00")
	if s.seen[key] {
		return
	}
	s.seen[key] = true
	s.facts = append(s.facts, f)
}

func (s *credFactSink) list() []CredFact {
	if s == nil || len(s.facts) == 0 {
		return nil
	}
	return append([]CredFact(nil), s.facts...)
}

// newCredFact masks the secret immediately; the constructor is the only place a
// raw value is visible, and the returned fact never stores it.
func newCredFact(source, originTarget, user, domain, kind, secret string) CredFact {
	return CredFact{
		Username:     sanitizeCredField(user),
		Domain:       sanitizeCredField(domain),
		Source:       sanitizeCredField(source),
		Kind:         sanitizeCredField(kind),
		Hint:         maskedCredHint(secret),
		OriginTarget: strings.TrimSpace(originTarget),
	}
}

// credFactHintKeep bounds how many leading characters a credential hint may
// reveal. The ticket allows at most the first two and last two; keeping only the
// prefix is strictly less revealing.
const credFactHintKeep = 2

// maskedCredHint reuses the cloudenum maskHint helper so credential facts,
// cloud credentials and ssh brute output all reveal the same minimal prefix.
// Values of two characters or fewer reveal nothing.
func maskedCredHint(secret string) string {
	return maskHint(strings.TrimSpace(secret), credFactHintKeep)
}

// sanitizeCredField keeps identifiers to a small printable set and bounds their
// length, so parser input cannot smuggle control characters or a raw value
// through a non-secret field.
func sanitizeCredField(v string) string {
	v = strings.TrimSpace(v)
	var b strings.Builder
	for _, r := range v {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case strings.ContainsRune("._@/\\:- ()", r):
			b.WriteRune(r)
		}
		if b.Len() >= 96 {
			break
		}
	}
	return b.String()
}

// limitCredInput bounds how much tool output one parser call reads.
func limitCredInput(content []byte) string {
	const maxBytes = 1 << 20
	if len(content) > maxBytes {
		content = content[:maxBytes]
	}
	return string(content)
}

// ParseCredentialArtifact dispatches by artifact name and, when the name is
// inconclusive, by content shape. source is a file name or tool label.
func ParseCredentialArtifact(source, originTarget string, content []byte) []CredFact {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(source)))
	trimmed := bytes.TrimSpace(content)
	switch {
	case isKeyringSource(source):
		return ParseKeyring(source, originTarget)
	case strings.Contains(base, "secretsdump"):
		return ParseSecretsDump(source, originTarget, content)
	case base == "shadow":
		return ParseShadow(source, originTarget, content)
	case base == "git-credentials", base == "npmrc", base == "netrc", base == "pypirc", base == "hosts.yml":
		return ParseCITokenFile(source, originTarget, content)
	case strings.Contains(base, "docker"):
		return ParseCITokenFile(source, originTarget, content)
	case strings.Contains(base, "gcloud"), strings.Contains(base, "adc"):
		return ParseCloudCLIConfig(source, originTarget, content)
	case base == "aws_credentials":
		return ParseCloudCLIConfig(source, originTarget, content)
	case strings.Contains(base, "id_"), strings.Contains(base, "ssh"),
		bytes.Contains(content, []byte("PRIVATE KEY-----")):
		return ParseSSHPrivateKeys(source, originTarget, content)
	case len(trimmed) > 0 && trimmed[0] == '{' && bytes.Contains(trimmed, []byte(`"auths"`)):
		return ParseCITokenFile(source, originTarget, content)
	case len(trimmed) > 0 && trimmed[0] == '{':
		return ParseCloudCLIConfig(source, originTarget, content)
	default:
		return ParseCITokenFile(source, originTarget, content)
	}
}
