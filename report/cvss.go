package report

import (
	"errors"
	"fmt"
	"strings"
)

// cvssBaseOrder is the canonical base-metric order of a CVSS v4.0 vector.
var cvssBaseOrder = []string{"AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"}

// cvssEnvOrder is the canonical order of the optional threat and environmental
// metrics that may follow the base metrics.
var cvssEnvOrder = []string{"E", "CR", "IR", "AR",
	"MAV", "MAC", "MAT", "MPR", "MUI", "MVC", "MVI", "MVA", "MSC", "MSI", "MSA",
	"S", "AU", "R", "V", "RE", "U"}

var cvssValues = map[string]map[string]bool{
	"AV":  set("N A L P"),
	"AC":  set("L H"),
	"AT":  set("N P"),
	"PR":  set("N L H"),
	"UI":  set("N P A"),
	"VC":  set("H L N"),
	"VI":  set("H L N"),
	"VA":  set("H L N"),
	"SC":  set("H L N"),
	"SI":  set("H L N"),
	"SA":  set("H L N"),
	"E":   set("A P U"),
	"CR":  set("H M L"),
	"IR":  set("H M L"),
	"AR":  set("H M L"),
	"MAV": set("N A L P"),
	"MAC": set("L H"),
	"MAT": set("N P"),
	"MPR": set("N L H"),
	"MUI": set("N P A"),
	"MVC": set("H L N"),
	"MVI": set("H L N"),
	"MVA": set("H L N"),
	"MSC": set("H L N"),
	"MSI": set("H L N"),
	"MSA": set("H L N"),
	"S":   set("N P"),
	"AU":  set("N Y"),
	"R":   set("A U I"),
	"V":   set("D C U"),
	"RE":  set("L M H"),
	"U":   set("Clear Green Amber Red"),
}

func set(values string) map[string]bool {
	out := map[string]bool{}
	for _, v := range strings.Fields(values) {
		out[v] = true
	}
	return out
}

// CVSSMetric is one metric/value pair.
type CVSSMetric struct {
	Key   string
	Value string
}

// CVSSVector is a parsed CVSS v4.0 vector.
type CVSSVector struct {
	Base          []CVSSMetric
	Environmental []CVSSMetric
}

// ParseCVSSv4 parses a CVSS:4.0 vector. All eleven base metrics are required;
// threat and environmental metrics are optional. Unknown keys or values are
// rejected so a misspelled vector cannot silently score the wrong thing.
func ParseCVSSv4(raw string) (CVSSVector, error) {
	const prefix = "CVSS:4.0/"
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, prefix) {
		return CVSSVector{}, errors.New("vector must start with CVSS:4.0/")
	}
	seen := map[string]string{}
	for _, part := range strings.Split(strings.TrimPrefix(raw, prefix), "/") {
		if part == "" {
			return CVSSVector{}, errors.New("empty vector component")
		}
		key, value, ok := strings.Cut(part, ":")
		if !ok || key == "" || value == "" {
			return CVSSVector{}, fmt.Errorf("malformed component %q", part)
		}
		allowed, known := cvssValues[key]
		if !known {
			return CVSSVector{}, fmt.Errorf("unsupported metric %q", key)
		}
		if !allowed[value] {
			return CVSSVector{}, fmt.Errorf("invalid value %q for metric %q", value, key)
		}
		if prev, dup := seen[key]; dup {
			return CVSSVector{}, fmt.Errorf("duplicate metric %q (%s, %s)", key, prev, value)
		}
		seen[key] = value
	}
	var v CVSSVector
	for _, key := range cvssBaseOrder {
		value, ok := seen[key]
		if !ok {
			return CVSSVector{}, fmt.Errorf("missing base metric %q", key)
		}
		v.Base = append(v.Base, CVSSMetric{Key: key, Value: value})
	}
	for _, key := range cvssEnvOrder {
		if value, ok := seen[key]; ok {
			v.Environmental = append(v.Environmental, CVSSMetric{Key: key, Value: value})
		}
	}
	return v, nil
}

// Get returns a metric value from the base metrics first, then environmental.
func (v CVSSVector) Get(key string) (string, bool) {
	for _, m := range v.Base {
		if m.Key == key {
			return m.Value, true
		}
	}
	for _, m := range v.Environmental {
		if m.Key == key {
			return m.Value, true
		}
	}
	return "", false
}

// String renders the vector in canonical metric order.
func (v CVSSVector) String() string {
	var b strings.Builder
	b.WriteString("CVSS:4.0/")
	metrics := append(append([]CVSSMetric(nil), v.Base...), v.Environmental...)
	for i, m := range metrics {
		if i > 0 {
			b.WriteByte('/')
		}
		b.WriteString(m.Key)
		b.WriteByte(':')
		b.WriteString(m.Value)
	}
	return b.String()
}
