package server

import (
	"net"
	"strings"

	"forge/db"
	"forge/server/geoip"
)

// reconStepView is the slice of one recon step the contract builder keeps.
// Output is parsed for names and is not stored on the contract.
type reconStepView struct {
	Tool   string
	Output string
	DNS    map[string][]string
	Values []string
}

// recordReconContract persists DNS, TLS SAN, OSINT and IP/ASN fields that
// candidate qualification reads. The fact has no recipe_id so existing recon
// fact counts stay stable, and it stores names rather than raw command output.
func (s *Server) recordReconContract(t *Task, kind string, steps []reconStepView) error {
	if s == nil || t == nil || t.Store == nil {
		return nil
	}
	contract := buildReconContract(s.ladderGoal(t), kind, steps)
	if s.engine != nil {
		if assets, err := s.engine.taskAssets(typedReconTaskID(t)); err == nil {
			for _, a := range assets {
				if a == nil || a.Domain == "" {
					continue
				}
				contract.DNS["PTR"] = appendUnique(contract.DNS["PTR"], a.Domain)
			}
		}
	}
	payload := map[string]any{
		"kind":      "recon-contract",
		"target":    s.ladderGoal(t),
		"dns":       contract.DNS,
		"tls_san":   contract.TLSSAN,
		"osint":     contract.OSINT,
		"ip_asn":    contract.IPASN,
		"llm_calls": 0,
	}
	_, err := t.Store.AddNode(db.KindFact, payload, 3, "confirmed", "recipe", nil)
	return err
}

type reconContract struct {
	DNS    map[string][]string
	TLSSAN []string
	OSINT  []string
	IPASN  []map[string]any
}

func buildReconContract(target, kind string, steps []reconStepView) reconContract {
	c := reconContract{DNS: map[string][]string{}}
	var ips []string
	if ip := net.ParseIP(normalizeLadderHost(target)); ip != nil {
		ips = append(ips, ip.String())
	}
	for _, step := range steps {
		for typ, values := range step.DNS {
			for _, value := range values {
				c.DNS[typ] = appendUnique(c.DNS[typ], strings.TrimSuffix(value, "."))
				if net.ParseIP(value) != nil {
					ips = append(ips, value)
				}
			}
		}
		switch strings.ToLower(step.Tool) {
		case "connector_crtsh":
			for _, value := range step.Values {
				for _, name := range strings.FieldsFunc(value, func(r rune) bool { return r == '\n' || r == ',' || r == ' ' }) {
					name = strings.TrimPrefix(strings.TrimSpace(name), "*.")
					if name != "" {
						c.TLSSAN = appendUnique(c.TLSSAN, name)
					}
				}
			}
		case "connector_wayback", "connector_urlscan":
			for _, value := range step.Values {
				if host := normalizeLadderHost(value); host != "" {
					c.OSINT = appendUnique(c.OSINT, host)
				}
			}
		}
		for _, name := range sanNames(step.Output) {
			c.TLSSAN = appendUnique(c.TLSSAN, name)
		}
		if ip := typedParseNmapReportIP(step.Output); ip != "" {
			ips = append(ips, ip)
		}
	}
	if kind == "ip" && len(c.DNS["PTR"]) == 0 {
		// PTR names are filled from assets by the caller when the tool wrote them.
	}
	seen := map[string]bool{}
	for _, ip := range ips {
		ip = strings.TrimSpace(ip)
		if ip == "" || seen[ip] {
			continue
		}
		seen[ip] = true
		row := map[string]any{"ip": ip}
		if looked, err := geoip.Lookup(ip); err == nil && looked != nil {
			row["database"] = looked.DatabaseType
			if looked.ASN != 0 {
				row["asn"] = looked.ASN
			}
			if looked.ASNOrg != "" {
				row["asn_org"] = looked.ASNOrg
			}
		}
		c.IPASN = append(c.IPASN, row)
	}
	return c
}

func sanNames(output string) []string {
	var out []string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if !strings.Contains(line, "DNS:") {
			continue
		}
		for _, part := range strings.Split(line, ",") {
			part = strings.TrimSpace(part)
			name, ok := strings.CutPrefix(part, "DNS:")
			if !ok {
				continue
			}
			name = strings.TrimPrefix(strings.TrimSpace(name), "*.")
			if name != "" {
				out = append(out, name)
			}
		}
	}
	return out
}

func appendUnique(dst []string, value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return dst
	}
	for _, have := range dst {
		if strings.EqualFold(have, value) {
			return dst
		}
	}
	return append(dst, value)
}
