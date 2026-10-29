package server

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"time"

	"forge/agent/honeypot"
)

// Honeypot heuristics (OPSEC doctrine H7). The base package agent/honeypot
// scores cheap host-level signals; this layer adds per-service heuristics
// (known emulator fingerprints, implausible versions, too-fast crypto
// handshakes, over-permissive services), an environment-level "too clean"
// check, and a passive IP-reputation pre-check. Everything is default-on and
// pure: the only tunable is a threshold, and the reputation source is a no-op
// unless the operator plugs in one that is passive and bounded.

// honeypotThreshold is the score at which a service/environment is flagged.
const honeypotThreshold = 60

// ServiceObservation is what one service probe reports.
type ServiceObservation struct {
	Host      string
	Service   string
	Banner    string
	Version   string
	Latency   time.Duration
	OpenPorts int
	// AnonymousAccess means the service allowed an unauthenticated session.
	AnonymousAccess bool
	// WritableAnonymous means that anonymous session could write.
	WritableAnonymous    bool
	DefaultCredsAccepted bool
}

// HoneypotVerdict is the scored decision. Suspect means "skip this target".
type HoneypotVerdict struct {
	Suspect bool     `json:"suspect"`
	Score   int      `json:"score"`
	Reasons []string `json:"reasons"`
}

// Evidence renders the reasons as one stable line for tripwire evidence.
func (v HoneypotVerdict) Evidence() string {
	if len(v.Reasons) == 0 {
		return ""
	}
	return "honeypot heuristic: " + strings.Join(v.Reasons, "; ")
}

// cowrieSSHFingerprints are the static banner strings shipped by the Cowrie and
// Kippo SSH emulators. They contain no honeypot keyword of their own, so the
// base banner-marker scan cannot catch them.
var cowrieSSHFingerprints = []string{
	"ssh-2.0-openssh_6.0p1 debian-4+deb7u2", // Cowrie default
	"ssh-2.0-openssh_5.1p1 debian-5",        // Kippo default
}

// plausibleVersionCeilings bounds the emulated major version each product has
// actually released. A banner above the ceiling is synthetic.
var plausibleVersionCeilings = map[string]int{
	"openssh": 10,
	"nginx":   99,
	"apache":  9,
	"iis":     12,
	"openssl": 4,
	"proftpd": 2,
	"vsftpd":  4,
}

var versionToken = regexp.MustCompile(`(?i)\b(openssh|nginx|apache|iis|openssl|proftpd|vsftpd)[/_ .-]?v?(\d+)`)

// AssessService scores one service observation.
func AssessService(o ServiceObservation) HoneypotVerdict {
	v := HoneypotVerdict{}
	add := func(points int, reason string) {
		v.Score += points
		v.Reasons = append(v.Reasons, reason)
	}

	// Reuse the shipped host-level scorer (banner markers, open-port count,
	// latency, default credentials) instead of duplicating it.
	base := honeypot.Assess(honeypot.Observation{
		Host:                 o.Host,
		Banners:              []string{o.Banner},
		OpenPorts:            o.OpenPorts,
		LatencyMS:            int(o.Latency / time.Millisecond),
		DefaultCredsAccepted: o.DefaultCredsAccepted,
	})
	if base.Flagged {
		v.Score += base.Score
		for _, r := range base.Reasons {
			v.Reasons = append(v.Reasons, "base: "+r)
		}
	}

	blob := strings.ToLower(strings.Join([]string{o.Banner, o.Version}, " "))
	for _, fp := range cowrieSSHFingerprints {
		if strings.Contains(blob, fp) {
			add(100, "Cowrie/Kippo SSH fingerprint "+fp)
			break
		}
	}
	if bad, why := implausibleVersion(o.Banner, o.Version); bad {
		add(40, "implausible service version "+why)
	}
	if fast, why := tooFast(o); fast {
		add(why.points, "too-fast response: "+why.reason)
	}
	if o.AnonymousAccess {
		add(30, "over-permissive service: anonymous access")
	}
	if o.AnonymousAccess && o.WritableAnonymous {
		add(60, "over-permissive service: anonymous write")
	}
	v.Suspect = v.Score >= honeypotThreshold
	return v
}

type fastScore struct {
	points int
	reason string
}

// tooFast flags responses that beat the network round-trip the emulator is not
// modelling. A real SSH/RDP/TLS handshake costs crypto time; sub-millisecond is
// synthetic. Non-crypto services get a tighter floor.
func tooFast(o ServiceObservation) (bool, fastScore) {
	if o.Latency <= 0 {
		return false, fastScore{}
	}
	switch strings.ToLower(strings.TrimSpace(o.Service)) {
	case "ssh", "rdp", "tls", "https", "ssl":
		if o.Latency < time.Millisecond {
			return true, fastScore{60, "crypto handshake completed in " + o.Latency.String()}
		}
	}
	if o.Latency < 200*time.Microsecond {
		return true, fastScore{40, "response in " + o.Latency.String()}
	}
	return false, fastScore{}
}

// implausibleVersion rejects a product major version above anything the product
// has shipped. Unknown products are never flagged.
func implausibleVersion(banner, version string) (bool, string) {
	text := strings.Join([]string{banner, version}, " ")
	for _, m := range versionToken.FindAllStringSubmatch(text, -1) {
		name := strings.ToLower(m[1])
		major, err := strconv.Atoi(m[2])
		if err != nil {
			continue
		}
		if ceiling, ok := plausibleVersionCeilings[name]; ok && major > ceiling {
			return true, name + " major " + m[2]
		}
	}
	return false, ""
}

// EnvironmentObservation is the aggregate view of a sweep.
type EnvironmentObservation struct {
	HostsScanned      int
	HostsWithFindings int
	PortsScanned      int
	OpenPorts         int
	Services          int
	DistinctVersions  int
}

// AssessEnvironment flags an environment that is either wide open or
// implausibly clean. A real estate has mixed results; a lab does not.
func AssessEnvironment(o EnvironmentObservation) HoneypotVerdict {
	v := HoneypotVerdict{}
	add := func(points int, reason string) {
		v.Score += points
		v.Reasons = append(v.Reasons, reason)
	}
	if o.PortsScanned >= 20 && o.OpenPorts == o.PortsScanned {
		add(60, "every scanned port is open")
	} else if o.OpenPorts >= 500 {
		add(60, "implausibly many open ports")
	}
	if o.HostsScanned >= 5 && o.HostsWithFindings == 0 && o.OpenPorts > 0 {
		add(60, "too clean: no findings across "+strconv.Itoa(o.HostsScanned)+" hosts")
	}
	if o.Services >= 5 && o.DistinctVersions == 1 {
		add(50, "uniform service versions across "+strconv.Itoa(o.Services)+" services")
	}
	v.Suspect = v.Score >= honeypotThreshold
	return v
}

// ReputationVerdict is a passive reputation lookup result.
type ReputationVerdict struct {
	Listed  bool     `json:"listed"`
	Source  string   `json:"source"`
	Score   int      `json:"score"`
	Reasons []string `json:"reasons"`
}

// ReputationSource is a passive IP reputation pre-check. Implementations must
// not send traffic to the target IP, must be bounded, and must fail open:
// PrecheckReputation treats an error as "unknown", never as clean.
type ReputationSource interface {
	Check(ctx context.Context, ip string) (ReputationVerdict, error)
}

// NoopReputation is the default source: it never contacts anything.
type NoopReputation struct{}

func (NoopReputation) Check(context.Context, string) (ReputationVerdict, error) {
	return ReputationVerdict{}, nil
}

// StaticReputation is an operator-loaded blocklist. It is passive: no lookup
// leaves the process.
type StaticReputation map[string]ReputationVerdict

func (s StaticReputation) Check(_ context.Context, ip string) (ReputationVerdict, error) {
	return s[strings.TrimSpace(ip)], nil
}

// PrecheckReputation runs the passive pre-check. A nil source is the no-op
// default. A source error is treated as unknown, so a broken feed cannot stop
// an engagement.
func PrecheckReputation(ctx context.Context, src ReputationSource, ip string) HoneypotVerdict {
	if src == nil {
		return HoneypotVerdict{}
	}
	rv, err := src.Check(ctx, strings.TrimSpace(ip))
	if err != nil || !rv.Listed {
		return HoneypotVerdict{}
	}
	source := strings.TrimSpace(rv.Source)
	if source == "" {
		source = "operator feed"
	}
	score := rv.Score
	if score <= 0 {
		score = 100
	}
	v := HoneypotVerdict{
		Suspect: true,
		Score:   score,
		Reasons: append([]string{"IP is listed by passive reputation source " + source}, rv.Reasons...),
	}
	return v
}
