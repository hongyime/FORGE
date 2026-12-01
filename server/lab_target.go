package server

import (
	"net"
	"net/url"
	"strings"
)

// LabTarget determines whether a target is a lab target that can bypass
// VPN and egress gates. Lab targets are isolated from production targeting.
//
// A target is considered a lab target if ALL of the following are true:
//  1. Source == "lab"
//  2. Provenance == "lab"
//  3. FeedClass == "lab"
//  4. Host is loopback, lab subnet, or a known lab container name
//
// This is a scoped exception: production targets still require VPN.
// FORGE_SKIP_VPN_CHECK no longer bypasses prod targets.
func LabTarget(source, provenance, feedClass, host string) bool {
	if source != "lab" {
		return false
	}
	if provenance != "lab" {
		return false
	}
	if feedClass != "lab" {
		return false
	}
	return isLabHost(host)
}

// isLabHost checks if the host is a lab-only host:
//   - loopback addresses (127.0.0.1, ::1, localhost)
//   - lab subnet (10.99.99.0/24)
//   - known lab container names (dvwa, etc.)
func isLabHost(host string) bool {
	// Container names
	lowerHost := strings.ToLower(host)
	if lowerHost == "dvwa" || strings.HasPrefix(lowerHost, "dvwa-") {
		return true
	}
	if lowerHost == "lab" || strings.HasPrefix(lowerHost, "lab-") {
		return true
	}

	// Localhost variations
	if lowerHost == "localhost" {
		return true
	}

	// IP address checks
	ip := net.ParseIP(host)
	if ip == nil {
		// Could be a hostname, check for localhost-like patterns
		return false
	}

	// Loopback
	if ip.IsLoopback() {
		return true
	}

	// Lab subnet: 10.99.99.0/24
	_, labSubnet, _ := net.ParseCIDR("10.99.99.0/24")
	if labSubnet != nil && labSubnet.Contains(ip) {
		return true
	}

	return false
}

// LabHosts returns the list of known lab host patterns for documentation.
func LabHosts() []string {
	return []string{
		"127.0.0.1",
		"::1",
		"localhost",
		"10.99.99.0/24",
		"dvwa",
		"dvwa-*",
		"lab",
		"lab-*",
	}
}

// ExtractHostsFromGoal parses URLs from a goal string and returns their hostnames.
// This is used to determine if a task targets lab hosts.
func ExtractHostsFromGoal(goal string) []string {
	var hosts []string
	seen := make(map[string]bool)

	// Find URL-like patterns in the goal
	words := strings.Fields(goal)
	for _, word := range words {
		// Try parsing as URL
		if u, err := url.Parse(word); err == nil && u.Hostname() != "" {
			host := u.Hostname()
			if !seen[host] {
				seen[host] = true
				hosts = append(hosts, host)
			}
		}
	}

	// Also check for host-only patterns (IPs, hostnames)
	for _, word := range words {
		word = strings.TrimSuffix(word, ":")
		word = strings.TrimSuffix(word, ".")
		if ip := net.ParseIP(word); ip != nil {
			if !seen[word] {
				seen[word] = true
				hosts = append(hosts, word)
			}
		} else if isLabHost(word) {
			// Known lab container names
			if !seen[word] {
				seen[word] = true
				hosts = append(hosts, word)
			}
		}
	}

	return hosts
}

// GoalTargetsLabHosts checks if a goal string contains any lab hosts.
func GoalTargetsLabHosts(goal string) bool {
	hosts := ExtractHostsFromGoal(goal)
	for _, host := range hosts {
		if isLabHost(host) {
			return true
		}
	}
	return false
}

// AllTargetsAreLab checks if all provided targets are lab targets.
// Returns true if targets slice is non-empty and ALL targets resolve to lab hosts.
func AllTargetsAreLab(targets []string) bool {
	if len(targets) == 0 {
		return false
	}
	for _, target := range targets {
		// Parse URL to extract host
		host := target
		if u, err := url.Parse(target); err == nil && u.Hostname() != "" {
			host = u.Hostname()
		}
		if !isLabHost(host) {
			return false
		}
	}
	return true
}
