// Package vpn is the single source of the NordVPN connectivity probe shared by
// the task-creation gate (server) and the live-QA preflight (cmd/forge-work),
// so the two cannot drift.
package vpn

import (
	"fmt"
	"os/exec"
	"strings"
)

// Status runs `nordvpn status` and reports connectivity. On success it returns
// the connected server hostname when the output carries one, otherwise the
// literal "Connected". The error states (command failed, not connected) carry
// the trimmed tool output so callers can surface the real reason.
func Status() (string, error) {
	output, err := exec.Command("nordvpn", "status").CombinedOutput()
	return parseStatus(string(output), err)
}

// parseStatus is the pure parsing core, split out so it is testable without a
// real nordvpn binary.
func parseStatus(text string, cmdErr error) (string, error) {
	if cmdErr != nil {
		return "", fmt.Errorf("nordvpn status failed: %v", cmdErr)
	}
	if !strings.Contains(text, "Status: Connected") {
		return "", fmt.Errorf("VPN is not connected (nordvpn status shows: %s)", strings.TrimSpace(text))
	}
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "Hostname:") {
			return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "Hostname:")), nil
		}
	}
	return "Connected", nil
}
