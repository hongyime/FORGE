package server

import (
	"fmt"
	"hash/fnv"
	"strconv"
	"strings"
)

// Host command realism (OPSEC doctrine H9). Discovery and payload steps should
// read like an administrator working the box, not like a scanner running its
// default command set. Two things make that practical for recipe authors:
//
//   - DiscoverySequence returns an admin-shaped command list per OS, so a
//     recipe does not fall back to a tool's default enumeration order.
//   - AlternateLoaderName renames a known IOC binary (mimikatz.exe,
//     LaZagne.exe, ...) to a plausible system-process name. The original name is
//     itself a detection signature.
//
// This is a helper library, not a new binary. Calling it never touches a host.

// HostCommand is one discovery step with its purpose.
type HostCommand struct {
	Purpose string `json:"purpose"`
	Command string `json:"command"`
}

// knownIOCProcessNames are the names that must never reach a target command
// line. They are matched case-insensitively and without the extension.
var knownIOCProcessNames = []string{
	"mimikatz", "lazagne", "cobaltstrike", "beacon", "meterpreter",
	"rubeus", "sharphound", "winpeas", "linpeas", "seatbelt",
}

// IsKnownIOCProcessName reports whether name is a known attacker-tool process
// name. Recipe authors use it to reject a tool-default binary name.
func IsKnownIOCProcessName(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	name = strings.TrimSuffix(name, ".exe")
	for _, ioc := range knownIOCProcessNames {
		if name == ioc || strings.Contains(name, ioc) {
			return true
		}
	}
	return false
}

// DiscoverySequence returns admin-shaped discovery commands for osName.
// Unknown operating systems return nil rather than guessing.
func DiscoverySequence(osName string) []HostCommand {
	switch strings.ToLower(strings.TrimSpace(osName)) {
	case "windows", "win":
		return []HostCommand{
			{Purpose: "identity and groups", Command: "whoami /all"},
			{Purpose: "host identity", Command: "hostname"},
			{Purpose: "logged-on users", Command: "query user"},
			{Purpose: "network connections", Command: "netstat -ano"},
			{Purpose: "running processes", Command: "tasklist /v"},
			{Purpose: "process objects with paths", Command: `powershell -NoProfile -Command "Get-Process | Select-Object Id,ProcessName,Path"`},
			{Purpose: "services", Command: "sc query type= service state= all"},
			{Purpose: "routing table", Command: "route print"},
			{Purpose: "shares", Command: "net share"},
		}
	case "linux", "unix":
		return []HostCommand{
			{Purpose: "identity", Command: "whoami"},
			{Purpose: "identity and groups", Command: "id"},
			{Purpose: "kernel and build", Command: "uname -a"},
			{Purpose: "host identity", Command: "hostname"},
			{Purpose: "network connections", Command: "netstat -an"},
			{Purpose: "listening sockets", Command: "ss -antp"},
			{Purpose: "running processes", Command: "ps aux"},
			{Purpose: "routing table", Command: "ip route"},
			{Purpose: "logged-on users", Command: "who"},
			{Purpose: "sudo rights", Command: "sudo -n -l"},
		}
	}
	return nil
}

// benignLoaderStems are ordinary long-lived Windows process names. A renamed
// tool should blend into the process list, not invent an obviously random name.
var benignLoaderStems = []string{
	"winlogon", "taskhostw", "msiexec", "dllhost", "spoolsv", "svchost", "usoclient",
}

// AlternateLoaderName derives a deterministic, plausible Windows binary name
// for original. Same original+seed always yields the same name, so a recipe can
// upload and later invoke the same file without storing state.
func AlternateLoaderName(original string, seed uint64) string {
	h := fnv.New64a()
	_, _ = h.Write([]byte(strings.ToLower(strings.TrimSpace(original))))
	_, _ = h.Write([]byte(":" + strconv.FormatUint(seed, 10)))
	sum := h.Sum64()
	stem := benignLoaderStems[int(sum%uint64(len(benignLoaderStems)))]
	return fmt.Sprintf("%s%04x.exe", stem, uint32(sum>>32))
}
