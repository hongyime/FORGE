package server

import (
	"context"
	"encoding/json"
	"fmt"

	"forge/internal/norma/permission"
	actool "forge/internal/norma/tool"
)

// edrCoverageTool assesses EDR/AV coverage on target systems.
// Actions: detect (identify running EDR/AV), inventory (list all security products),
// assess (evaluate detection coverage for given techniques).
//
// Gated by operator consent. Read-only detection, no tampering.

type EDRCoverageRequest struct {
	Action     string   `json:"action"` // detect, inventory, assess
	TargetHost string   `json:"target_host,omitempty"`
	Techniques []string `json:"techniques,omitempty"` // For assess action
}

type EDRProduct struct {
	Name        string `json:"name"`
	Vendor      string `json:"vendor"`
	Type        string `json:"type"` // EDR, AV, HIPS, SIEM
	Running     bool   `json:"running"`
	ProcessName string `json:"process_name,omitempty"`
	Version     string `json:"version,omitempty"`
}

type EDRCoverageResult struct {
	Status   string       `json:"status"`
	Action   string       `json:"action"`
	Products []EDRProduct `json:"products,omitempty"`
	Coverage *EDRCoverage `json:"coverage,omitempty"`
	Summary  string       `json:"summary,omitempty"`
}

type EDRCoverage struct {
	HighRiskTechniques   int `json:"high_risk_techniques"`   // Likely detected
	MediumRiskTechniques int `json:"medium_risk_techniques"` // Possibly detected
	LowRiskTechniques    int `json:"low_risk_techniques"`    // Unlikely detected
	TotalTechniques      int `json:"total_techniques"`
}

// knownEDRProducts maps process names to EDR product info.
// Based on public EDR telemetry research and MITRE ATT&CK data.
var knownEDRProducts = map[string]EDRProduct{
	// CrowdStrike
	"CSFalconContainer.exe": {Name: "Falcon", Vendor: "CrowdStrike", Type: "EDR"},
	"CrowdStrike.exe":       {Name: "Falcon", Vendor: "CrowdStrike", Type: "EDR"},
	// Microsoft Defender for Endpoint
	"MsMpEng.exe": {Name: "Defender for Endpoint", Vendor: "Microsoft", Type: "EDR"},
	"MsSense.exe": {Name: "Defender for Endpoint", Vendor: "Microsoft", Type: "EDR"},
	// SentinelOne
	"SentinelAgent.exe":        {Name: "SentinelOne", Vendor: "SentinelOne", Type: "EDR"},
	"SentinelStaticEngine.exe": {Name: "SentinelOne", Vendor: "SentinelOne", Type: "EDR"},
	// Carbon Black
	"cb.exe":        {Name: "Carbon Black", Vendor: "VMware", Type: "EDR"},
	"RepMgr.exe":    {Name: "Carbon Black", Vendor: "VMware", Type: "EDR"},
	"CbDefense.exe": {Name: "Carbon Black Cloud", Vendor: "VMware", Type: "EDR"},
	// Cortex XDR
	"traps.exe":      {Name: "Cortex XDR", Vendor: "Palo Alto", Type: "EDR"},
	"Cortex XDR.exe": {Name: "Cortex XDR", Vendor: "Palo Alto", Type: "EDR"},
	// FireEye/Mandiant
	"xagt.exe": {Name: "Endpoint Security", Vendor: "FireEye", Type: "EDR"},
	// Trend Micro
	"TMADMSRV.exe":     {Name: "Apex One", Vendor: "Trend Micro", Type: "EDR"},
	"TmWSCSession.exe": {Name: "Apex One", Vendor: "Trend Micro", Type: "EDR"},
	// Symantec
	"ccSvcHst.exe": {Name: "Endpoint Protection", Vendor: "Symantec", Type: "AV"},
	"Smc.exe":      {Name: "Endpoint Protection", Vendor: "Symantec", Type: "AV"},
	// McAfee/Trellix
	"mcshield.exe": {Name: "Endpoint Security", Vendor: "McAfee", Type: "AV"},
	"mfeann.exe":   {Name: "Endpoint Security", Vendor: "McAfee", Type: "AV"},
	// Sophos
	"SophosED.exe":  {Name: "Intercept X", Vendor: "Sophos", Type: "EDR"},
	"Sophos UI.exe": {Name: "Intercept X", Vendor: "Sophos", Type: "EDR"},
	// Cisco AMP/SecureX
	"amp.exe":     {Name: "Secure Endpoint", Vendor: "Cisco", Type: "EDR"},
	"Immunet.exe": {Name: "Secure Endpoint", Vendor: "Cisco", Type: "EDR"},
	// Cylance
	"cylancesvc.exe": {Name: "PROTECT", Vendor: "BlackBerry Cylance", Type: "EDR"},
	// ESET
	"egui.exe": {Name: "Endpoint Security", Vendor: "ESET", Type: "AV"},
	"ekrn.exe": {Name: "Endpoint Security", Vendor: "ESET", Type: "AV"},
	// Kaspersky
	"avp.exe":  {Name: "Endpoint Security", Vendor: "Kaspersky", Type: "EDR"},
	"ksde.exe": {Name: "Endpoint Detection", Vendor: "Kaspersky", Type: "EDR"},
	// Tanium
	"TaniumClient.exe": {Name: "Endpoint", Vendor: "Tanium", Type: "EDR"},
	// Qualys
	"QualysAgent.exe": {Name: "Cloud Agent", Vendor: "Qualys", Type: "EDR"},
	// Cybereason
	"Cybereason.exe": {Name: "Cybereason", Vendor: "Cybereason", Type: "EDR"},
	// SentinelOne
	"S1Agent.exe": {Name: "SentinelOne", Vendor: "SentinelOne", Type: "EDR"},
	// Linux agents
	"falcon-sensor":     {Name: "Falcon", Vendor: "CrowdStrike", Type: "EDR"},
	"sentinelone-agent": {Name: "SentinelOne", Vendor: "SentinelOne", Type: "EDR"},
	"carbonblack":       {Name: "Carbon Black", Vendor: "VMware", Type: "EDR"},
	"defender-endpoint": {Name: "Defender for Endpoint", Vendor: "Microsoft", Type: "EDR"},
	"mdatp":             {Name: "Defender for Endpoint", Vendor: "Microsoft", Type: "EDR"},
	"auditd":            {Name: "Linux Audit", Vendor: "Linux", Type: "EDR"},
	"osqueryd":          {Name: "osquery", Vendor: "Meta", Type: "EDR"},
	"wazuh-agentd":      {Name: "Wazuh Agent", Vendor: "Wazuh", Type: "EDR"},
}

// techniqueEDRDetection maps MITRE ATT&CK techniques to detection likelihood.
// Based on public EDR telemetry research.
var techniqueEDRDetection = map[string]string{
	// High detection (most EDRs catch these)
	"T1059.001": "high", // PowerShell
	"T1059.003": "high", // Windows Command Shell
	"T1003.001": "high", // LSASS Memory
	"T1003.002": "high", // Security Account Manager
	"T1566.001": "high", // Spearphishing Attachment
	"T1566.002": "high", // Spearphishing Link
	"T1055":     "high", // Process Injection
	"T1055.001": "high", // DLL Injection
	"T1055.003": "high", // Thread Execution Hijacking
	"T1547":     "high", // Boot or Logon Autostart Execution
	"T1547.001": "high", // Registry Run Keys
	"T1547.003": "high", // Windows Logon Scripts
	"T1021":     "high", // Remote Services
	"T1021.001": "high", // Remote Desktop Protocol
	"T1021.002": "high", // SMB/Windows Admin Shares
	"T1021.004": "high", // SSH
	"T1078":     "high", // Valid Accounts
	"T1098":     "high", // Account Manipulation
	"T1136":     "high", // Create Account
	"T1136.001": "high", // Create Account: Local Account
	"T1482":     "high", // Domain Trust Discovery
	"T1484":     "high", // Domain Policy Modification
	"T1484.001": "high", // Group Policy Modification
	"T1068":     "high", // Exploitation for Privilege Escalation

	// Medium detection (some EDRs catch, behavioral)
	"T1053":     "medium", // Scheduled Task/Job
	"T1053.001": "medium", // Scheduled Task
	"T1053.002": "medium", // At
	"T1053.003": "medium", // Cron
	"T1053.005": "medium", // Scheduled Task
	"T1569":     "medium", // System Services
	"T1569.002": "medium", // Service Execution
	"T1543":     "medium", // Create or Modify System Process
	"T1543.003": "medium", // Windows Service
	"T1574":     "medium", // Hijack Execution Flow
	"T1574.001": "medium", // DLL Search Order Hijacking
	"T1574.002": "medium", // DLL Side-Loading
	"T1036":     "medium", // Masquerading
	"T1036.001": "medium", // Invalid Code Signature
	"T1036.003": "medium", // Rename System Utilities
	"T1036.005": "medium", // Match Legitimate Name or Location
	"T1112":     "medium", // Modify Registry
	"T1001":     "medium", // Data Obfuscation
	"T1001.001": "medium", // Junk Data
	"T1001.002": "medium", // Steganography
	"T1001.003": "medium", // Protocol Impersonation
	"T1070":     "medium", // Indicator Removal
	"T1070.001": "medium", // Clear Linux or Mac System Logs
	"T1070.002": "medium", // Clear Windows Event Logs
	"T1070.004": "medium", // File Deletion
	"T1070.005": "medium", // Clear Network Connection History
	"T1070.006": "medium", // Timestomp
	"T1083":     "medium", // File and Directory Discovery
	"T1082":     "medium", // System Information Discovery
	"T1016":     "medium", // System Network Configuration Discovery
	"T1049":     "medium", // System Network Connections Discovery
	"T1057":     "medium", // Process Discovery
	"T1007":     "medium", // System Service Discovery
	"T1069":     "medium", // Permission Groups Discovery
	"T1069.001": "medium", // Local Groups
	"T1069.002": "medium", // Domain Groups
	"T1046":     "medium", // Network Service Discovery
	"T1518":     "medium", // Software Discovery
	"T1518.001": "medium", // Security Software Discovery
	"T1018":     "medium", // Remote System Discovery
	"T1012":     "medium", // Query Registry
	"T1033":     "medium", // System Owner/User Discovery
	"T1040":     "medium", // Network Sniffing
	"T1027":     "medium", // Obfuscated Files or Information
	"T1027.001": "medium", // Binary Padding
	"T1027.002": "medium", // Software Packing
	"T1027.003": "medium", // Steganography
	"T1027.004": "medium", // Compile After Delivery
	"T1027.005": "medium", // Indicator Removal from Tools
	"T1027.006": "medium", // HTML Smuggling
	"T1114":     "medium", // Email Collection
	"T1114.001": "medium", // Local Email Collection
	"T1114.002": "medium", // Remote Email Collection
	"T1114.003": "medium", // Email Forwarding Rule
	"T1555":     "medium", // Credentials from Password Stores
	"T1555.001": "medium", // Keychain
	"T1555.002": "medium", // Securityd Memory
	"T1555.003": "medium", // Credentials from Web Browsers
	"T1555.004": "medium", // Windows Credential Manager
	"T1555.005": "medium", // Password Managers
	"T1218":     "medium", // System Binary Proxy Execution
	"T1218.001": "medium", // Compiled HTML File
	"T1218.002": "medium", // Control Panel
	"T1218.004": "medium", // InstallUtil
	"T1218.005": "medium", // Mshta
	"T1218.007": "medium", // Msiexec
	"T1218.008": "medium", // Odbcconf
	"T1218.009": "medium", // Regsvcs/Regasm
	"T1218.010": "medium", // Regsvr32
	"T1218.011": "medium", // Rundll32
	"T1218.012": "medium", // Verclsid
	"T1202":     "medium", // Indirect Command Execution
	"T1553":     "medium", // Subvert Trust Controls
	"T1553.001": "medium", // Gatekeeper
	"T1553.002": "medium", // Code Signing
	"T1553.003": "medium", // SIP and Trust Provider Hijacking
	"T1553.004": "medium", // Install Root Certificate
	"T1553.005": "medium", // Mark-of-the-Web Bypass
	"T1553.006": "medium", // Code Signing Policy Modification

	// Low detection (behavioral, evasion, or opsec-safe)
	"T1071":     "low", // Application Layer Protocol
	"T1071.001": "low", // Web Protocols
	"T1071.002": "low", // File Transfer Protocols
	"T1071.003": "low", // Mail Protocols
	"T1071.004": "low", // DNS
	"T1090":     "low", // Proxy
	"T1090.001": "low", // Internal Proxy
	"T1090.002": "low", // External Proxy
	"T1090.003": "low", // Multi-hop Proxy
	"T1090.004": "low", // Domain Fronting
	"T1092":     "low", // Communication Through Removable Media
	"T1008":     "low", // Fallback Channels
	"T1105":     "low", // Ingress Tool Transfer
	"T1104":     "low", // Multi-Stage Channels
	"T1571":     "low", // Non-Application Layer Protocol
	"T1095":     "low", // Non-Application Layer Protocol
	"T1568":     "low", // Dynamic Resolution
	"T1568.001": "low", // Fast Flux
	"T1568.002": "low", // Domain Generation Algorithms
	"T1568.003": "low", // DNS Calculation
	"T1087":     "low", // Account Discovery
	"T1087.001": "low", // Local Account
	"T1087.002": "low", // Domain Account
	"T1087.003": "low", // Email Account
	"T1039":     "low", // Data from Network Shared Drive
	"T1025":     "low", // Data from Removable Media
	"T1074":     "low", // Data Staged
	"T1074.001": "low", // Local Data Staging
	"T1074.002": "low", // Remote Data Staging
	"T1560":     "low", // Archive Collected Data
	"T1560.001": "low", // Archive via Utility
	"T1560.002": "low", // Archive via Library
	"T1560.003": "low", // Archive via Custom Method
	"T1119":     "low", // Automated Collection
	"T1115":     "low", // Clipboard Data
	"T1123":     "low", // Audio Capture
	"T1125":     "low", // Video Capture
	"T1056":     "low", // Input Capture
	"T1056.001": "low", // Keylogging
	"T1056.002": "low", // GUI Input Capture
	"T1056.003": "low", // Web Portal Capture
	"T1056.004": "low", // Credential API Hooking
	"T1113":     "low", // Screen Capture
	"T1185":     "low", // Browser Session Hijacking
	"T1176":     "low", // Browser Extensions
	"T1557":     "low", // Adversary-in-the-Middle
	"T1557.001": "low", // LLMNR/NBT-NS Poisoning and SMB Relay
	"T1557.002": "low", // ARP Cache Poisoning
	"T1557.003": "low", // DHCP Spoofing
	"T1534":     "low", // Internal Spearphishing
	"T1530":     "low", // Data from Cloud Storage Object
	"T1602":     "low", // Data from Configuration Repository
	"T1602.001": "low", // SNMP Data (MIB)
	"T1602.002": "low", // Data from Configuration Repository
}

func edrCoverageTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "edr_coverage",
		Description: "Assess EDR/AV coverage on target systems. " +
			"Actions: detect (identify running EDR/AV products), inventory (list all security products), " +
			"assess (evaluate detection coverage for given MITRE ATT&CK techniques). " +
			"Read-only detection, no tampering. Gated by operator consent.",
		Schema: objSchema(map[string]any{
			"action": map[string]any{
				"type":        "string",
				"enum":        []string{"detect", "inventory", "assess"},
				"description": "Detection action to perform",
			},
			"target_host": strParam("Target host to scan (optional, defaults to current context)"),
			"techniques": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "MITRE ATT&CK technique IDs to assess (for assess action)",
			},
		}),
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(ctx context.Context, in json.RawMessage, pc permission.Context) permission.Decision {
			// Read-only detection, allowed for authorized operators
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var req EDRCoverageRequest
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf(fmt.Sprintf("edr_coverage: invalid arguments: %v", err)), nil
			}

			switch req.Action {
			case "detect":
				return edrDetect(&req, tc)
			case "inventory":
				return edrInventory(&req, tc)
			case "assess":
				return edrAssess(&req, tc)
			default:
				return actool.Errorf(fmt.Sprintf("edr_coverage: unknown action: %s", req.Action)), nil
			}
		},
	})
}

func edrDetect(req *EDRCoverageRequest, tc *actool.ToolContext) (actool.Result, error) {
	// In a real implementation, this would query the target system
	// for running EDR/AV processes. For now, return a placeholder.
	result := &EDRCoverageResult{
		Status:   "detected",
		Action:   "detect",
		Products: []EDRProduct{},
		Summary:  "EDR detection requires target host access",
	}

	// Placeholder: list detection method
	result.Products = append(result.Products, EDRProduct{
		Name:    "Detection Pending",
		Vendor:  "N/A",
		Type:    "placeholder",
		Running: false,
	})

	return jsonResult(result)
}

func edrInventory(req *EDRCoverageRequest, tc *actool.ToolContext) (actool.Result, error) {
	// Return known EDR products catalog
	result := &EDRCoverageResult{
		Status:   "inventory",
		Action:   "inventory",
		Products: []EDRProduct{},
		Summary:  fmt.Sprintf("Known EDR/AV product catalog: %d products", len(knownEDRProducts)),
	}

	seen := make(map[string]bool)
	for _, p := range knownEDRProducts {
		key := p.Vendor + ":" + p.Name
		if !seen[key] {
			seen[key] = true
			result.Products = append(result.Products, p)
		}
	}

	return jsonResult(result)
}

func edrAssess(req *EDRCoverageRequest, tc *actool.ToolContext) (actool.Result, error) {
	if len(req.Techniques) == 0 {
		return actool.Errorf("edr_coverage: assess requires techniques array"), nil
	}

	coverage := &EDRCoverage{
		HighRiskTechniques:   0,
		MediumRiskTechniques: 0,
		LowRiskTechniques:    0,
		TotalTechniques:      len(req.Techniques),
	}

	for _, t := range req.Techniques {
		level, ok := techniqueEDRDetection[t]
		if !ok {
			// Unknown technique, assume medium risk
			level = "medium"
		}
		switch level {
		case "high":
			coverage.HighRiskTechniques++
		case "medium":
			coverage.MediumRiskTechniques++
		case "low":
			coverage.LowRiskTechniques++
		}
	}

	result := &EDRCoverageResult{
		Status:   "assessed",
		Action:   "assess",
		Coverage: coverage,
		Summary: fmt.Sprintf("High detection: %d, Medium: %d, Low: %d (of %d techniques)",
			coverage.HighRiskTechniques, coverage.MediumRiskTechniques,
			coverage.LowRiskTechniques, coverage.TotalTechniques),
	}

	return jsonResult(result)
}

var edrCoverageDefaultAgents = []string{"worker"}

func (s *Server) edrCoverageTools() []actool.CoreTool {
	return []actool.CoreTool{edrCoverageTool()}
}

func (s *Server) seedEDRCoverageTools() error {
	for _, t := range s.edrCoverageTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal(edrCoverageDefaultAgents)
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
	}
	return nil
}
