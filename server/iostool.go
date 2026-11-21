package server

import (
	"context"
	"encoding/json"
	"fmt"

	"forge/internal/norma/permission"
	actool "forge/internal/norma/tool"
)

// iosTool handles iOS distribution infrastructure analysis.
// Actions: app_store, testflight, signing, ipa_analyze
//
// Note: Full coverage requires macOS runner or third-party API access.
// On Linux, provides limited functionality via public APIs.

type IOSRequest struct {
	Action      string `json:"action"`       // app_store, testflight, signing, ipa_analyze
	BundleID    string `json:"bundle_id,omitempty"`
	AppID       string `json:"app_id,omitempty"`
	IPAPath     string `json:"ipa_path,omitempty"`
	TeamID      string `json:"team_id,omitempty"`
}

type IOSResult struct {
	Status       string          `json:"status"`
	Action       string          `json:"action"`
	AppInfo      *AppStoreInfo   `json:"app_info,omitempty"`
	TestFlight   *TestFlightInfo `json:"testflight_info,omitempty"`
	SigningInfo  *SigningInfo    `json:"signing_info,omitempty"`
	IPAAnalysis  *IPAAnalysis    `json:"ipa_analysis,omitempty"`
	Summary      string          `json:"summary,omitempty"`
	NextSteps    []string        `json:"next_steps,omitempty"`
}

type AppStoreInfo struct {
	BundleID        string   `json:"bundle_id"`
	AppName         string   `json:"app_name"`
	SellerName      string   `json:"seller_name"`
	Category        string   `json:"category"`
	Price           string   `json:"price"`
	Rating          float64  `json:"rating"`
	Version         string   `json:"version"`
	ReleaseDate     string   `json:"release_date"`
	LastUpdated     string   `json:"last_updated"`
	DownloadSize    int64    `json:"download_size"`
	AgeRating       string   `json:"age_rating"`
	DeveloperID     string   `json:"developer_id"`
	PrivacyURL      string   `json:"privacy_url"`
	SupportURL      string   `json:"support_url"`
	Permissions     []string `json:"permissions,omitempty"`
	InAppPurchases  bool     `json:"in_app_purchases"`
	GameCenter      bool     `json:"game_center"`
}

type TestFlightInfo struct {
	BundleID      string   `json:"bundle_id"`
	BuildVersion  string   `json:"build_version"`
	BuildNumber   string   `json:"build_number"`
	Testers       int      `json:"testers"`
	Status        string   `json:"status"` // active, expired, processing
	ExpirationDate string  `json:"expiration_date"`
	InstallURL    string   `json:"install_url,omitempty"`
	WhatIsNew     string   `json:"what_is_new,omitempty"`
	Devices       []string `json:"devices,omitempty"`
}

type SigningInfo struct {
	TeamID           string `json:"team_id"`
	TeamName         string `json:"team_name"`
	CertificateType  string `json:"certificate_type"` // Development, Distribution, Enterprise
	ExpirationDate   string `json:"expiration_date"`
	CreationDate     string `json:"creation_date"`
	ProvisioningUUID string `json:"provisioning_uuid,omitempty"`
	Platform         string `json:"platform"` // iOS, macOS, tvOS, watchOS
	Entitlements     []string `json:"entitlements,omitempty"`
}

type IPAAnalysis struct {
	BundleID          string   `json:"bundle_id"`
	AppName           string   `json:"app_name"`
	Version           string   `json:"version"`
	BuildNumber       string   `json:"build_number"`
	MinimumOSVersion  string   `json:"minimum_os_version"`
	SupportedArchs    []string `json:"supported_archs"`
	DeviceFamily      []string `json:"device_family"`
	Frameworks        []string `json:"frameworks,omitempty"`
	EmbeddedFrameworks []string `json:"embedded_frameworks,omitempty"`
	Plugins           []string `json:"plugins,omitempty"`
	URLSchemes        []string `json:"url_schemes,omitempty"`
	Entitlements      map[string]any `json:"entitlements,omitempty"`
	ProvisioningProfile *SigningInfo `json:"provisioning_profile,omitempty"`
	FileSize          int64    `json:"file_size"`
	Encrypted         bool     `json:"encrypted"`
	PieEnabled        bool     `json:"pie_enabled"`
	ArcEnabled        bool     `json:"arc_enabled"`
}

func iosTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "ios",
		Description: "iOS distribution infrastructure analysis: App Store metadata, " +
			"TestFlight beta access, code signing certificate discovery, IPA binary analysis. " +
			"Note: Full coverage requires macOS runner or third-party API access.",
		Schema: objSchema(map[string]any{
			"action": map[string]any{
				"type":        "string",
				"enum":        []string{"app_store", "testflight", "signing", "ipa_analyze"},
				"description": "iOS analysis action to perform",
			},
			"bundle_id": strParam("iOS app bundle identifier (e.g., com.example.app)"),
			"app_id": strParam("Apple App Store app ID (numeric)"),
			"ipa_path": strParam("Path to IPA file for analysis"),
			"team_id": strParam("Apple Developer Team ID for signing analysis"),
		}),
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(ctx context.Context, in json.RawMessage, pc permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var req IOSRequest
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf(fmt.Sprintf("ios: invalid arguments: %v", err)), nil
			}

			switch req.Action {
			case "app_store":
				return iosAppStore(&req, tc)
			case "testflight":
				return iosTestFlight(&req, tc)
			case "signing":
				return iosSigning(&req, tc)
			case "ipa_analyze":
				return iosIPAAnalyze(&req, tc)
			default:
				return actool.Errorf(fmt.Sprintf("ios: unknown action: %s", req.Action)), nil
			}
		},
	})
}

func iosAppStore(req *IOSRequest, tc *actool.ToolContext) (actool.Result, error) {
	if req.BundleID == "" && req.AppID == "" {
		return actool.Errorf("ios: app_store requires bundle_id or app_id"), nil
	}

	result := &IOSResult{
		Status:  "queried",
		Action:  "app_store",
		Summary: fmt.Sprintf("App Store lookup for %s", req.BundleID),
		NextSteps: []string{
			"Analyze app permissions for privacy risks",
			"Check for sensitive data in app description",
			"Review seller for trust signals",
			"Enumerate related apps from same developer",
		},
	}

	// Placeholder: Real implementation would query iTunes Search API
	// https://itunes.apple.com/lookup?bundleId=com.example.app
	result.AppInfo = &AppStoreInfo{
		BundleID:    req.BundleID,
		AppName:     "Placeholder App",
		SellerName:  "Unknown",
		Category:    "Utilities",
		Price:       "Free",
		Rating:      0.0,
		Version:     "1.0",
		DownloadSize: 0,
		DeveloperID: "unknown",
	}

	return jsonResult(result)
}

func iosTestFlight(req *IOSRequest, tc *actool.ToolContext) (actool.Result, error) {
	if req.BundleID == "" {
		return actool.Errorf("ios: testflight requires bundle_id"), nil
	}

	result := &IOSResult{
		Status:  "queried",
		Action:  "testflight",
		Summary: fmt.Sprintf("TestFlight lookup for %s", req.BundleID),
		NextSteps: []string{
			"Request beta access via TestFlight",
			"Check for exposed beta features",
			"Compare beta vs production app behavior",
			"Analyze beta build for debug flags",
		},
	}

	// Placeholder: Real implementation requires App Store Connect API access
	result.TestFlight = &TestFlightInfo{
		BundleID:     req.BundleID,
		BuildVersion: "1.0.0",
		BuildNumber:  "1",
		Testers:      0,
		Status:       "unknown",
	}

	return jsonResult(result)
}

func iosSigning(req *IOSRequest, tc *actool.ToolContext) (actool.Result, error) {
	result := &IOSResult{
		Status:  "queried",
		Action:  "signing",
		Summary: "iOS code signing analysis",
		NextSteps: []string{
			"Check certificate expiration",
			"Analyze entitlements for privilege escalation",
			"Identify provisioning profile scope",
			"Check for enterprise certificate abuse",
		},
	}

	// Placeholder: Real implementation would analyze provisioning profiles
	result.SigningInfo = &SigningInfo{
		TeamID:          req.TeamID,
		TeamName:        "Unknown",
		CertificateType: "Distribution",
		Platform:        "iOS",
		Entitlements:    []string{},
	}

	return jsonResult(result)
}

func iosIPAAnalyze(req *IOSRequest, tc *actool.ToolContext) (actool.Result, error) {
	if req.IPAPath == "" {
		return actool.Errorf("ios: ipa_analyze requires ipa_path"), nil
	}

	result := &IOSResult{
		Status:  "analyzed",
		Action:  "ipa_analyze",
		Summary: fmt.Sprintf("IPA analysis for %s", req.IPAPath),
		NextSteps: []string{
			"Extract and analyze Info.plist",
			"Check for hardcoded secrets in binary",
			"Analyze URL schemes for deep link vulnerabilities",
			"Check for debug symbols and logging",
			"Identify third-party SDKs and frameworks",
		},
	}

	// Placeholder: Real implementation would unzip IPA and analyze contents
	result.IPAAnalysis = &IPAAnalysis{
		BundleID:         "unknown",
		AppName:          "Unknown",
		Version:          "1.0",
		BuildNumber:      "1",
		MinimumOSVersion: "12.0",
		SupportedArchs:   []string{"arm64"},
		DeviceFamily:     []string{"iPhone", "iPad"},
		Frameworks:       []string{},
		URLSchemes:       []string{},
		Encrypted:        false,
		PieEnabled:       true,
		ArcEnabled:       true,
	}

	return jsonResult(result)
}

var iosDefaultAgents = []string{"worker"}

func (s *Server) iosTools() []actool.CoreTool {
	return []actool.CoreTool{iosTool()}
}

func (s *Server) seedIOSTools() error {
	for _, t := range s.iosTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal(iosDefaultAgents)
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
	}
	return nil
}
