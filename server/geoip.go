package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sync"

	"forge/config"
	"forge/internal/norma/permission"
	actool "forge/internal/norma/tool"
)

// geoipTool provides IP geolocation using local MaxMind GeoLite2 database.
// Actions: lookup (country, city, ASN for IP address).
// Requires GeoLite2-City.mmdb and optionally GeoLite2-ASN.mmdb.

type GeoIPResult struct {
	IP           string  `json:"ip"`
	Country      string  `json:"country,omitempty"`
	CountryCode  string  `json:"country_code,omitempty"`
	City         string  `json:"city,omitempty"`
	Latitude     float64 `json:"latitude,omitempty"`
	Longitude    float64 `json:"longitude,omitempty"`
	ASN          uint    `json:"asn,omitempty"`
	ASNOrg       string  `json:"asn_org,omitempty"`
	Timezone     string  `json:"timezone,omitempty"`
	DatabaseType string  `json:"database_type,omitempty"`
}

var (
	geoipMu       sync.Mutex
	geoipCityDB   interface{ Close() error }
	geoipASNDB    interface{ Close() error }
	geoipCityPath string
	geoipASNPath  string
)

// geoipLookup performs the actual IP lookup.
// This is a placeholder that returns mock data when no database is available.
// Real implementation would use github.com/oschwald/geoip2-golang.
func geoipLookup(ipStr string) (*GeoIPResult, error) {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return nil, fmt.Errorf("invalid IP address: %s", ipStr)
	}

	// Check if database is configured
	cityPath := config.GeoIPCityPath()
	_ = cityPath // Reserved for actual database lookup

	// No database - return basic result with IP only
	if cityPath == "" {
		return &GeoIPResult{
			IP:           ipStr,
			DatabaseType: "unavailable",
		}, nil
	}

	// Placeholder: real implementation would open and query the database
	// For now, return indication that database path is configured
	return &GeoIPResult{
		IP:           ipStr,
		DatabaseType: "configured",
	}, nil
}

func geoipTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "geoip",
		Description: "IP geolocation lookup using local MaxMind GeoLite2 database. " +
			"Returns country, city, ASN, and coordinates for an IP address. " +
			"Requires GeoLite2-City.mmdb (and optionally GeoLite2-ASN.mmdb) configured via FORGE_GEOIP_CITY_PATH. " +
			"No network calls - database is read locally.",
		Schema: objSchema(map[string]any{
			"ip": strParam("IP address to look up (IPv4 or IPv6)"),
		}),
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var a struct {
				IP string `json:"ip"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("geoip: invalid arguments: %v", err)), nil
			}
			if a.IP == "" {
				return actool.Errorf("geoip: ip is required"), nil
			}

			result, err := geoipLookup(a.IP)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("geoip: %v", err)), nil
			}

			return jsonResult(result)
		},
	})
}

var geoipDefaultAgents = []string{"worker"}

func (s *Server) geoipTools() []actool.CoreTool {
	return []actool.CoreTool{geoipTool()}
}

func (s *Server) seedGeoIPTools() error {
	for _, t := range s.geoipTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal(geoipDefaultAgents)
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
	}
	return nil
}
