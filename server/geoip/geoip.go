// Package geoip provides IP geolocation lookup backed by a local MaxMind
// GeoLite2 database when configured via FORGE_GEOIP_CITY_PATH.
package geoip

import (
	"fmt"
	"net"

	"forge/config"
)

// GeoIPResult is the outcome of one IP lookup.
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

// Lookup performs the actual IP lookup.
// This is a placeholder that returns mock data when no database is available.
// Real implementation would use github.com/oschwald/geoip2-golang.
func Lookup(ipStr string) (*GeoIPResult, error) {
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
