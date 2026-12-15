// Package geoip provides IP geolocation lookup backed by a local MaxMind
// GeoLite2 database when configured via FORGE_GEOIP_CITY_PATH (and
// optionally FORGE_GEOIP_ASN_PATH for ASN fields).
package geoip

import (
	"fmt"
	"net"
	"sync"

	"github.com/oschwald/geoip2-golang"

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

// Readers are opened lazily and cached by configured path; a path change
// (tests, config reload) closes and reopens. The zero/unconfigured case
// never opens anything and keeps the historical "unavailable" result.
var (
	geoMu        sync.Mutex
	geoCityPath  string
	geoCity      *geoip2.Reader
	geoASNPath   string
	geoASN       *geoip2.Reader
	geoUnsetCity bool
	geoUnsetASN  bool
)

func cityReader() (*geoip2.Reader, error) {
	path := config.GeoIPCityPath()
	geoMu.Lock()
	defer geoMu.Unlock()
	if geoCity != nil && geoCityPath == path {
		return geoCity, nil
	}
	if geoCity != nil {
		_ = geoCity.Close()
		geoCity, geoCityPath = nil, ""
	}
	if path == "" {
		geoUnsetCity = true
		return nil, nil
	}
	geoUnsetCity = false
	r, err := geoip2.Open(path)
	if err != nil {
		return nil, fmt.Errorf("geoip: open city database: %w", err)
	}
	geoCity, geoCityPath = r, path
	return r, nil
}

func asnReader() (*geoip2.Reader, error) {
	path := config.GeoIPASNPath()
	geoMu.Lock()
	defer geoMu.Unlock()
	if geoASN != nil && geoASNPath == path {
		return geoASN, nil
	}
	if geoASN != nil {
		_ = geoASN.Close()
		geoASN, geoASNPath = nil, ""
	}
	if path == "" {
		geoUnsetASN = true
		return nil, nil
	}
	geoUnsetASN = false
	r, err := geoip2.Open(path)
	if err != nil {
		return nil, fmt.Errorf("geoip: open ASN database: %w", err)
	}
	geoASN, geoASNPath = r, path
	return r, nil
}

// Lookup performs a local database lookup. With no city database configured
// it returns the historical IP-only "unavailable" result; a configured path
// that is missing or unreadable is an error, never a silent placeholder.
func Lookup(ipStr string) (*GeoIPResult, error) {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return nil, fmt.Errorf("invalid IP address: %s", ipStr)
	}
	city, err := cityReader()
	if err != nil {
		return nil, err
	}
	if city == nil {
		return &GeoIPResult{IP: ipStr, DatabaseType: "unavailable"}, nil
	}
	rec, err := city.City(ip)
	if err != nil {
		return nil, fmt.Errorf("geoip: city lookup: %w", err)
	}
	out := &GeoIPResult{
		IP:           ipStr,
		Country:      rec.Country.Names["en"],
		CountryCode:  rec.Country.IsoCode,
		City:         rec.City.Names["en"],
		Latitude:     rec.Location.Latitude,
		Longitude:    rec.Location.Longitude,
		Timezone:     rec.Location.TimeZone,
		DatabaseType: "GeoLite2-City",
	}
	if asn, aerr := asnReader(); aerr == nil && asn != nil {
		if arec, aerr := asn.ASN(ip); aerr == nil {
			out.ASN = arec.AutonomousSystemNumber
			out.ASNOrg = arec.AutonomousSystemOrganization
		}
	} else if aerr != nil {
		return nil, aerr
	}
	return out, nil
}
