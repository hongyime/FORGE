package server

import (
	"context"
	"encoding/json"
	"fmt"

	"forge/internal/norma/permission"
	actool "forge/internal/norma/tool"
	"forge/server/geoip"
)

// geoipTool provides IP geolocation using local MaxMind GeoLite2 database.
// Actions: lookup (country, city, ASN for IP address).
// Requires GeoLite2-City.mmdb and optionally GeoLite2-ASN.mmdb.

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

			result, err := geoip.Lookup(a.IP)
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
