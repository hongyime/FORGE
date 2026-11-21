package enrich

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"forge/db"
)

// DB-IP API configuration.
var (
	dbipBaseURL = envOr("FORGE_DBIP_BASE_URL", "https://api.db-ip.com")
	dbipAPIKey  = envOr("FORGE_DBIP_API_KEY", "")
)

var (
	dbipMu   sync.Mutex
	dbipLast time.Time
)

const dbipTimeout = 6 * time.Second

// dbipMinGap is the minimum time between DB-IP requests.
var dbipMinGap = time.Second

type dbipResponse struct {
	IPAddress        string `json:"ipAddress"`
	CountryCode      string `json:"countryCode"`
	CountryName      string `json:"countryName"`
	ContinentCode    string `json:"continentCode"`
	ContinentName    string `json:"continentName"`
	StateProv        string `json:"stateProv"`
	City             string `json:"city"`
	Latitude         string `json:"latitude"`
	Longitude        string `json:"longitude"`
	ISP              string `json:"isp"`
	Organization     string `json:"organization"`
	ASNumber         string `json:"asNumber"`
	ASName           string `json:"asName"`
	WeatherStationID string `json:"weatherStationId"`
	Error            string `json:"error"`
}

// ProbeDBIP enqueues a DB-IP geolocation lookup for an IP.
func (e *Engine) ProbeDBIP(taskID int64, ip string) {
	if dbipAPIKey == "" {
		return // Skip if no API key configured
	}
	e.enqueue(job{jobDBIP, taskID, ip})
}

func (e *Engine) doDBIP(taskID int64, ip string) {
	if e.db == nil || ip == "" || dbipAPIKey == "" {
		return
	}

	url := fmt.Sprintf("%s/v2/%s/%s", strings.TrimRight(dbipBaseURL, "/"), dbipAPIKey, ip)
	var out dbipResponse
	if err := dbipGet(url, &out); err != nil {
		log.Printf("[enrich] db-ip lookup failed for %s: %v", ip, err)
		return
	}

	if out.Error != "" || out.CountryCode == "" {
		return
	}

	attrs := map[string]any{
		"ip":        ip,
		"country":   out.CountryCode,
		"city":      out.City,
		"latitude":  out.Latitude,
		"longitude": out.Longitude,
		"isp":       out.ISP,
		"asn":       out.ASNumber,
	}

	if _, err := e.db.UpsertIOCEntity(db.IOCEntityInput{
		TaskID:     taskID,
		Type:       "geolocation",
		Value:      out.CountryCode,
		Canonical:  out.CountryName,
		Attrs:      attrs,
		Source:     "db-ip",
		SourceRef:  ip,
		Confidence: 0.9,
	}); err != nil {
		log.Printf("[enrich] failed to write geolocation entity ip=%s: %v", ip, err)
	}
}

// dbipGet performs one rate-limited DB-IP request.
func dbipGet(url string, out any) error {
	dbipMu.Lock()
	if gap := dbipMinGap - time.Since(dbipLast); gap > 0 {
		time.Sleep(gap)
	}
	dbipLast = time.Now()
	dbipMu.Unlock()

	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "forge-enrich/1.0")
	client := &http.Client{Timeout: dbipTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		return fmt.Errorf("db-ip: unauthorized")
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return fmt.Errorf("db-ip: status %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}

func init() {
	if key := strings.TrimSpace(os.Getenv("FORGE_DBIP_API_KEY")); key != "" {
		dbipAPIKey = key
	}
}
