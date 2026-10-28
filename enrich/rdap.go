package enrich

import (
	"encoding/json"
	"errors"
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

// RDAP endpoints are vars so tests (and operators behind a mirror) can point
// them elsewhere without a rebuild.
var (
	rdapIPBase     = envOr("FORGE_IOC_RDAP_IP_BASE", "https://rdap.arin.net/registry")
	rdapDomainBase = envOr("FORGE_IOC_RDAP_DOMAIN_BASE", "https://rdap.org")
	rdapMinGap     = time.Second
)

var (
	rdapMu   sync.Mutex
	rdapLast time.Time
)

const rdapTimeout = 6 * time.Second

// rdapRetryDelay is the single backoff between a transient RDAP failure and its
// one retry. Tests shorten it.
var rdapRetryDelay = time.Second

// rdapStatusError carries the HTTP status so callers can tell "this name does not
// exist" (404 - try the next candidate) from "the registry is unhappy" (429/5xx -
// retry once, then record a transient failure).
type rdapStatusError struct{ Code int }

func (e *rdapStatusError) Error() string { return fmt.Sprintf("rdap: status %d", e.Code) }

func rdapTransient(err error) bool {
	var se *rdapStatusError
	if errors.As(err, &se) {
		return se.Code == http.StatusTooManyRequests || se.Code >= 500
	}
	return err != nil
}

// rdapGetWithRetry performs one retry for transient failures.
func rdapGetWithRetry(url string, out any) error {
	err := rdapGet(url, out)
	if err == nil || !rdapTransient(err) {
		return err
	}
	time.Sleep(rdapRetryDelay)
	return rdapGet(url, out)
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

type rdapEntity struct {
	Handle     string           `json:"handle"`
	Roles      []string         `json:"roles"`
	VCardArray []any            `json:"vcardArray"`
	PublicIDs  []map[string]any `json:"publicIds"`
}

type rdapEvent struct {
	Action string `json:"eventAction"`
	Date   string `json:"eventDate"`
}

type rdapIP struct {
	Handle       string       `json:"handle"`
	Name         string       `json:"name"`
	Country      string       `json:"country"`
	StartAddress string       `json:"startAddress"`
	EndAddress   string       `json:"endAddress"`
	ASN          string       `json:"asn"`
	Entities     []rdapEntity `json:"entities"`
}

type rdapDomain struct {
	LDHName     string       `json:"ldhName"`
	Status      []string     `json:"status"`
	Events      []rdapEvent  `json:"events"`
	Entities    []rdapEntity `json:"entities"`
	Nameservers []struct {
		LDHName string `json:"ldhName"`
	} `json:"nameservers"`
}

// ProbeASN enqueues an RDAP lookup that records the network operator of an IP.
func (e *Engine) ProbeASN(taskID int64, ip string) { e.enqueue(job{jobASN, taskID, ip}) }

// ProbeRegistrar enqueues an RDAP lookup that records a domain's registrar.
func (e *Engine) ProbeRegistrar(taskID int64, domain string) {
	e.enqueue(job{jobRegistrar, taskID, domain})
}

func (e *Engine) doASN(taskID int64, ip string) {
	if e.db == nil || ip == "" {
		return
	}
	var out rdapIP
	if err := rdapGetWithRetry(fmt.Sprintf("%s/ip/%s", strings.TrimRight(rdapIPBase, "/"), ip), &out); err != nil {
		_ = e.db.RecordRejectedPivot(taskID, "asn", ip, "rdap_unavailable")
		return
	}
	org := strings.TrimSpace(out.Name)
	if org == "" {
		return
	}
	attrs := map[string]any{
		"org_handle":    out.Handle,
		"country":       out.Country,
		"start_address": out.StartAddress,
		"end_address":   out.EndAddress,
		"ip":            ip,
	}
	if _, err := e.db.UpsertIOCEntity(db.IOCEntityInput{
		TaskID:     taskID,
		Type:       "org",
		Value:      org,
		Canonical:  org,
		Attrs:      attrs,
		Source:     "rdap",
		SourceRef:  ip,
		Confidence: 0.8,
	}); err != nil {
		log.Printf("[enrich] failed to write org entity ip=%s: %v", ip, err)
	}
	asn := strings.TrimSpace(out.ASN)
	if asn == "" {
		if cy, ok := lookupCymruOrigin(ip); ok {
			asn = "AS" + strings.TrimPrefix(cy.ASN, "AS")
			if _, err := e.db.UpsertIOCEntity(db.IOCEntityInput{
				TaskID: taskID, Type: "asn", Value: asn, Canonical: asn,
				Attrs: map[string]any{
					"prefix": cy.Prefix, "country": cy.Country,
					"registry": cy.Registry, "allocated": cy.Allocated, "ip": ip,
				},
				Source: "cymru", SourceRef: ip, Confidence: 0.85,
			}); err != nil {
				log.Printf("[enrich] failed to write asn entity ip=%s: %v", ip, err)
			}
			if org := lookupCymruOrg(cy.ASN); org != "" {
				_, _ = e.db.UpsertIOCEntity(db.IOCEntityInput{
					TaskID: taskID, Type: "org", Value: org, Canonical: org,
					Attrs:  map[string]any{"asn": asn, "ip": ip},
					Source: "cymru", SourceRef: ip, Confidence: 0.75,
				})
			}
			return
		}
		return
	}
	_, _ = e.db.UpsertIOCEntity(db.IOCEntityInput{
		TaskID:     taskID,
		Type:       "asn",
		Value:      asn,
		Canonical:  asn,
		Attrs:      attrs,
		Source:     "rdap",
		SourceRef:  ip,
		Confidence: 0.8,
	})
}

func (e *Engine) doRegistrar(taskID int64, domain string) {
	if e.db == nil || domain == "" {
		return
	}
	var out rdapDomain
	queried := ""
	candidates := registrarCandidates(domain)
	transient := false
	var lastErr error
	for _, cand := range candidates {
		url := fmt.Sprintf("%s/domain/%s", strings.TrimRight(rdapDomainBase, "/"), cand)
		err := rdapGetWithRetry(url, &out)
		if err == nil {
			queried = cand
			lastErr = nil
			break
		}
		lastErr = err
		if rdapTransient(err) {
			transient = true
		}
	}
	if queried == "" {
		// Every candidate 404'd: the name has no registry entry under a suffix we
		// can derive (a delegated subdomain whose registrable domain lives under a
		// different public suffix). That is not a transient failure - say so.
		reason := "registrar_not_derivable"
		if transient {
			reason = "rdap_unavailable"
		}
		log.Printf("[enrich] registrar lookup failed for %s (tried %v): %v", domain, candidates, lastErr)
		_ = e.db.RecordRejectedPivot(taskID, "registrar", domain, reason)
		return
	}
	registrar := ""
	for _, ent := range out.Entities {
		if !hasRole(ent.Roles, "registrar") {
			continue
		}
		if name := vcardFN(ent.VCardArray); name != "" {
			registrar = name
			break
		}
		if registrar == "" {
			registrar = ent.Handle
		}
	}
	if registrar == "" {
		log.Printf("[enrich] registrar name missing in the RDAP payload for %s (queried %s)", domain, queried)
		_ = e.db.RecordRejectedPivot(taskID, "registrar", domain, "registrar_missing_in_response")
		return
	}
	attrs := map[string]any{"domain": queried, "host": domain, "status": out.Status}
	for _, ev := range out.Events {
		switch ev.Action {
		case "registration":
			attrs["registered_at"] = ev.Date
		case "last changed", "last update of RDAP database":
			attrs["updated_at"] = ev.Date
		case "expiration":
			attrs["expires_at"] = ev.Date
		}
	}
	_, err := e.db.UpsertIOCEntity(db.IOCEntityInput{
		TaskID:     taskID,
		Type:       "registrar",
		Value:      registrar,
		Canonical:  registrar,
		Attrs:      attrs,
		Source:     "rdap",
		SourceRef:  domain,
		Confidence: 0.7,
	})
	if err != nil {
		log.Printf("[enrich] failed to write registrar entity domain=%s: %v", domain, err)
	}
}

// rdapGet performs one rate-limited RDAP request. The protocol is public HTTP,
// so no paid dependency is involved; failures surface to the caller which
// records a rejected pivot instead of retrying in a loop.
func rdapGet(url string, out any) error {
	rdapMu.Lock()
	if gap := rdapMinGap - time.Since(rdapLast); gap > 0 {
		time.Sleep(gap)
	}
	rdapLast = time.Now()
	rdapMu.Unlock()

	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/rdap+json")
	req.Header.Set("User-Agent", "forge-enrich/1.0")
	client := &http.Client{Timeout: rdapTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return &rdapStatusError{Code: resp.StatusCode}
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}

func hasRole(roles []string, want string) bool {
	for _, r := range roles {
		if strings.EqualFold(r, want) {
			return true
		}
	}
	return false
}

func vcardFN(vcard []any) string {
	if len(vcard) < 2 {
		return ""
	}
	entries, ok := vcard[1].([]any)
	if !ok {
		return ""
	}
	for _, raw := range entries {
		entry, ok := raw.([]any)
		if !ok || len(entry) < 4 {
			continue
		}
		name, _ := entry[0].(string)
		if !strings.EqualFold(name, "fn") {
			continue
		}
		if value, ok := entry[3].(string); ok {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
