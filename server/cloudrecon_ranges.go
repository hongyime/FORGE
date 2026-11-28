package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"

	actool "forge/internal/norma/tool"
)

// cloudRangeDataset is one provider address-range document and its cache file.
type cloudRangeDataset struct {
	File string
	URL  string
}

// cloudRangeDatasets is the refresh set. AWS and GCP publish stable URLs; Azure
// date-stamps its file, so the pinned snapshot may expire -- a failed fetch is a
// warning and an operator can drop a fresh azure.json into the cache directory.
var cloudRangeDatasets = []cloudRangeDataset{
	{"aws.json", "https://ip-ranges.amazonaws.com/ip-ranges.json"},
	{"gcp.json", "https://www.gstatic.com/ipranges/cloud.json"},
	{"azure.json", "https://download.microsoft.com/download/7/1/d/71d86715-5596-4529-9b13-da13a5de5b63/ServiceTags_Public_20261026.json"},
}

// cloudRangeParsers decodes each cached file.
var cloudRangeParsers = map[string]func(io.Reader) ([]cloudPrefix, error){
	"aws.json":   parseAWSRanges,
	"gcp.json":   parseGCPRanges,
	"azure.json": parseAzureRanges,
}

// cloudPrefix is one published provider address range. Region is kept verbatim
// (AWS uses "GLOBAL" for anycast services; an empty region becomes "global").
type cloudPrefix struct {
	Cloud   string
	Service string
	Region  string
	Net     netip.Prefix
}

// cloudRangeMatch is the JSON view returned by cloud_range_map.
type cloudRangeMatch struct {
	Provider string `json:"provider"`
	Service  string `json:"service"`
	Region   string `json:"region"`
	Prefix   string `json:"prefix"`
}

// parseAWSRanges reads AWS ip-ranges.json (prefixes + ipv6_prefixes).
func parseAWSRanges(r io.Reader) ([]cloudPrefix, error) {
	var doc struct {
		Prefixes []struct {
			IPPrefix string `json:"ip_prefix"`
			Region   string `json:"region"`
			Service  string `json:"service"`
		} `json:"prefixes"`
		IPv6Prefixes []struct {
			IPv6Prefix string `json:"ipv6_prefix"`
			Region     string `json:"region"`
			Service    string `json:"service"`
		} `json:"ipv6_prefixes"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil, fmt.Errorf("aws ranges: %w", err)
	}
	out := make([]cloudPrefix, 0, len(doc.Prefixes)+len(doc.IPv6Prefixes))
	for _, p := range doc.Prefixes {
		out = append(out, mustPrefix("aws", p.Service, p.Region, p.IPPrefix))
	}
	for _, p := range doc.IPv6Prefixes {
		out = append(out, mustPrefix("aws", p.Service, p.Region, p.IPv6Prefix))
	}
	return compactPrefixes(out)
}

// parseGCPRanges reads GCP cloud.json (ipv4Prefix / ipv6Prefix entries).
func parseGCPRanges(r io.Reader) ([]cloudPrefix, error) {
	var doc struct {
		Prefixes []struct {
			IPv4Prefix string `json:"ipv4Prefix"`
			IPv6Prefix string `json:"ipv6Prefix"`
			Service    string `json:"service"`
			Scope      string `json:"scope"`
		} `json:"prefixes"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil, fmt.Errorf("gcp ranges: %w", err)
	}
	out := make([]cloudPrefix, 0, len(doc.Prefixes))
	for _, p := range doc.Prefixes {
		cidr := p.IPv4Prefix
		if cidr == "" {
			cidr = p.IPv6Prefix
		}
		out = append(out, mustPrefix("gcp", p.Service, p.Scope, cidr))
	}
	return compactPrefixes(out)
}

// parseAzureRanges reads the public Azure Service Tags document: each tag's
// properties.addressPrefixes is a provider range for that service tag.
func parseAzureRanges(r io.Reader) ([]cloudPrefix, error) {
	var doc struct {
		Values []struct {
			Name       string `json:"name"`
			Properties struct {
				Region          string   `json:"region"`
				AddressPrefixes []string `json:"addressPrefixes"`
			} `json:"properties"`
		} `json:"values"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil, fmt.Errorf("azure ranges: %w", err)
	}
	var out []cloudPrefix
	for _, v := range doc.Values {
		for _, cidr := range v.Properties.AddressPrefixes {
			out = append(out, mustPrefix("azure", v.Name, v.Properties.Region, cidr))
		}
	}
	return compactPrefixes(out)
}

// mustPrefix keeps the parsers total: an unparsable CIDR becomes the zero prefix
// and compactPrefixes drops it, so one bad entry cannot hide the whole dataset.
func mustPrefix(cloud, service, region, cidr string) cloudPrefix {
	region = strings.TrimSpace(region)
	if region == "" {
		region = "global"
	}
	p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return cloudPrefix{Cloud: cloud, Service: strings.TrimSpace(service), Region: region}
	}
	return cloudPrefix{Cloud: cloud, Service: strings.TrimSpace(service), Region: region, Net: p}
}

// compactPrefixes drops unparsable entries and rejects an all-invalid document so
// a truncated cache fails loudly instead of silently mapping nothing.
func compactPrefixes(in []cloudPrefix) ([]cloudPrefix, error) {
	out := in[:0]
	for _, p := range in {
		if p.Net.IsValid() {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no valid prefixes in dataset")
	}
	return out, nil
}

// loadCloudRanges parses every provider file present in dir. A provider file may
// be absent (the refresh records a warning instead of failing the family).
func loadCloudRanges(dir string) ([]cloudPrefix, error) {
	var out []cloudPrefix
	for _, ds := range cloudRangeDatasets {
		parse := cloudRangeParsers[ds.File]
		f, err := os.Open(filepath.Join(dir, ds.File))
		if err != nil {
			continue
		}
		prefixes, parseErr := parse(f)
		_ = f.Close()
		if parseErr != nil {
			return nil, fmt.Errorf("%s: %w", ds.File, parseErr)
		}
		out = append(out, prefixes...)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("cloud range cache is empty; the provider datasets could not be fetched")
	}
	return out, nil
}

// mapCloudIP returns every prefix containing addr, most specific first.
func mapCloudIP(prefixes []cloudPrefix, raw string) ([]cloudRangeMatch, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("invalid ip %q", raw)
	}
	addr = addr.Unmap()
	var hits []cloudPrefix
	for _, p := range prefixes {
		if p.Net.IsValid() && p.Net.Contains(addr) {
			hits = append(hits, p)
		}
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].Net.Bits() != hits[j].Net.Bits() {
			return hits[i].Net.Bits() > hits[j].Net.Bits()
		}
		if hits[i].Cloud != hits[j].Cloud {
			return hits[i].Cloud < hits[j].Cloud
		}
		if hits[i].Service != hits[j].Service {
			return hits[i].Service < hits[j].Service
		}
		return hits[i].Region < hits[j].Region
	})
	out := make([]cloudRangeMatch, 0, len(hits))
	for _, p := range hits {
		out = append(out, cloudRangeMatch{
			Provider: p.Cloud, Service: p.Service, Region: p.Region, Prefix: p.Net.String(),
		})
	}
	return out, nil
}

// cloudRangeMapTool maps one IP against the cached provider datasets.
func cloudRangeMapTool() actool.CoreTool {
	return roTool("cloud_range_map",
		"Maps an IP to the public cloud provider prefixes that own it (AWS ip-ranges, GCP cloud.json, Azure service tags). Uses the local cache and refreshes a missing provider file once from its fixed public URL. Deterministic and target-passive: it never queries the target. Returns provider/service/region per matching prefix, most specific first; an empty list means the address is not in a published cloud range.",
		objSchema(map[string]any{
			"ip":  strParam("IPv4 or IPv6 address to map"),
			"dir": strParam("Optional cache directory; defaults to FORGE_CLOUD_RANGE_DIR or <base>/data/cloud-ranges"),
		}, "ip"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				IP  string `json:"ip"`
				Dir string `json:"dir"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			dir := strings.TrimSpace(args.Dir)
			if dir == "" {
				dir = cloudRangeDir()
			}
			refreshed, warnings := ensureCloudRanges(ctx, dir)
			prefixes, err := loadCloudRanges(dir)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			matches, err := mapCloudIP(prefixes, args.IP)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"ip": strings.TrimSpace(args.IP), "matched": len(matches) > 0,
				"ranges": matches, "refreshed": refreshed, "warnings": warnings,
			})
		})
}
