package server

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// cloudRangeFixtureDir is the checked-in cache used by every offline test.
var cloudRangeFixtureDir = filepath.Join("testdata", "cloudranges")

func openFixture(t *testing.T, name string) io.Reader {
	t.Helper()
	f, err := os.Open(filepath.Join(cloudRangeFixtureDir, name))
	if err != nil {
		t.Fatalf("open fixture %s: %v", name, err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func TestCloudRangeParsers(t *testing.T) {
	cases := []struct {
		file     string
		parse    func(io.Reader) ([]cloudPrefix, error)
		provider string
		want     int
	}{
		{"aws.json", parseAWSRanges, "aws", 4},       // 3 ipv4 (one invalid CIDR dropped) + 1 ipv6
		{"gcp.json", parseGCPRanges, "gcp", 3},       // 2 ipv4 + 1 ipv6
		{"azure.json", parseAzureRanges, "azure", 3}, // 3 address prefixes
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			got, err := tc.parse(openFixture(t, tc.file))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if len(got) != tc.want {
				t.Fatalf("prefixes = %d, want %d", len(got), tc.want)
			}
			for _, p := range got {
				if p.Cloud != tc.provider {
					t.Errorf("provider = %q, want %q", p.Cloud, tc.provider)
				}
				if !p.Net.IsValid() {
					t.Errorf("invalid prefix survived compaction: %+v", p)
				}
				if p.Region == "" {
					t.Errorf("empty region for %+v", p)
				}
			}
		})
	}
}

func TestCloudRangeParsersRejectEmptyDatasets(t *testing.T) {
	_, err := parseAWSRanges(errorReader{})
	if err == nil {
		t.Fatal("want a decode error for a non-JSON dataset")
	}
	if _, err := compactPrefixes([]cloudPrefix{{Cloud: "aws", Service: "AMAZON"}}); err == nil {
		t.Fatal("want an error when no prefix is valid")
	}
}

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

func TestMapCloudIP(t *testing.T) {
	prefixes, err := loadCloudRanges(cloudRangeFixtureDir)
	if err != nil {
		t.Fatalf("load fixtures: %v", err)
	}
	cases := []struct {
		name     string
		ip       string
		wantLen  int
		wantProv string
		wantSvc  string
		wantReg  string
	}{
		{"aws inside", "3.5.140.10", 1, "aws", "AMAZON", "ap-northeast-2"},
		{"aws first address", "3.5.140.0", 1, "aws", "AMAZON", "ap-northeast-2"},
		{"aws last address", "3.5.143.255", 1, "aws", "AMAZON", "ap-northeast-2"},
		{"aws boundary outside", "3.5.144.0", 0, "", "", ""},
		{"aws ipv6", "2600:1f14::1", 1, "aws", "AMAZON", "us-west-2"},
		{"gcp inside", "34.80.1.1", 1, "gcp", "Google Cloud", "asia-east1"},
		{"gcp last address", "35.190.127.255", 1, "gcp", "Google Cloud", "global"},
		{"azure global tag", "20.150.1.1", 1, "azure", "AzureStorage", "global"},
		{"azure regional tag", "20.42.1.1", 1, "azure", "AzureCloud.eastus", "eastus"},
		{"azure boundary outside", "20.152.0.0", 0, "", "", ""},
		{"outside all ranges", "8.8.8.8", 0, "", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := mapCloudIP(prefixes, tc.ip)
			if err != nil {
				t.Fatalf("mapCloudIP(%s): %v", tc.ip, err)
			}
			if len(got) != tc.wantLen {
				t.Fatalf("matches = %d (%+v), want %d", len(got), got, tc.wantLen)
			}
			if tc.wantLen == 0 {
				return
			}
			if got[0].Provider != tc.wantProv || got[0].Service != tc.wantSvc || got[0].Region != tc.wantReg {
				t.Errorf("match = %+v, want %s/%s/%s", got[0], tc.wantProv, tc.wantSvc, tc.wantReg)
			}
		})
	}
	if _, err := mapCloudIP(prefixes, "not-an-ip"); err == nil {
		t.Fatal("want an error for a malformed IP")
	}
}

func TestMapCloudIPPrefersMostSpecificPrefix(t *testing.T) {
	span := netip.MustParsePrefix("10.0.0.0/8")
	narrow := netip.MustParsePrefix("10.1.0.0/16")
	got, err := mapCloudIP([]cloudPrefix{
		{Cloud: "aws", Service: "WIDE", Region: "us-east-1", Net: span},
		{Cloud: "gcp", Service: "NARROW", Region: "global", Net: narrow},
	}, "10.1.2.3")
	if err != nil {
		t.Fatalf("mapCloudIP: %v", err)
	}
	if len(got) != 2 || got[0].Service != "NARROW" {
		t.Fatalf("matches = %+v, want the /16 first", got)
	}
}

func TestEnsureCloudRangesRefreshesOnlyMissingDatasets(t *testing.T) {
	dir := t.TempDir()
	awsBody, err := os.ReadFile(filepath.Join(cloudRangeFixtureDir, "aws.json"))
	if err != nil {
		t.Fatal(err)
	}
	gcpBody, err := os.ReadFile(filepath.Join(cloudRangeFixtureDir, "gcp.json"))
	if err != nil {
		t.Fatal(err)
	}
	old := cloudRangeFetch
	t.Cleanup(func() { cloudRangeFetch = old })
	var calls []string
	cloudRangeFetch = func(_ context.Context, url string) ([]byte, error) {
		calls = append(calls, url)
		switch url {
		case cloudRangeDatasets[0].URL:
			return awsBody, nil
		case cloudRangeDatasets[1].URL:
			return gcpBody, nil
		}
		return nil, errors.New("azure snapshot expired")
	}

	refreshed, warnings := ensureCloudRanges(context.Background(), dir)
	if !refreshed {
		t.Fatal("want refreshed=true after writing two datasets")
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "azure.json") {
		t.Fatalf("warnings = %v, want one azure.json warning", warnings)
	}
	prefixes, err := loadCloudRanges(dir)
	if err != nil {
		t.Fatalf("load refreshed cache: %v", err)
	}
	if len(prefixes) == 0 {
		t.Fatal("refreshed cache produced no prefixes")
	}

	// Second call is a cache hit: nothing is refetched.
	calls = nil
	refreshed, warnings = ensureCloudRanges(context.Background(), dir)
	if refreshed || len(calls) != 1 || len(warnings) != 1 {
		t.Fatalf("second call refreshed=%v calls=%v warnings=%v, want only the azure retry", refreshed, calls, warnings)
	}
}

func TestLoadCloudRangesRejectsEmptyCache(t *testing.T) {
	if _, err := loadCloudRanges(t.TempDir()); err == nil {
		t.Fatal("want an error for an empty cache")
	}
}

func TestCloudReconToolNames(t *testing.T) {
	want := []string{"cloud_range_map", "cloud_dns_convention", "bucket_exposure_probe", "code_leak_search"}
	tools := cloudReconTools()
	got := make([]string, len(tools))
	for i, t := range tools {
		got[i] = t.Name()
	}
	if len(got) != len(want) {
		t.Fatalf("tools = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("tool[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}
