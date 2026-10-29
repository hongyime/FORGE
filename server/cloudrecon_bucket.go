package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	actool "forge/internal/norma/tool"
)

const (
	// bucketCandidateMax bounds how many derived names one probe checks.
	bucketCandidateMax = 6
	// bucketProbeTimeout bounds one HTTPS bucket probe.
	bucketProbeTimeout = 5 * time.Second
	// bucketProbeBodyMax bounds the body read used to classify a response.
	bucketProbeBodyMax = 64 << 10
	// bucketNameMaxLen is the S3/GCS bucket-name ceiling.
	bucketNameMaxLen = 63
)

// bucketProbeEndpoints are the fixed provider URLs. They are never built from a
// string discovered on a target: only the bucket label is local.
type bucketProbeEndpoints struct {
	S3  string // printf template, e.g. https://%s.s3.amazonaws.com/
	GCS string // printf template, e.g. https://storage.googleapis.com/%s
}

var bucketProbeDefaults = bucketProbeEndpoints{
	S3:  "https://%s.s3.amazonaws.com/",
	GCS: "https://storage.googleapis.com/%s",
}

// bucketProbeHTTPClient never follows a redirect: a public bucket answers
// directly, and a redirect would mean a different host than the one probed.
var bucketProbeHTTPClient = &http.Client{
	Timeout: bucketProbeTimeout,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// bucketProbeResult is one deterministic HTTPS observation.
type bucketProbeResult struct {
	Provider string `json:"provider"`
	Bucket   string `json:"bucket"`
	URL      string `json:"url"`
	Status   int    `json:"status,omitempty"`
	Verdict  string `json:"verdict"`
	Detail   string `json:"detail,omitempty"`
}

// bucketNamePattern is the S3-safe shape every probe label must satisfy.
var bucketNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*[a-z0-9]$`)

// secondLevelLabels marks public second-level suffixes so "acme.co.uk" derives
// "acme" rather than "co".
var secondLevelLabels = map[string]bool{
	"co": true, "com": true, "org": true, "net": true, "gov": true,
	"ac": true, "edu": true, "or": true, "ne": true, "go": true,
}

// bucketCandidateNames derives bucket-name candidates from a host, deterministically
// and bounded. The heuristics are intentionally narrow: the registrable label, its
// dotted/hyphenated domain forms, and the first subdomain label.
func bucketCandidateNames(raw string, max int) []string {
	host := normalizeDNSHost(raw)
	host = strings.TrimPrefix(host, "*.")
	if host == "" {
		return nil
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		labels = append([]string{host}, "com")
	}
	base := labels[len(labels)-2]
	domain := labels[len(labels)-2:]
	if secondLevelLabels[base] && len(labels) >= 3 {
		base = labels[len(labels)-3]
		domain = labels[len(labels)-3:]
	}
	var rawNames []string
	rawNames = append(rawNames, base, strings.Join(domain, "-"), strings.Join(domain, "."))
	if len(labels) > len(domain) {
		rawNames = append(rawNames, labels[0], labels[0]+"-"+base)
	}

	seen := map[string]bool{}
	out := make([]string, 0, len(rawNames))
	for _, name := range rawNames {
		name = sanitizeBucketName(name)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
		if max > 0 && len(out) == max {
			break
		}
	}
	return out
}

// sanitizeBucketName lowercases and reduces a label to characters S3/GCS accept,
// returning "" for a name that cannot be a bucket.
func sanitizeBucketName(name string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			lastDash = false
		case r == '.' || r == '-':
			if b.Len() == 0 || lastDash {
				continue
			}
			b.WriteRune(r)
			lastDash = true
		default:
			if b.Len() == 0 || lastDash {
				continue
			}
			b.WriteRune('-')
			lastDash = true
		}
	}
	out := strings.Trim(b.String(), "-.")
	if len(out) < 3 || len(out) > bucketNameMaxLen || !bucketNamePattern.MatchString(out) {
		return ""
	}
	if strings.Contains(out, "..") || strings.Contains(out, ".-") || strings.Contains(out, "-.") {
		return ""
	}
	return out
}

// classifyBucketResponse turns one provider reply into a verdict.
func classifyBucketResponse(status int, body string) (verdict, detail string) {
	switch {
	case status == http.StatusOK && strings.Contains(body, "<ListBucketResult"):
		return "public-list", "bucket listing is public"
	case status == http.StatusOK && (strings.Contains(body, "<Error>") || strings.Contains(body, "<AccessDenied>")):
		return "private", "endpoint denied the listing"
	case status == http.StatusOK:
		return "public", "endpoint answered 200 without a listing"
	case status == http.StatusForbidden:
		return "private", "access denied"
	case status == http.StatusNotFound:
		return "not-found", "no such bucket"
	default:
		return "error", fmt.Sprintf("unexpected status %d", status)
	}
}

// probeBucket checks one name against S3 then GCS.
func probeBucket(ctx context.Context, client *http.Client, endpoints bucketProbeEndpoints, name string) []bucketProbeResult {
	if client == nil {
		client = bucketProbeHTTPClient
	}
	if !bucketNamePattern.MatchString(name) {
		return nil
	}
	targets := []struct{ provider, url string }{
		{"aws", fmt.Sprintf(endpoints.S3, name)},
		{"gcp", fmt.Sprintf(endpoints.GCS, name)},
	}
	out := make([]bucketProbeResult, 0, len(targets))
	for _, target := range targets {
		res := bucketProbeResult{Provider: target.provider, Bucket: name, URL: target.url}
		status, body, err := httpGetBounded(ctx, client, target.url, bucketProbeBodyMax)
		if err != nil {
			res.Verdict, res.Detail = "error", err.Error()
			out = append(out, res)
			continue
		}
		res.Status = status
		res.Verdict, res.Detail = classifyBucketResponse(status, body)
		out = append(out, res)
	}
	return out
}

// httpGetBounded performs one non-redirecting GET and returns status + a capped body.
func httpGetBounded(ctx context.Context, client *http.Client, url string, max int64) (int, string, error) {
	ctx, cancel := context.WithTimeout(ctx, bucketProbeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, "", fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("User-Agent", cloudReconUserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close() //nolint:errcheck // read-only body
	body, err := io.ReadAll(io.LimitReader(resp.Body, max))
	if err != nil {
		return resp.StatusCode, "", err
	}
	return resp.StatusCode, string(body), nil
}

// bucketExposureProbeTool probes derived bucket names on the fixed provider URLs.
func bucketExposureProbeTool() actool.CoreTool {
	return roTool("bucket_exposure_probe",
		"Checks whether public object-storage buckets exist for an asset, using a plain HTTPS probe against the fixed AWS S3 and Google Cloud Storage endpoints (the bucket-exposure-probe recipe runs cloud_enum instead when it is installed). Bucket names are derived locally from the host; the tool never requests a name discovered in a target response and never follows redirects. Classifies each candidate as public-list, public, private, not-found or error.",
		objSchema(map[string]any{
			"host":  strParam("Hostname to derive bucket-name candidates from"),
			"names": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional explicit bucket names (max 6); overrides host derivation"},
		}, "host"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				Host  string   `json:"host"`
				Names []string `json:"names"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			names := args.Names
			if len(names) == 0 {
				names = bucketCandidateNames(args.Host, bucketCandidateMax)
			}
			if len(names) > bucketCandidateMax {
				names = names[:bucketCandidateMax]
			}
			results := make([]bucketProbeResult, 0, len(names)*2)
			for _, name := range names {
				safe := sanitizeBucketName(name)
				if safe == "" {
					results = append(results, bucketProbeResult{Bucket: name, Verdict: "error", Detail: "invalid bucket name"})
					continue
				}
				results = append(results, probeBucket(ctx, bucketProbeHTTPClient, bucketProbeDefaults, safe)...)
			}
			sort.SliceStable(results, func(i, j int) bool {
				if results[i].Verdict != results[j].Verdict {
					return results[i].Verdict < results[j].Verdict
				}
				if results[i].Bucket != results[j].Bucket {
					return results[i].Bucket < results[j].Bucket
				}
				return results[i].Provider < results[j].Provider
			})
			return jsonResult(map[string]any{"host": normalizeDNSHost(args.Host), "probes": results})
		})
}
