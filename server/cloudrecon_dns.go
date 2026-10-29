package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strings"

	actool "forge/internal/norma/tool"
)

// cloudDNSSignal is one cloud-hosting convention found in a DNS name.
//
// Kind values:
//
//	aws-s3-bucket          <bucket>.s3[.dualstack]<.region>?.amazonaws.com
//	aws-s3-website         <bucket>.s3-website[-<region>].amazonaws.com
//	gcp-gcs-endpoint       storage.googleapis.com (bucket in the request path)
//	gcp-gcs-virtual-host   <bucket>.storage.googleapis.com
//	gcp-gcs-cname          c.storage.googleapis.com (a CNAME target)
//	azure-blob             <account>.blob.core.windows.net
type cloudDNSSignal struct {
	Provider string `json:"provider"`
	Kind     string `json:"kind"`
	Bucket   string `json:"bucket,omitempty"`
	Host     string `json:"host"`
}

// awsRegionLabel matches an AWS region segment (us-east-1, us-gov-west-1,
// cn-north-1, us-iso-east-1). Requiring this shape is what keeps a lookalike
// such as "nots3.amazonaws.com.evil.test" from matching: the tail must anchor.
var awsRegionLabel = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]+$`)

// detectCloudDNS classifies host (or a CNAME target) as a cloud storage
// convention. The match is suffix-anchored on normalised labels, so a name that
// merely contains a provider string is not flagged.
func detectCloudDNS(raw string) (cloudDNSSignal, bool) {
	host := normalizeDNSHost(raw)
	if host == "" {
		return cloudDNSSignal{}, false
	}
	if account, ok := stripDNSLabel(host, ".blob.core.windows.net"); ok && !strings.Contains(account, ".") {
		return cloudDNSSignal{Provider: "azure", Kind: "azure-blob", Bucket: account, Host: host}, true
	}
	switch host {
	case "storage.googleapis.com":
		return cloudDNSSignal{Provider: "gcp", Kind: "gcp-gcs-endpoint", Host: host}, true
	case "c.storage.googleapis.com":
		return cloudDNSSignal{Provider: "gcp", Kind: "gcp-gcs-cname", Host: host}, true
	}
	if bucket, ok := stripDNSLabel(host, ".storage.googleapis.com"); ok {
		return cloudDNSSignal{Provider: "gcp", Kind: "gcp-gcs-virtual-host", Bucket: bucket, Host: host}, true
	}
	if bucket, ok, website := s3BucketFromHost(host); ok {
		kind := "aws-s3-bucket"
		if website {
			kind = "aws-s3-website"
		}
		return cloudDNSSignal{Provider: "aws", Kind: kind, Bucket: bucket, Host: host}, true
	}
	return cloudDNSSignal{}, false
}

// normalizeDNSHost turns a hostname, URL or host:port into a bare lowercase host
// with a trailing dot removed. It never resolves anything.
func normalizeDNSHost(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	return strings.TrimSuffix(strings.TrimSpace(s), ".")
}

// stripDNSLabel returns the non-empty label block in front of suffix.
func stripDNSLabel(host, suffix string) (string, bool) {
	if !strings.HasSuffix(host, suffix) {
		return "", false
	}
	label := strings.TrimSuffix(host, suffix)
	if label == "" || strings.HasPrefix(label, ".") || strings.HasSuffix(label, ".") {
		return "", false
	}
	return label, true
}

// s3BucketFromHost parses the S3 bucket-endpoint family. Bucket names may contain
// dots, so everything before the service label is the bucket.
func s3BucketFromHost(host string) (bucket string, ok bool, website bool) {
	labels := strings.Split(host, ".")
	for i := 1; i < len(labels)-2; i++ {
		svc := labels[i]
		if svc != "s3" && svc != "s3-external-1" && !strings.HasPrefix(svc, "s3-website") {
			continue
		}
		tail := labels[i+1:]
		if len(tail) < 2 || tail[len(tail)-2] != "amazonaws" || tail[len(tail)-1] != "com" {
			continue
		}
		mid := tail[:len(tail)-2]
		if !validS3EndpointMiddle(mid) {
			continue
		}
		return strings.Join(labels[:i], "."), true, strings.HasPrefix(svc, "s3-website")
	}
	return "", false, false
}

// validS3EndpointMiddle accepts the middle labels of a bucket endpoint:
// none (global), <region>, or dualstack.<region>. A website label already carries
// its region, so only the global middle is legal for it.
func validS3EndpointMiddle(mid []string) bool {
	switch len(mid) {
	case 0:
		return true
	case 1:
		return awsRegionLabel.MatchString(mid[0])
	case 2:
		return mid[0] == "dualstack" && awsRegionLabel.MatchString(mid[1])
	default:
		return false
	}
}

// cloudDNSConventionTool classifies one DNS name.
func cloudDNSConventionTool() actool.CoreTool {
	return roTool("cloud_dns_convention",
		"Classifies a hostname or CNAME target as a cloud storage convention: AWS S3 bucket/website endpoints, GCS storage endpoints (storage.googleapis.com, virtual-hosted, c.storage.googleapis.com), and Azure blob endpoints. Pure string matching with anchored suffixes; it never resolves or requests the name. Returns matched=false for ordinary hosts and for lookalike names such as nots3.amazonaws.com.evil.test.",
		objSchema(map[string]any{
			"host": strParam("Hostname, URL or CNAME target to classify"),
		}, "host"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				Host string `json:"host"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			sig, ok := detectCloudDNS(args.Host)
			if !ok {
				return jsonResult(map[string]any{
					"matched": false, "host": normalizeDNSHost(args.Host),
				})
			}
			return jsonResult(map[string]any{
				"matched": true, "provider": sig.Provider, "kind": sig.Kind,
				"bucket": sig.Bucket, "host": sig.Host,
			})
		})
}
