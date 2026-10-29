package server

import (
	"context"
	"encoding/json"
	"testing"
)

func TestDetectCloudDNSCases(t *testing.T) {
	cases := []struct {
		name     string
		input    string
		want     bool
		provider string
		kind     string
		bucket   string
	}{
		{"s3 global bucket", "acme-assets.s3.amazonaws.com", true, "aws", "aws-s3-bucket", "acme-assets"},
		{"s3 dotted bucket", "my.bucket.s3.amazonaws.com", true, "aws", "aws-s3-bucket", "my.bucket"},
		{"s3 regional bucket", "acme-assets.s3.us-east-1.amazonaws.com", true, "aws", "aws-s3-bucket", "acme-assets"},
		{"s3 dualstack bucket", "acme-assets.s3.dualstack.eu-west-1.amazonaws.com", true, "aws", "aws-s3-bucket", "acme-assets"},
		{"s3 website dashed", "acme-assets.s3-website-us-east-1.amazonaws.com", true, "aws", "aws-s3-website", "acme-assets"},
		{"s3 website dotted", "acme-assets.s3-website.eu-west-1.amazonaws.com", true, "aws", "aws-s3-website", "acme-assets"},
		{"gcs endpoint", "storage.googleapis.com", true, "gcp", "gcp-gcs-endpoint", ""},
		{"gcs endpoint url", "storage.googleapis.com/acme-bucket", true, "gcp", "gcp-gcs-endpoint", ""},
		{"gcs virtual host", "https://acme-bucket.storage.googleapis.com/", true, "gcp", "gcp-gcs-virtual-host", "acme-bucket"},
		{"gcs cname target", "c.storage.googleapis.com", true, "gcp", "gcp-gcs-cname", ""},
		{"azure blob", "acmestorage.blob.core.windows.net", true, "azure", "azure-blob", "acmestorage"},
		{"azure blob case and dot", "ACMESTORAGE.Blob.Core.Windows.Net.", true, "azure", "azure-blob", "acmestorage"},

		{"ordinary host", "www.example.com", false, "", "", ""},
		{"suffix lookalike", "nots3.amazonaws.com.evil.test", false, "", "", ""},
		{"suffix lookalike prefixed", "evil.s3.amazonaws.com.evil.test", false, "", "", ""},
		{"bare service endpoint", "s3.amazonaws.com", false, "", "", ""},
		{"hyphen lookalike", "evil-amazonaws.com", false, "", "", ""},
		{"azure without account", "blob.core.windows.net", false, "", "", ""},
		{"azure multi-label account", "a.b.blob.core.windows.net", false, "", "", ""},
		{"gcs lookalike", "mystorage.googleapis.com", false, "", "", ""},
		{"gcs suffix lookalike", "evil.storage.googleapis.com.evil.test", false, "", "", ""},
		{"empty", "  ", false, "", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := detectCloudDNS(tc.input)
			if ok != tc.want {
				t.Fatalf("detect(%q) = %+v ok=%v, want match=%v", tc.input, got, ok, tc.want)
			}
			if !tc.want {
				return
			}
			if got.Provider != tc.provider || got.Kind != tc.kind || got.Bucket != tc.bucket {
				t.Errorf("detect(%q) = %+v, want %s/%s/%s", tc.input, got, tc.provider, tc.kind, tc.bucket)
			}
		})
	}
}

func TestCloudDNSConventionTool(t *testing.T) {
	tool := cloudDNSConventionTool()
	call := func(input string) map[string]any {
		t.Helper()
		raw, err := json.Marshal(map[string]string{"host": input})
		if err != nil {
			t.Fatal(err)
		}
		res, err := tool.Call(context.Background(), raw, nil)
		if err != nil {
			t.Fatalf("Call: %v", err)
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
			t.Fatalf("decode %q: %v", res.Flatten(), err)
		}
		return out
	}

	if out := call("acme.s3.amazonaws.com"); out["matched"] != true || out["provider"] != "aws" {
		t.Errorf("match = %v, want aws match", out)
	}
	if out := call("nots3.amazonaws.com.evil.test"); out["matched"] != false {
		t.Errorf("lookalike = %v, want no match", out)
	}
}
