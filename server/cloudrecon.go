package server

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"forge/config"
	actool "forge/internal/norma/tool"
)

// cloudrecon: passive, deterministic cloud-discovery helpers.
//
// Four capabilities share this package:
//
//   - cloud_range_map  -- map an IP to the published AWS/GCP/Azure prefix that
//     owns it, from a local cache of the provider datasets.
//   - cloud_dns_convention -- recognise cloud storage hosting from a hostname or
//     a CNAME target (`<bucket>.s3.amazonaws.com`, `storage.googleapis.com`,
//     `<account>.blob.core.windows.net`, `c.storage.googleapis.com`).
//   - bucket_exposure_probe -- public bucket checks for names derived from an
//     asset, using plain HTTPS when cloud_enum is absent.
//   - code_leak_search -- GitHub code search for leaked state/env/key files,
//     skipped cleanly when FORGE_GITHUB_TOKEN is not set.
//
// Every outbound request is fixed-endpoint, timeout-bounded and size-capped, and
// nothing here resolves or follows a URL discovered on a target: bucket names are
// derived locally and always probed on the provider's own endpoint.

const (
	// cloudRangeDirEnv overrides the provider-dataset cache directory.
	cloudRangeDirEnv = "FORGE_CLOUD_RANGE_DIR"
	// githubTokenEnv carries the operator's GitHub token for code_leak_search.
	githubTokenEnv = "FORGE_GITHUB_TOKEN"
	// cloudReconTimeout bounds one outbound request in this package.
	cloudReconTimeout = 20 * time.Second
	// cloudReconUserAgent is a browser-grade UA for these fixed public endpoints;
	// a tool-default user agent is a known bot signature (OPSEC doctrine H2).
	cloudReconUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)

// cloudRangeDir is where the provider datasets are cached: aws.json, gcp.json,
// azure.json.
func cloudRangeDir() string {
	if d := strings.TrimSpace(os.Getenv(cloudRangeDirEnv)); d != "" {
		return d
	}
	return filepath.Join(config.BaseDir(), "data", "cloud-ranges")
}

// cloudReconHTTPClient is the shared client for the fixed provider endpoints.
// Tests swap it. Redirects are refused so a moved upstream is reported, not
// followed to a host this package never chose.
var cloudReconHTTPClient = &http.Client{
	Timeout: cloudReconTimeout,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// cloudReconTools is the host-tool family for the four cloud-discovery helpers.
func cloudReconTools() []actool.CoreTool {
	return []actool.CoreTool{
		cloudRangeMapTool(),
		cloudDNSConventionTool(),
		bucketExposureProbeTool(),
		codeLeakSearchTool(),
	}
}
