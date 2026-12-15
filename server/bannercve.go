package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"forge/internal/norma/permission"
	actool "forge/internal/norma/tool"
	"forge/server/banner"
)

// banner_cve turns a service banner into deterministic exploitation candidates:
// parse product/version, ask the local reference corpus for CVE/exploit
// knowledge, and emit a bounded list of nuclei template IDs. It never calls an
// LLM and never touches the network: the corpus lookup is the same read-only
// corpus_search the worker already uses.
const (
	bannerCorpusK      = 8
	bannerMaxReadBytes = 1 << 20
)

// bannerCorpusSearch is a seam so tests can prove the query shape and the
// degradation path without a corpus index.
var bannerCorpusSearch = corpusSearch

func bannerCandidates(p banner.ParsedBanner, k int) ([]string, string, bool) {
	return banner.Candidates(p, clampCorpusK(k))
}

func init() {
	banner.Search = func(q string, kk int) ([]banner.Hit, error) {
		resp, err := bannerCorpusSearch(q, kk)
		if err != nil {
			return nil, err
		}
		hits := make([]banner.Hit, len(resp.Results))
		for i, r := range resp.Results {
			hits[i] = banner.Hit{Snippet: r.Snippet, Source: r.Source, Section: r.Section}
		}
		return hits, nil
	}
}

type bannerCVEResult struct {
	Banner          banner.ParsedBanner `json:"banner"`
	BannerBytes     int                 `json:"banner_bytes"`
	CorpusQuery     string              `json:"corpus_query,omitempty"`
	CorpusAvailable bool                `json:"corpus_available"`
	Candidates      []string            `json:"candidates"`
	CandidatesFile  string              `json:"candidates_file,omitempty"`
}

// resolveToolPath confines a tool-supplied relative path to the agent's working
// directory so a model can never write or read outside it.
func resolveToolPath(tc *actool.ToolContext, p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", nil
	}
	if filepath.IsAbs(p) || !filepath.IsLocal(filepath.Clean(p)) {
		return "", fmt.Errorf("path must stay inside the task working directory")
	}
	base := ""
	if tc != nil {
		base = tc.WorkingDir
	}
	return filepath.Join(base, filepath.Clean(p)), nil
}

// readBoundedFile reads at most max bytes from path.
func readBoundedFile(path string, max int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read-only handle
	buf := make([]byte, max)
	n, err := f.Read(buf)
	if err != nil && n == 0 {
		if errors.Is(err, io.EOF) {
			return []byte{}, nil
		}
		return nil, err
	}
	return buf[:n], nil
}

// bannerCVETool is the worker-bound host tool. It accepts the banner inline or
// reads the nmap output file a previous recipe step wrote, and can write the
// deterministic candidate set to a file for the nuclei step to consume.
func bannerCVETool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "banner_cve",
		Description: "Parse a service banner (nmap/service version text), look up CVE/exploit knowledge in the local reference corpus, " +
			"and return a bounded list of candidate nuclei CVE template IDs. Deterministic, no LLM, no network. " +
			"Read the banner from `banner` or `banner_file` and optionally write the candidates, one per line, to `candidates_file`.",
		Schema: objSchema(map[string]any{
			"banner":          strParam("Service banner text, for example the nmap service/version line"),
			"banner_file":     strParam("Optional relative path to a file holding the banner/nmap output"),
			"k":               map[string]any{"type": "integer", "minimum": 1, "maximum": corpusKMax, "description": "Corpus hits to read (default 8, max 20)"},
			"candidates_file": strParam("Optional relative path to write the candidate template IDs to"),
		}),
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Banner         string `json:"banner"`
				BannerFile     string `json:"banner_file"`
				K              *int   `json:"k"`
				CandidatesFile string `json:"candidates_file"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("banner_cve: invalid arguments: %v", err)), nil
			}
			raw := a.Banner
			if strings.TrimSpace(raw) == "" && strings.TrimSpace(a.BannerFile) != "" {
				path, err := resolveToolPath(tc, a.BannerFile)
				if err != nil {
					return actool.Errorf(fmt.Sprintf("banner_cve: %v", err)), nil
				}
				body, err := readBoundedFile(path, bannerMaxReadBytes)
				if err != nil {
					return actool.Errorf(fmt.Sprintf("banner_cve: read banner_file: %v", err)), nil
				}
				raw = string(body)
			}
			if strings.TrimSpace(raw) == "" {
				return actool.Errorf("banner_cve: banner or banner_file is required"), nil
			}
			k := bannerCorpusK
			if a.K != nil {
				k = clampCorpusK(*a.K)
			}
			p := banner.ParseServiceBanner(raw)
			candidates, query, available := bannerCandidates(p, k)
			out := bannerCVEResult{
				Banner: p, BannerBytes: len(raw), CorpusQuery: query,
				CorpusAvailable: available, Candidates: candidates,
			}
			if out.Candidates == nil {
				out.Candidates = []string{}
			}
			if strings.TrimSpace(a.CandidatesFile) != "" {
				path, err := resolveToolPath(tc, a.CandidatesFile)
				if err != nil {
					return actool.Errorf(fmt.Sprintf("banner_cve: %v", err)), nil
				}
				body := ""
				if len(candidates) > 0 {
					body = strings.Join(candidates, "\n") + "\n"
				}
				if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
					return actool.Errorf(fmt.Sprintf("banner_cve: write candidates: %v", err)), nil
				}
				out.CandidatesFile = a.CandidatesFile
			}
			return jsonResult(out)
		},
	})
}

// bannerCVEDefaultAgents keeps both banner tools task-bound, exactly like
// corpus_search: only the worker sees them.
var bannerCVEDefaultAgents = []string{"worker"}

func (s *Server) bannerCVETools() []actool.CoreTool {
	return []actool.CoreTool{bannerCVETool(), s.bannerExploitConfirmTool()}
}

// seedBannerCVETools seeds both host tools (first-insert only, exactly like
// seedCorpusSearchTool) so ToolResolve can gate them by per-agent binding.
func (s *Server) seedBannerCVETools() error {
	for _, t := range s.bannerCVETools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal(bannerCVEDefaultAgents)
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
	}
	return nil
}
