package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// CredentialSource is a deployment-owned, read-only provider auth mount. It
// deliberately names no host path and contains no credential material.
type CredentialSource struct {
	ID      string `json:"id"`
	Adapter string `json:"adapter"`
	Path    string `json:"path"`
}

// CredentialManifest is mounted with the deployment. Profiles keep only a
// source ID, never a path or an environment-variable map.
type CredentialManifest struct {
	Sources []CredentialSource `json:"sources"`
}

const defaultCredentialManifest = "/app/config/cli-credential-sources.json"

// NativeCredentialSourceRef keeps host-mode profiles opaque: the CLI reads its
// own normal login store through the inherited, allowlisted environment. Docker
// profiles must use a manifest-backed read-only mount instead.
const NativeCredentialSourceRef = "native-host"

func nativeHostMode() bool {
	_, err := os.Stat("/.dockerenv")
	return os.IsNotExist(err)
}

func NativeHostMode() bool { return nativeHostMode() }

func findCredentialManifest() string {
	if _, err := os.Stat(defaultCredentialManifest); err == nil {
		return defaultCredentialManifest
	}
	dir, err := os.Getwd()
	if err == nil {
		for i := 0; i < 5; i++ {
			candidate := filepath.Join(dir, "config", "cli-credential-sources.json")
			if _, err := os.Stat(candidate); err == nil {
				return candidate
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	return defaultCredentialManifest
}

// LoadCredentialManifest reads the deployment manifest. The optional path is
// intentionally process configuration, not a profile setting.
func LoadCredentialManifest(path string) (CredentialManifest, error) {
	if strings.TrimSpace(path) == "" {
		path = os.Getenv("FORGE_CLI_CREDENTIAL_MANIFEST")
	}
	if strings.TrimSpace(path) == "" {
		path = findCredentialManifest()
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return CredentialManifest{}, fmt.Errorf("read credential-source manifest: %w", err)
	}
	var m CredentialManifest
	if err := json.Unmarshal(b, &m); err != nil {
		return CredentialManifest{}, fmt.Errorf("parse credential-source manifest: %w", err)
	}
	seen := map[string]bool{}
	for _, s := range m.Sources {
		if err := validateCredentialSource(s); err != nil {
			return CredentialManifest{}, err
		}
		if seen[s.ID] {
			return CredentialManifest{}, fmt.Errorf("credential-source manifest has duplicate id %q", s.ID)
		}
		seen[s.ID] = true
	}
	return m, nil
}

// SourceForAdapter finds the first manifest source configured for this adapter.
func (m CredentialManifest) SourceForAdapter(adapter string) (CredentialSource, bool) {
	adapter = strings.ToLower(strings.TrimSpace(adapter))
	for _, s := range m.Sources {
		if strings.ToLower(strings.TrimSpace(s.Adapter)) == adapter {
			return s, true
		}
	}
	return CredentialSource{}, false
}

// SourceByID finds one manifest source by its id.
func (m CredentialManifest) SourceByID(id string) (CredentialSource, bool) {
	id = strings.TrimSpace(id)
	for _, s := range m.Sources {
		if s.ID == id {
			return s, true
		}
	}
	return CredentialSource{}, false
}

func validateCredentialSource(s CredentialSource) error {
	s.ID, s.Adapter, s.Path = strings.TrimSpace(s.ID), strings.TrimSpace(s.Adapter), strings.TrimSpace(s.Path)
	if s.ID == "" || s.Adapter == "" || s.Path == "" {
		return fmt.Errorf("credential-source manifest entries need id, adapter and path")
	}
	if !filepath.IsAbs(s.Path) || filepath.Clean(s.Path) != s.Path {
		return fmt.Errorf("credential source %q has an invalid container path", s.ID)
	}
	if _, ok := credentialEnv(s.Adapter, s.Path); !ok {
		return fmt.Errorf("credential source %q has unsupported adapter %q", s.ID, s.Adapter)
	}
	return nil
}

// ResolveCredentialSource validates an adapter/source binding and returns only
// the fixed, adapter-owned environment. It never reads the auth file.
func (m CredentialManifest) ResolveCredentialSource(id, adapter string) (CredentialSource, []string, error) {
	id, adapter = strings.TrimSpace(id), strings.TrimSpace(adapter)
	if brokerSocketFor(adapter) != "" {
		// Brokered adapters authenticate host-side; no credential file is
		// mounted in the container, so no source binding is required.
		return CredentialSource{ID: id, Adapter: adapter}, nil, nil
	}
	if id == NativeCredentialSourceRef {
		if !nativeHostMode() {
			return CredentialSource{}, nil, fmt.Errorf("native credential source is unavailable in Docker")
		}
		if _, ok := credentialEnv(adapter, testHostFallbackPath(adapter)); !ok {
			return CredentialSource{}, nil, fmt.Errorf("native credential source has unsupported adapter %q", adapter)
		}
		return CredentialSource{ID: NativeCredentialSourceRef, Adapter: adapter}, nil, nil
	}
	if id == "" || id == "unbound" {
		return CredentialSource{}, nil, fmt.Errorf("credential source is unbound")
	}
	for _, s := range m.Sources {
		if s.ID != id {
			continue
		}
		if s.Adapter != adapter {
			return CredentialSource{}, nil, fmt.Errorf("credential source %q is for %s, not %s", id, s.Adapter, adapter)
		}
		targetPath := s.Path
		if isTestWithoutContainerMounts() && !pathExists(targetPath) {
			if hp := testHostFallbackPath(adapter); hp != "" && pathExists(hp) {
				targetPath = hp
			}
		}
		env, ok := credentialEnv(adapter, targetPath)
		if !ok {
			return CredentialSource{}, nil, fmt.Errorf("credential source %q has invalid mount path", id)
		}
		if err := verifyReadOnlyMount(s.Path); err != nil {
			return CredentialSource{}, nil, fmt.Errorf("credential source %q: %w", id, err)
		}
		return s, env, nil
	}
	return CredentialSource{}, nil, fmt.Errorf("credential source %q is not in the deployment manifest", id)
}

func testHostFallbackPath(adapter string) string {
	home, _ := os.UserHomeDir()
	if home == "" {
		home = os.Getenv("HOME")
	}
	if home == "" {
		home = "/home/bryan"
	}
	switch adapter {
	case "codex":
		return filepath.Join(home, ".codex", "auth.json")
	case "claude":
		return filepath.Join(home, ".claude.json")
	case "opencode":
		return filepath.Join(home, ".local", "share", "opencode", "auth.json")
	case "agy":
		return filepath.Join(home, ".gemini", "antigravity-cli", "settings.json")
	case "copilot":
		return filepath.Join(home, ".config", "gh", "hosts.yml")
	case "kiro-cli":
		return filepath.Join(home, ".local", "share", "kiro-cli", "data.sqlite3")
	case "gemini":
		return filepath.Join(home, ".gemini", "oauth_creds.json")
	case "pi":
		return filepath.Join(home, ".pi", "agent")
	}
	return ""
}

// credentialEnv has no caller-controlled keys or values. The source paths are
// exact provider-owned locations mounted by Compose.
func credentialEnv(adapter, path string) ([]string, bool) {
	dir := filepath.Dir(path)
	switch adapter {
	case "codex":
		return []string{"CODEX_HOME=" + dir}, filepath.Base(path) == "auth.json"
	case "claude":
		return []string{"HOME=" + dir}, filepath.Base(path) == ".claude.json"
	case "agy":
		root, ok := sourceHomeRoot(path, "/.gemini/antigravity-cli/")
		return []string{"HOME=" + root}, ok && filepath.Base(path) == "settings.json"
	case "gemini":
		root, ok := sourceHomeRoot(path, "/.gemini/")
		return []string{"HOME=" + root}, ok && filepath.Base(path) == "oauth_creds.json"
	case "pi":
		root, ok := sourceHomeRoot(path, "/.pi/")
		return []string{"HOME=" + root}, ok && filepath.Base(path) == "agent"
	case "kiro-cli":
		root, ok := sourceHomeRoot(path, "/.local/share/kiro-cli/")
		return []string{"HOME=" + root}, ok && filepath.Base(path) == "data.sqlite3"
	case "opencode":
		return []string{"XDG_DATA_HOME=" + filepath.Dir(dir)}, filepath.Base(path) == "auth.json"
	case "copilot":
		return []string{"XDG_CONFIG_HOME=" + filepath.Dir(dir)}, filepath.Base(path) == "hosts.yml"
	default:
		return nil, false
	}
}

func sourceHomeRoot(path, marker string) (string, bool) {
	if i := strings.Index(path, marker); i > 0 {
		return path[:i], true
	}
	return "", false
}
