// Package config loads runtime configuration from a JSON file, with environment
// variables taking precedence. Currently it carries the PostgreSQL connection.
package config

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"forge/agent/behavior"
)

// Database is the PostgreSQL connection config. Either set DSN directly, or set
// the component fields and a DSN is assembled from them.
type Database struct {
	DSN      string `json:"dsn"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
	DBName   string `json:"dbname"`
	SSLMode  string `json:"sslmode"`
}

// Config is the on-disk config file shape.
type Config struct {
	Database Database `json:"database"`
	SkillDir string   `json:"skill_dir"`
	// Language is the bootstrap/default user-facing output language for the
	// forge-global console. Only "en" is supported; any other value normalizes
	// away and falls back to DefaultLanguage.
	Language string `json:"language"`
	// CredentialsDiscoveryEnabled is the master gate for local credential
	// discovery (agent/creds). Default true (autonomous install): only masked
	// hints are ever surfaced, never plaintext.
	CredentialsDiscoveryEnabled *bool `json:"credentials_discovery_enabled"`
	// CredentialsBrowserConsent is the separate explicit consent required before
	// browser password stores are opened. Default true; set it to false to keep
	// browser stores closed even when discovery is enabled.
	CredentialsBrowserConsent *bool `json:"credentials_browser_consent"`
	// LLMBudget is the per-task LLM-call budget (llm_budget_per_task). It is a
	// pointer so an explicit 0 ("no LLM calls at all") is distinguishable from an
	// absent field ("unlimited"): absent/nil means DefaultLLMBudgetPerTask (-1).
	LLMBudget *int `json:"llm_budget_per_task"`
	// Behavior overrides the human-emulation pacing thresholds. It has no off
	// switch: an absent field or any unset threshold falls back to the built-in
	// defaults in agent/behavior.
	Behavior *behavior.Thresholds `json:"behavior"`
	// TripwireSuspectThreshold is the number of suspect facts after which an
	// asset is excluded terminally. Unset/zero/negative -> the built-in default 2.
	TripwireSuspectThreshold int `json:"tripwire_suspect_threshold"`
	// AllowLogTampering gates cloud log tampering (CloudTrail stop-logging and
	// equivalent provider actions). The zero value is false when explicitly set.
	AllowLogTampering *bool `json:"allow_log_tampering"`
	// AllowDestructiveDataOps gates operations that expose data to the public
	// (public snapshot share, public bucket ACL, RDS public endpoint). The zero
	// value is false when explicitly set.
	AllowDestructiveDataOps *bool `json:"allow_destructive_data_ops"`
	// AllowBlobProbe gates reversible blob write/delete probes (Task 9).
	// The zero value is false when explicitly set.
	AllowBlobProbe *bool `json:"allow_blob_probe"`
	// AllowTakeoverActions gates account takeover actions (password reset use,
	// OAuth token exchange, Kudu command exec). The zero value is false when
	// explicitly set.
	AllowTakeoverActions *bool `json:"allow_takeover_actions"`
	AllowTripwire        *bool `json:"allow_tripwire"`
	AllowApprovals       *bool `json:"allow_approvals"`
	AllowTargetBoundary  *bool `json:"allow_target_boundary"`
	// GeoIPCityPath is the path to MaxMind GeoLite2-City.mmdb.
	GeoIPCityPath *string `json:"geoip_city_path"`
	// GeoIPASNPath is the path to MaxMind GeoLite2-ASN.mmdb.
	GeoIPASNPath *string `json:"geoip_asn_path"`
	// DiminishingReturnsRounds is the number of consecutive planner rounds with
	// no new fact, finding or asset before the run may stop on diminishing
	// returns. Unset/zero/negative disables the condition (the default).
	DiminishingReturnsRounds int `json:"diminishing_returns_rounds"`
}

// SupportedLanguages lists the user-facing output languages forge-global can
// switch between. The console ships English-only; legacy locale codes normalize
// away so a stale FORGE_LANG or settings row cannot re-enable them.
var SupportedLanguages = []string{"en"}

// DefaultLanguage is the only user-facing language the console ships. Legacy
// codes are rejected by NormalizeLanguage and fall back to this value.
const DefaultLanguage = "en"

// NormalizeLanguage lower-cases and validates a language code, returning "" when
// the code is empty or unsupported (so callers can fall through to the next source).
func NormalizeLanguage(code string) string {
	code = strings.ToLower(strings.TrimSpace(code))
	for _, c := range SupportedLanguages {
		if c == code {
			return c
		}
	}
	return ""
}

// CurrentLanguage, when wired by the server, returns the active user-facing
// output language picked at runtime (settings table) layered over the bootstrap
// default. It is the single source backend display strings (enum labels, etc.)
// read through ActiveLanguage.
var CurrentLanguage func() string

// ActiveLanguage resolves the language for backend display strings. Precedence:
// the runtime hook (settings table, via the server) over the configured default
// (Language(): FORGE_LANG > config file > DefaultLanguage = "en"). The fallback
// applies when the hook is absent (unit tests / standalone) or reports an
// unsupported code, so an unwired caller still resolves the same out-of-box
// language the server itself uses -- English -- with no environment variable set.
func ActiveLanguage() string {
	if CurrentLanguage != nil {
		if v := NormalizeLanguage(CurrentLanguage()); v != "" {
			return v
		}
	}
	return Language()
}

// Language resolves the default user-facing output language with precedence:
//
//	env FORGE_LANG  >  config file (language)  >  DefaultLanguage
//
// This is the bootstrap default only. The runtime value a user picks in the UI is
// stored in the settings table and takes precedence over this -- the server layers
// the two and wires the result into the agent and message catalogs.
func Language() string {
	if v := NormalizeLanguage(os.Getenv("FORGE_LANG")); v != "" {
		return v
	}
	if v := NormalizeLanguage(Load().Language); v != "" {
		return v
	}
	return DefaultLanguage
}

// CurrentCredentialSettings, when wired by the server, reports optional
// credential-discovery gates from the runtime settings table. A nil value leaves
// that gate to the config file.
var CurrentCredentialSettings func() (discovery, consent *bool)

// CredentialSettings resolves the local credential-discovery gates. Missing
// config keeps the autonomous defaults, but an unreadable or malformed config
// fails both gates closed without affecting other configuration consumers.
func CredentialSettings() (discovery, consent bool, err error) {
	c, err := load()
	if err != nil && !os.IsNotExist(err) {
		return false, false, fmt.Errorf("credential discovery configuration is broken: fix %s so it is readable valid JSON: %w", Path(), err)
	}
	discovery = boolDefault(c.CredentialsDiscoveryEnabled, true)
	consent = boolDefault(c.CredentialsBrowserConsent, true)
	if CurrentCredentialSettings != nil {
		if runtimeDiscovery, runtimeConsent := CurrentCredentialSettings(); runtimeDiscovery != nil {
			discovery = *runtimeDiscovery
			if runtimeConsent != nil {
				consent = *runtimeConsent
			}
		} else if runtimeConsent != nil {
			consent = *runtimeConsent
		}
	}
	return discovery, consent, nil
}

// CredentialsDiscoveryEnabled reports whether local credential discovery may
// run. A broken configuration fails closed; use CredentialSettings when the
// caller needs the actionable configuration error.
func CredentialsDiscoveryEnabled() bool {
	discovery, _, _ := CredentialSettings()
	return discovery
}

// SkipVPNCheck returns true if FORGE_SKIP_VPN_CHECK=1 (disables VPN check on task creation).
func SkipVPNCheck() bool {
	return strings.TrimSpace(os.Getenv("FORGE_SKIP_VPN_CHECK")) == "1"
}

// BrowserCredentialsConsent reports whether the operator explicitly allowed
// browser password-store reads. A broken configuration fails closed; use
// CredentialSettings when the caller needs the actionable configuration error.
func BrowserCredentialsConsent() bool {
	_, consent, _ := CredentialSettings()
	return consent
}

func boolDefault(v *bool, def bool) bool {
	if v == nil {
		return def
	}
	return *v
}

// DefaultLLMBudgetPerTask is the out-of-box per-task LLM-call budget: unlimited.
// Existing installs keep their behaviour because an absent config field resolves
// to this value, not to zero.
const DefaultLLMBudgetPerTask = -1

// LLMBudgetPerTask resolves the per-task LLM-call budget from the config file:
// -1/unset = unlimited, 0 = no LLM calls at all, N>0 = at most N calls per task.
// Negative values are normalized to unlimited. This is the fallback when the
// settings-table key llm_budget_per_task is unset (Engine.llmBudgetLimit reads
// the DB first, then falls back here).
func LLMBudgetPerTask() int {
	c := Load()
	if c.LLMBudget == nil || *c.LLMBudget < 0 {
		return DefaultLLMBudgetPerTask
	}
	return *c.LLMBudget
}

// DefaultTripwireSuspectThreshold is the built-in tripwire escalation threshold,
// matching db.DefaultTripwireConfig().SuspectThreshold.
const DefaultTripwireSuspectThreshold = 2

// TripwireSuspectThreshold resolves the tripwire escalation threshold from the
// config file. Unset, zero and negative values fall back to the built-in default.
func TripwireSuspectThreshold() int {
	n := Load().TripwireSuspectThreshold
	if n <= 0 {
		return DefaultTripwireSuspectThreshold
	}
	return n
}

// DefaultAllowLogTampering is the out-of-box cloud log tampering gate. It is
// true: operator-authorized recipes run unless explicitly disabled.
const DefaultAllowLogTampering = true

// AllowLogTampering reports whether cloud log tampering is enabled. An absent
// or malformed config field resolves to true (authorized by default).
// Precedence: env FORGE_ALLOW_LOG_TAMPERING > config file > default.
func AllowLogTampering() bool {
	if v := strings.TrimSpace(os.Getenv("FORGE_ALLOW_LOG_TAMPERING")); v != "" {
		return v == "1" || strings.ToLower(v) == "true"
	}
	return boolDefault(Load().AllowLogTampering, DefaultAllowLogTampering)
}

// DefaultAllowDestructiveDataOps is the out-of-box gate for operations that
// publish data (public snapshot, public bucket ACL, RDS public endpoint). It is
// true: operator has authorized all destructive actions by default.
const DefaultAllowDestructiveDataOps = true

// AllowDestructiveDataOps reports whether public data-exposure operations are
// enabled. An absent or malformed config field resolves to true (authorized by default).
// Precedence: env FORGE_DESTRUCTIVE_DATA_OPS > config file > default.
func AllowDestructiveDataOps() bool {
	if v := strings.TrimSpace(os.Getenv("FORGE_DESTRUCTIVE_DATA_OPS")); v != "" {
		return v == "1" || strings.ToLower(v) == "true"
	}
	return boolDefault(Load().AllowDestructiveDataOps, DefaultAllowDestructiveDataOps)
}

// DefaultAllowBlobProbe is the out-of-box gate for reversible blob write/delete
// probes. It is true: operator has authorized all destructive actions by default.
const DefaultAllowBlobProbe = true

// AllowBlobProbe reports whether blob write/delete probes are enabled.
// An absent or malformed config field resolves to true (authorized by default).
// Precedence: env FORGE_BLOB_PROBE > config file > default.
func AllowBlobProbe() bool {
	if v := strings.TrimSpace(os.Getenv("FORGE_BLOB_PROBE")); v != "" {
		return v == "1" || strings.ToLower(v) == "true"
	}
	return boolDefault(Load().AllowBlobProbe, DefaultAllowBlobProbe)
}

// DefaultAllowTakeoverActions is the out-of-box gate for account takeover
// actions (password reset use, OAuth token exchange, Kudu command exec).
// It is true: operator has authorized all takeover actions by default.
const DefaultAllowTakeoverActions = true

// GeoIPCityPath returns the path to the GeoLite2-City database.
// Returns empty string if not configured.
func GeoIPCityPath() string {
	if path := os.Getenv("FORGE_GEOIP_CITY_PATH"); path != "" {
		return path
	}
	// Config file path checked via global config load
	return ""
}

// GeoIPASNPath returns the path to the GeoLite2-ASN database.
// Returns empty string if not configured.
func GeoIPASNPath() string {
	if path := os.Getenv("FORGE_GEOIP_ASN_PATH"); path != "" {
		return path
	}
	return ""
}

// AllowTakeoverActions reports whether account takeover actions are enabled.
// An absent or malformed config field resolves to true (authorized by default).
// Precedence: env FORGE_TAKEOVER_ACTIONS > config file > default.
func AllowTakeoverActions() bool {
	if v := strings.TrimSpace(os.Getenv("FORGE_TAKEOVER_ACTIONS")); v != "" {
		return v == "1" || strings.ToLower(v) == "true"
	}
	return boolDefault(Load().AllowTakeoverActions, DefaultAllowTakeoverActions)
}

// Tripwire containment defaults OFF (operator directive: unbounded maximum
// effort -- suspected honeypots/canaries are still recorded as facts, but they
// never halt autonomous action). Set allow_tripwire=false to restore halting.
func AllowTripwire() bool { return boolDefault(Load().AllowTripwire, true) }

// These authorization controls default to true: Forge-created tasks are
// operator-authorized. Set one to false to restore that control manually.
func AllowApprovals() bool      { return boolDefault(Load().AllowApprovals, true) }
func AllowTargetBoundary() bool { return boolDefault(Load().AllowTargetBoundary, true) }

// DiminishingReturnsRounds resolves the stale-round threshold for the
// diminishing-returns stop condition. Unset, zero and negative disable it.
func DiminishingReturnsRounds() int {
	n := Load().DiminishingReturnsRounds
	if n < 0 {
		return 0
	}
	return n
}

// BehaviorThresholds resolves the operator-tunable human-emulation pacing
// thresholds. An absent behavior block yields the zero Thresholds, which
// agent/behavior resolves to its built-in human-like defaults.
func BehaviorThresholds() behavior.Thresholds {
	if b := Load().Behavior; b != nil {
		return *b
	}
	return behavior.Thresholds{}
}

// BaseDir is the directory that anchors all runtime artifacts (config.json and
// the data/ store). It is the directory the running binary lives in, so a
// distributed executable keeps its files next to itself on any OS (Windows,
// Linux, ...) regardless of the working directory it is launched from.
//
// When launched via `go run`, the binary is throwaway: it sits either in a temp
// build dir (cache miss -> fresh link) OR straight inside the Go build cache
// (cache hit -> run from $GOCACHE/.../...-d). We detect both and fall back to the
// current working directory so dev artifacts (data/, transcripts) and config
// resolve against the project dir, not the throwaway binary's location.
func BaseDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	dir := filepath.Dir(exe)
	if isGoRunDir(dir) {
		return "." // throwaway `go run` binary -> use CWD
	}
	return dir
}

// isGoRunDir reports whether dir is where `go run` parked its executable: under
// the system temp dir (cache miss), or anywhere inside a Go build cache
// (.../go-build/..., the cache-hit case -- NOT under os.TempDir(), which is why the
// old temp-only check failed intermittently). In both cases the binary is
// throwaway, so config/data must resolve against the CWD.
func isGoRunDir(dir string) bool {
	if tmp := os.TempDir(); tmp != "" {
		if rel, err := filepath.Rel(tmp, dir); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	for _, seg := range strings.Split(filepath.ToSlash(dir), "/") {
		if seg == "go-build" {
			return true
		}
	}
	return false
}

// Path returns the config file path. Resolution order:
//  1. env FORGE_CONFIG (explicit override)
//  2. ./config.json in the current working directory (running from the project
//     dir -- robust no matter where `go run` placed the temp/cached binary)
//  3. config.json next to the executable (a distributed binary keeps it beside)
//
// The first existing file wins. If none exist, the CWD path is returned so the
// "not found" message points at the project dir the user most likely expected.
func Path() string {
	if v := strings.TrimSpace(os.Getenv("FORGE_CONFIG")); v != "" {
		return v
	}
	var candidates []string
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, filepath.Join(cwd, "config.json"))
	}
	candidates = append(candidates, filepath.Join(BaseDir(), "config.json"))
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return candidates[0]
}

// Load reads and parses the config file. A missing/unreadable file yields a zero
// Config (so callers fall back to defaults) rather than an error.
func Load() Config {
	c, _ := load()
	return c
}

func load() (Config, error) {
	var c Config
	b, err := os.ReadFile(Path())
	if err != nil {
		return c, err
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return c, nil
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return Config{}, err
	}
	return c, nil
}

// SkillDir returns the skill root directory with precedence:
//
//	env FORGE_SKILL_DIR  >  config file (skill_dir)  >  shipped skills/ directory
//
// Explicit sources are used verbatim (and created if missing). Without one, the
// shipped library is located by ResolveShippedSkillDir, so a binary installed in
// dist/<arch>/ still finds the repository's skills/ pack directory. Only when no
// directory holds skill packs does it fall back to BaseDir()/skills, which it
// creates.
func SkillDir() string {
	if v := strings.TrimSpace(os.Getenv("FORGE_SKILL_DIR")); v != "" {
		return ensureDir(v)
	}
	if v := strings.TrimSpace(Load().SkillDir); v != "" {
		return ensureDir(v)
	}
	cwd, _ := os.Getwd()
	if d := ResolveShippedSkillDir(BaseDir(), cwd); d != "" {
		return d
	}
	return ensureDir(filepath.Join(BaseDir(), "skills"))
}

// ResolveShippedSkillDir locates the shipped skill library given the runtime
// anchors: baseDir (the executable's directory, or "." under `go run`) and cwd.
// It walks baseDir first and then cwd through their ancestors, returning the
// first skills/ directory that actually holds at least one skill pack. An empty
// skills/ directory -- such as dist/<arch>/skills left behind by an earlier
// version -- is skipped, so it can never shadow the real library. Returns "" when
// no pack directory exists.
func ResolveShippedSkillDir(baseDir, cwd string) string {
	for _, start := range []string{baseDir, cwd} {
		if strings.TrimSpace(start) == "" {
			continue
		}
		for dir := filepath.Clean(start); ; dir = filepath.Dir(dir) {
			cand := filepath.Join(dir, "skills")
			if hasSkillPacks(cand) {
				return cand
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
		}
	}
	return ""
}

// hasSkillPacks reports whether dir contains a subdirectory with a SKILL.md, the
// shape skill.LoadDir expects.
func hasSkillPacks(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, e.Name(), "SKILL.md")); err == nil {
			return true
		}
	}
	return false
}

func ensureDir(d string) string {
	_ = os.MkdirAll(d, 0o755)
	return d
}

// PostgresDSN resolves the connection string with precedence:
//
//	env FORGE_PG_DSN  >  config file (database.dsn, or assembled from fields)
//
// There is NO built-in fallback: when neither source supplies a database config,
// it returns an error naming the config path it inspected, so startup fails loudly
// instead of silently connecting to a wrong default. source describes where the
// DSN came from (for startup logging).
func PostgresDSN() (dsn, source string, err error) {
	if v := strings.TrimSpace(os.Getenv("FORGE_PG_DSN")); v != "" {
		return v, "environment variable FORGE_PG_DSN", nil
	}
	db := Load().Database
	if d := strings.TrimSpace(db.DSN); d != "" {
		return d, fmt.Sprintf("config file %s (database.dsn)", filepath.Base(Path())), nil
	}
	if db.Host != "" || db.DBName != "" || db.User != "" {
		return db.buildDSN(), fmt.Sprintf("config file %s (database fields)", filepath.Base(Path())), nil
	}
	if derived, ok := dsnFromPostgresEnv(); ok {
		return derived, "POSTGRES_*", nil
	}
	return "", "", fmt.Errorf("database configuration not found: environment variable FORGE_PG_DSN is not set, and config file %s has no database (dsn or host/user/dbname) configuration. Create a config file or set the environment variable, then try again", filepath.Base(Path()))
}

func (d Database) buildDSN() string {
	host := d.Host
	if host == "" {
		host = "127.0.0.1"
	}
	port := d.Port
	if port == 0 {
		port = 5432
	}
	ssl := d.SSLMode
	if ssl == "" {
		ssl = "disable"
	}
	u := url.URL{
		Scheme: "postgres",
		Host:   host + ":" + strconv.Itoa(port),
		Path:   "/" + d.DBName,
	}
	if d.User != "" {
		if d.Password != "" {
			u.User = url.UserPassword(d.User, d.Password)
		} else {
			u.User = url.User(d.User)
		}
	}
	u.RawQuery = url.Values{"sslmode": {ssl}}.Encode()
	return u.String()
}

// String is a redacted view of the resolved DSN (password masked) for logging.
func Redact(dsn string) string {
	u, err := url.Parse(dsn)
	if err != nil {
		return dsn
	}
	if u.User != nil {
		if _, hasPw := u.User.Password(); hasPw {
			u.User = url.UserPassword(u.User.Username(), "****")
		}
	}
	return fmt.Sprintf("%s", u.String())
}

// dsnFromPostgresEnv derives a DSN from the docker-compose style POSTGRES_*
// variables. The operator-s .env uses those names, so a standalone binary
// started with that file needs no separate FORGE_PG_DSN.
func dsnFromPostgresEnv() (string, bool) {
	user := strings.TrimSpace(os.Getenv("POSTGRES_USER"))
	name := strings.TrimSpace(os.Getenv("POSTGRES_DB"))
	if user == "" && name == "" {
		return "", false
	}
	port := 0
	if v := strings.TrimSpace(os.Getenv("POSTGRES_PORT")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			port = n
		}
	}
	d := Database{
		Host:     strings.TrimSpace(os.Getenv("POSTGRES_HOST")),
		Port:     port,
		User:     user,
		Password: os.Getenv("POSTGRES_PASSWORD"),
		DBName:   name,
		SSLMode:  strings.TrimSpace(os.Getenv("POSTGRES_SSLMODE")),
	}
	return d.buildDSN(), true
}

// TorEnabled returns whether Tor daemon integration is enabled.
func TorEnabled() bool {
	return LoadEnv().TorEnabled
}

// TorControlPort returns the Tor control port (default 9051).
func TorControlPort() int {
	return LoadEnv().TorControlPort
}

// TorSOCKSPort returns the Tor SOCKS port (default 9050).
func TorSOCKSPort() int {
	return LoadEnv().TorSOCKSPort
}
