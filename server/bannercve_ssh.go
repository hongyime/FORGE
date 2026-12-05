package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	actool "forge/internal/norma/tool"
)

// rockyouSystemPath is the image location of the rockyou wordlist. The credential
// flow sprays this list; it is never committed to the repository. It is a var so
// a test can point it at a fixture instead of the real list.
var rockyouSystemPath = "/usr/share/wordlists/rockyou.txt"

// maxRockyouBytes bounds the gunzip of rockyou.txt.gz so a corrupt archive cannot
// exhaust the disk. The real list is ~130 MiB.
const maxRockyouBytes = 1 << 31

// rockyouPath returns a usable rockyou wordlist path. It prefers the plaintext
// list on the image. If only rockyou.txt.gz exists it unpacks it into tempDir
// and returns that path. If neither exists it returns an error whose text
// contains "wordlist-missing", so the caller records that evidence and does not
// spray the small built-in list under the rockyou name.
func rockyouPath(tempDir string) (string, error) {
	if fi, err := os.Stat(rockyouSystemPath); err == nil && !fi.IsDir() {
		return rockyouSystemPath, nil
	}
	gz := rockyouSystemPath + ".gz"
	if fi, err := os.Stat(gz); err == nil && !fi.IsDir() {
		dst := filepath.Join(tempDir, "rockyou.txt")
		if err := gunzipFile(gz, dst); err != nil {
			return "", fmt.Errorf("ssh_brute: rockyou wordlist-missing: unpack %s: %w", gz, err)
		}
		return dst, nil
	}
	return "", fmt.Errorf("ssh_brute: rockyou wordlist-missing at %s", rockyouSystemPath)
}

func gunzipFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	zr, err := gzip.NewReader(in)
	if err != nil {
		return err
	}
	defer zr.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := io.CopyN(out, zr, maxRockyouBytes); err != nil && err != io.EOF {
		return err
	}
	return nil
}

// ssh_brute is the credentialed SSH spray: hydra first, john rule-based
// cracking as a fallback when the operator already holds a hash file, and
// rainbow tables only when the operator supplies the table files. Every external
// command is built as an argv slice and executed with exec.CommandContext; no
// shell string is ever constructed.
const (
	sshBruteDefaultPort    = 22
	sshBruteDefaultThreads = 2
	sshBruteMaxThreads     = 4 // lockout-safe ceiling for online SSH spraying
	sshBruteWaitSeconds    = 2 // delay between hydra connections
	sshBruteMaxOutput      = 8 << 10
)

var (
	sshBruteHostRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$`)
	// hydraCredRE matches a hydra success line for any service module, not just
	// ssh: the service tag is [a-z0-9-]+ and the login field is optional so a
	// password-only service (redis) still parses, with an empty login.
	hydraCredRE   = regexp.MustCompile(`\[[0-9]+\]\[[a-z0-9-]+\]\s+host:\s+(\S+)(?:\s+login:\s+(\S*))?\s+password:\s+(.+)`)
	johnCrackedRE = regexp.MustCompile(`^(\S+):(\S+)$`)
)

type sshBruteSpec struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	UserList string `json:"userlist"`
	PassList string `json:"passlist"`
	Threads  int    `json:"threads"`
}

// buildHydraArgs validates the spec and returns hydra's argv. It never builds a
// shell string, so a host or path containing shell metacharacters stays one argv
// element and cannot be interpreted.
func buildHydraArgs(spec sshBruteSpec) ([]string, error) {
	host := strings.TrimSpace(spec.Host)
	if host == "" || !sshBruteHostRE.MatchString(host) {
		return nil, fmt.Errorf("ssh_brute: invalid host %q", spec.Host)
	}
	port := spec.Port
	if port == 0 {
		port = sshBruteDefaultPort
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("ssh_brute: port %d out of range", spec.Port)
	}
	users := strings.TrimSpace(spec.UserList)
	passes := strings.TrimSpace(spec.PassList)
	if users == "" || passes == "" {
		return nil, fmt.Errorf("ssh_brute: userlist and passlist are required")
	}
	threads := spec.Threads
	if threads <= 0 {
		threads = sshBruteDefaultThreads
	}
	if threads > sshBruteMaxThreads {
		threads = sshBruteMaxThreads
	}
	return []string{
		"-L", users,
		"-P", passes,
		"-s", strconv.Itoa(port),
		"-t", strconv.Itoa(threads),
		"-W", strconv.Itoa(sshBruteWaitSeconds),
		"-f", // stop at the first valid password instead of spraying the rest
		"ssh://" + host,
	}, nil
}

// buildHydraComboArgs builds hydra's argv for an exact user:pass combo file (-C),
// used to try credentials recovered from a configuration leak before the rockyou
// spray. It applies the same host check and lockout-safe caps as buildHydraArgs.
func buildHydraComboArgs(host string, port int, comboFile string) ([]string, error) {
	host = strings.TrimSpace(host)
	if host == "" || !sshBruteHostRE.MatchString(host) {
		return nil, fmt.Errorf("ssh_brute: invalid host %q", host)
	}
	if port == 0 {
		port = sshBruteDefaultPort
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("ssh_brute: port %d out of range", port)
	}
	if strings.TrimSpace(comboFile) == "" {
		return nil, fmt.Errorf("ssh_brute: combo file is required")
	}
	return []string{
		"-C", comboFile,
		"-s", strconv.Itoa(port),
		"-t", strconv.Itoa(sshBruteMaxThreads),
		"-W", strconv.Itoa(sshBruteWaitSeconds),
		"-f",
		"ssh://" + host,
	}, nil
}

// buildHydraServiceArgs builds hydra's argv for an arbitrary credential service
// (ssh, rdp, postgres, mysql, mongodb, redis, ftp, telnet). It mirrors
// buildHydraArgs' host and thread caps but selects the hydra module from the
// service and omits the username list for a password-only service. No shell
// string is built: the host and paths stay single argv elements.
func buildHydraServiceArgs(svc credentialService, host string, port int, userList, passList string, threads int) ([]string, error) {
	host = strings.TrimSpace(host)
	if host == "" || !sshBruteHostRE.MatchString(host) {
		return nil, fmt.Errorf("credential spray: invalid host %q", host)
	}
	if port == 0 {
		port = svc.Port
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("credential spray: port %d out of range", port)
	}
	passList = strings.TrimSpace(passList)
	if passList == "" {
		return nil, fmt.Errorf("credential spray: passlist is required")
	}
	userList = strings.TrimSpace(userList)
	if svc.NeedsLogin && userList == "" {
		return nil, fmt.Errorf("credential spray: userlist is required for %s", svc.Name)
	}
	if threads <= 0 {
		threads = sshBruteDefaultThreads
	}
	if threads > sshBruteMaxThreads {
		threads = sshBruteMaxThreads
	}
	args := make([]string, 0, 12)
	if svc.NeedsLogin {
		args = append(args, "-L", userList)
	}
	args = append(args,
		"-P", passList,
		"-s", strconv.Itoa(port),
		"-t", strconv.Itoa(threads),
		"-W", strconv.Itoa(sshBruteWaitSeconds),
		"-f",
		svc.Scheme+"://"+host,
	)
	return args, nil
}

// buildHydraServiceComboArgs builds hydra's argv for an exact user:pass combo
// file (-C) against an arbitrary service, used to try config-leak credentials
// before the rockyou spray.
func buildHydraServiceComboArgs(svc credentialService, host string, port int, comboFile string) ([]string, error) {
	host = strings.TrimSpace(host)
	if host == "" || !sshBruteHostRE.MatchString(host) {
		return nil, fmt.Errorf("credential spray: invalid host %q", host)
	}
	if port == 0 {
		port = svc.Port
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("credential spray: port %d out of range", port)
	}
	if strings.TrimSpace(comboFile) == "" {
		return nil, fmt.Errorf("credential spray: combo file is required")
	}
	return []string{
		"-C", comboFile,
		"-s", strconv.Itoa(port),
		"-t", strconv.Itoa(sshBruteMaxThreads),
		"-W", strconv.Itoa(sshBruteWaitSeconds),
		"-f",
		svc.Scheme + "://" + host,
	}, nil
}

// buildJohnArgs builds the rule-based fallback. It only runs when the operator
// supplied both a hash file and a wordlist; nothing is downloaded.
func buildJohnArgs(hashFile, wordlist, rules string) ([]string, error) {
	hashFile = strings.TrimSpace(hashFile)
	wordlist = strings.TrimSpace(wordlist)
	if hashFile == "" || wordlist == "" {
		return nil, fmt.Errorf("ssh_brute: john fallback needs hash_file and wordlist")
	}
	args := []string{"--wordlist=" + wordlist}
	if r := strings.TrimSpace(rules); r != "" {
		args = append(args, "--rules="+r)
	}
	return append(args, hashFile), nil
}

// buildRainbowArgs builds the rcrack argv for operator-supplied tables.
//
// shortcut: rainbow lookup runs only on operator-supplied rcrack tables and a
// hash file; FORGE never downloads or generates tables. Upgrade to a managed
// table index when built-in rainbow tables become a requirement.
func buildRainbowArgs(hashFile string, tables []string) ([]string, error) {
	hashFile = strings.TrimSpace(hashFile)
	if hashFile == "" {
		return nil, fmt.Errorf("ssh_brute: rainbow lookup needs hash_file")
	}
	var cleaned []string
	for _, t := range tables {
		if t = strings.TrimSpace(t); t != "" {
			cleaned = append(cleaned, t)
		}
	}
	if len(cleaned) == 0 {
		return nil, fmt.Errorf("ssh_brute: rainbow lookup needs at least one operator-supplied table file")
	}
	return append(cleaned, "-l", hashFile), nil
}

type sshBruteStage struct {
	Binary string   `json:"binary"`
	Args   []string `json:"args,omitempty"`
	OK     bool     `json:"ok"`
	Error  string   `json:"error,omitempty"`
}

// sshCredential is a masked hint. Raw passwords are never returned: the tool
// result feeds agent context and the activity log, and credential material must
// stay out of both.
type sshCredential struct {
	Host     string `json:"host,omitempty"`
	User     string `json:"user"`
	Password string `json:"password"`
	Source   string `json:"source"`
}

type sshBruteResult struct {
	Host        string          `json:"host"`
	Port        int             `json:"port"`
	Threads     int             `json:"threads"`
	Credentials []sshCredential `json:"credentials"`
	Stages      []sshBruteStage `json:"stages"`
}

func runExternal(ctx context.Context, bin string, args []string) (string, error) {
	if _, err := exec.LookPath(bin); err != nil {
		return "", fmt.Errorf("%s is not installed", bin)
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	out := buf.String()
	if len(out) > sshBruteMaxOutput {
		out = out[:sshBruteMaxOutput]
	}
	return out, err
}

// parseHydraCredentials extracts the recovered logins and masks each password.
func parseHydraCredentials(out string) []sshCredential {
	var creds []sshCredential
	for _, m := range hydraCredRE.FindAllStringSubmatch(out, -1) {
		creds = append(creds, sshCredential{
			Host: m[1], User: m[2], Password: maskHint(strings.TrimSpace(m[3]), 0), Source: "hydra",
		})
	}
	return creds
}

// parseJohnCracked extracts john --show "<user>:<password>" lines and masks the
// password.
func parseJohnCracked(out string) []sshCredential {
	var creds []sshCredential
	for _, line := range strings.Split(out, "\n") {
		m := johnCrackedRE.FindStringSubmatch(strings.TrimSpace(line))
		if len(m) != 3 {
			continue
		}
		creds = append(creds, sshCredential{User: m[1], Password: maskHint(m[2], 0), Source: "john"})
	}
	return creds
}

// sshBruteTool exposes the credentialed spray to the worker. Rainbow tables are
// accepted only as explicit operator paths; an empty list skips the stage.
func (s *Server) sshBruteTool() actool.CoreTool {
	return wrTool("ssh_brute",
		"Credentialed SSH spray for an authorized target: hydra (lockout-safe thread cap and connection delay) first, then john rule-based cracking only when hash_file and wordlist are supplied, then rcrack only when rainbow_tables are supplied. No shell is used and nothing is downloaded. Returns the exact argv used for each stage and masked credential hints only.",
		objSchema(map[string]any{
			"host":           strParam("Target host (IPv4 or hostname)"),
			"port":           map[string]any{"type": "integer", "minimum": 1, "maximum": 65535, "description": "SSH port (default 22)"},
			"userlist":       strParam("Path to the username list"),
			"passlist":       strParam("Path to the password list"),
			"threads":        map[string]any{"type": "integer", "minimum": 1, "maximum": sshBruteMaxThreads, "description": "Parallel hydra tasks (default 2, max 4 for lockout safety)"},
			"hash_file":      strParam("Optional SSH hash file for the john/rcrack fallback"),
			"wordlist":       strParam("Optional wordlist for the john fallback"),
			"john_rules":     strParam("Optional john rule set name for --rules"),
			"rainbow_tables": strParam("Optional comma-separated rcrack table files; empty skips the rainbow stage"),
		}, "host", "userlist", "passlist"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Host          string `json:"host"`
				Port          int    `json:"port"`
				UserList      string `json:"userlist"`
				PassList      string `json:"passlist"`
				Threads       int    `json:"threads"`
				HashFile      string `json:"hash_file"`
				Wordlist      string `json:"wordlist"`
				JohnRules     string `json:"john_rules"`
				RainbowTables string `json:"rainbow_tables"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("ssh_brute: invalid arguments: %v", err)), nil
			}
			spec := sshBruteSpec{Host: a.Host, Port: a.Port, UserList: a.UserList, PassList: a.PassList, Threads: a.Threads}
			args, err := buildHydraArgs(spec)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("%v", err)), nil
			}
			port := spec.Port
			if port == 0 {
				port = sshBruteDefaultPort
			}
			threads := spec.Threads
			if threads <= 0 {
				threads = sshBruteDefaultThreads
			}
			if threads > sshBruteMaxThreads {
				threads = sshBruteMaxThreads
			}
			res := sshBruteResult{Host: strings.TrimSpace(a.Host), Port: port, Threads: threads, Credentials: []sshCredential{}, Stages: []sshBruteStage{}}

			out, runErr := runExternal(ctx, "hydra", args)
			stage := sshBruteStage{Binary: "hydra", Args: args, OK: runErr == nil}
			if runErr != nil {
				stage.Error = runErr.Error()
			}
			res.Stages = append(res.Stages, stage)
			res.Credentials = append(res.Credentials, parseHydraCredentials(out)...)
			if len(res.Credentials) > 0 {
				return jsonResult(res)
			}

			hashFile := strings.TrimSpace(a.HashFile)
			if hashFile != "" && strings.TrimSpace(a.Wordlist) != "" {
				jargs, jerr := buildJohnArgs(hashFile, a.Wordlist, a.JohnRules)
				stage := sshBruteStage{Binary: "john", Args: jargs}
				if jerr != nil {
					stage.Error = jerr.Error()
				} else {
					_, jrunErr := runExternal(ctx, "john", jargs)
					stage.OK = jrunErr == nil
					if jrunErr != nil {
						stage.Error = jrunErr.Error()
					}
					// --show prints "<user>:<password>" lines for cracked hashes.
					if show, serr := runExternal(ctx, "john", append([]string{"--show"}, hashFile)); serr == nil {
						res.Credentials = append(res.Credentials, parseJohnCracked(show)...)
					}
				}
				res.Stages = append(res.Stages, stage)
				if len(res.Credentials) > 0 {
					return jsonResult(res)
				}
			}

			tables := splitTableList(a.RainbowTables)
			if len(tables) > 0 {
				rargs, rerr := buildRainbowArgs(hashFile, tables)
				stage := sshBruteStage{Binary: "rcrack", Args: rargs}
				if rerr != nil {
					stage.Error = rerr.Error()
				} else if _, rrunErr := runExternal(ctx, "rcrack", rargs); rrunErr != nil {
					stage.Error = rrunErr.Error()
				} else {
					stage.OK = true
				}
				res.Stages = append(res.Stages, stage)
			}
			return jsonResult(res)
		})
}

// seedSSHBruteTool seeds the credentialed spray worker-only (first-insert
// only), so ToolResolve gates it exactly like the other host tools.
func (s *Server) seedSSHBruteTool() error {
	t := s.sshBruteTool()
	schema, _ := json.Marshal(t.InputSchema())
	bindings, _ := json.Marshal([]string{"worker"})
	return s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings)
}

func splitTableList(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' })
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}
