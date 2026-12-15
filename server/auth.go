package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

const (
	jwtKeyFilename = "jwt.key"
	authCookieName = "forge_token"
	authPassKey    = "auth.password_hash"
	jwtTTL         = 7 * 24 * time.Hour
	keyChars       = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	// trustDockerGatewayEnv permits a Docker-published loopback dashboard to
	// perform its setup-status check through the Docker bridge gateway.
	trustDockerGatewayEnv = "FORGE_TRUST_DOCKER_GATEWAY"
	// dockerGatewayEnv overrides the gateway detected from the container's
	// default route when Docker uses a non-standard network.
	dockerGatewayEnv = "FORGE_DOCKER_GATEWAY"
	// trustedProxyCIDRsEnv lists reverse-proxy TCP peers allowed to supply a
	// client address through X-Forwarded-For.
	trustedProxyCIDRsEnv = "FORGE_TRUSTED_PROXY_CIDRS"
	// insecureHTTPEnv is an explicit development-only opt-in for a plaintext
	// listener reachable beyond this host.
	insecureHTTPEnv = "FORGE_ALLOW_INSECURE_HTTP"

	// adminPasswordEnv initialises the admin password at startup without the /setup
	// screen (headless deployments). Ignored once a password is set.
	adminPasswordEnv = "FORGE_ADMIN_PASSWORD"
	// minPasswordLen mirrors the /setup screen's client-side rule, enforced server side.
	minPasswordLen = 8
	// maxPasswordBytes is bcrypt's hard limit: GenerateFromPassword errors past 72
	// bytes, so reject it up front with a clear message instead of a 500.
	maxPasswordBytes = 72
)

// Authentication responses are user-visible and must follow the repository's
// English-only output contract.
const (
	authErrUnauthorized         = "authentication is required"
	authErrTokenInvalid         = "token is invalid or expired"
	authErrPasswordAlreadySet   = "password is already set"
	authErrPasswordEmpty        = "password is required"
	authErrPasswordTooShort     = "password must be at least 8 characters"
	authErrPasswordTooLong      = "password cannot exceed 72 bytes"
	authErrNewPasswordEmpty     = "new password is required"
	authErrPasswordHash         = "failed to hash password"
	authErrSaveFailedPrefix     = "failed to save password: "
	authErrTokenGen             = "failed to generate token"
	authErrBadRequest           = "invalid request"
	authErrPasswordNotInit      = "password has not been initialized; set it first"
	authErrCurrentPasswordWrong = "current password is incorrect"
	authErrBadCredential        = "username or password is incorrect"
	authErrTooManyAttempts      = "too many failed attempts; try again later"
	authErrSetupLocalOnly       = "initial setup is available only from a local connection"

	authErrDataSourceUnavailable = "data source is temporarily unavailable; try again later"
)

// loadOrCreateJWTKey reads the 32-byte signing key from keyDir/jwt.key. keyDir is
// the project base dir (next to the executable), NOT the browsable workspace root
// (dataDir) -- the signing key must never be listable/downloadable via the file
// manager. Legacy installs kept it at dataDir/jwt.key; if present there and not yet
// at the new location, it is migrated (key preserved, so sessions stay valid) and
// the old file removed so it disappears from the workspace. On first run a random
// key is generated and persisted.
func loadOrCreateJWTKey(keyDir, dataDir string) ([]byte, error) {
	path := filepath.Join(keyDir, jwtKeyFilename)
	// one-time migration out of the old in-workspace location.
	if legacy := filepath.Join(dataDir, jwtKeyFilename); legacy != path {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			if data, rerr := os.ReadFile(legacy); rerr == nil {
				if werr := os.WriteFile(path, data, 0o600); werr == nil {
					_ = os.Remove(legacy)
					log.Printf("[auth] JWT key moved from %s to %s (out of the discoverable workspace)", filepath.Base(legacy), filepath.Base(path))
				}
			}
		}
	}
	if data, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(data))) >= 32 {
		loaded := []byte(strings.TrimSpace(string(data)))
		log.Printf("[auth] JWT key fingerprint %s (source: %s)", jwtKeyFingerprint(loaded), filepath.Base(path))
		return loaded, nil
	}
	key, err := randomToken(32)
	if err != nil {
		return nil, fmt.Errorf("generate jwt key: %w", err)
	}
	if err := os.WriteFile(path, []byte(key), 0600); err != nil {
		return nil, fmt.Errorf("write jwt key: %w", err)
	}
	log.Printf("[auth] wrote a new JWT key to %s (fingerprint %s)", filepath.Base(path), jwtKeyFingerprint([]byte(key)))
	return []byte(key), nil
}

// jwtKeyFingerprint identifies the loaded signing key without exposing it:
// first 8 hex chars of sha256(key). A changed fingerprint across restarts
// means the key file was replaced or lost (sessions invalidated; the stored
// password hash is unaffected, so operators simply log in again).
func jwtKeyFingerprint(key []byte) string {
	sum := sha256.Sum256(key)
	return fmt.Sprintf("%x", sum[:4])
}

func setAuthCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     authCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   int(jwtTTL.Seconds()),
		HttpOnly: true,
		Secure:   r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https",
		SameSite: http.SameSiteLaxMode,
	})
}

func clearAuthCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: authCookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

// randomToken returns n characters drawn from keyChars with crypto/rand.
func randomToken(n int) (string, error) {
	buf := make([]byte, n)
	for i := range buf {
		v, err := rand.Int(rand.Reader, big.NewInt(int64(len(keyChars))))
		if err != nil {
			return "", err
		}
		buf[i] = keyChars[v.Int64()]
	}
	return string(buf), nil
}

// signJWT issues a 7-day HS256 token for user FORGE.
func signJWT(key []byte) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Subject:   "FORGE",
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(jwtTTL)),
		IssuedAt:  jwt.NewNumericDate(time.Now()),
	}).SignedString(key)
}

// verifyJWT returns true when tokenStr is a valid, non-expired HS256 token.
func verifyJWT(tokenStr string, key []byte) bool {
	t, err := jwt.Parse(tokenStr, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return key, nil
	})
	return err == nil && t.Valid
}

// signingKey derives the HS256 key that signs and verifies tokens for the given
// stored password hash: HMAC-SHA256(jwt.key, hash). Binding the key to the hash
// means every password change -- /api/auth/change-password, reset-password.sh, or
// any direct DB edit -- invalidates all tokens issued before it, so a session that
// was obtained with a leaked or attacker-set password dies with that password.
// With no password set the raw file key is used; production never issues a token
// in that state (authInit stores the hash first), and DB-less tests keep working.
func (s *Server) signingKey(hash string) []byte {
	if hash == "" {
		return s.jwtKey
	}
	m := hmac.New(sha256.New, s.jwtKey)
	m.Write([]byte(hash))
	return m.Sum(nil)
}

// readPassHash fetches the stored bcrypt hash ("" when unset / no DB). A read
// error is returned as-is, never folded into "": GetSetting yields "" both for an
// unset key and for a failed read, and callers must not treat the latter as "no
// password yet".
func (s *Server) readPassHash() (string, error) {
	if s.m == nil || s.m.pg == nil {
		return "", nil
	}
	h, _, err := s.m.pg.GetSetting(authPassKey)
	if err != nil {
		return "", err
	}
	return h, nil
}

// passHashCacheTTL bounds how long token verification trusts the in-memory hash
// before re-reading it from the DB, so a password reset done outside this process
// (reset-password.sh) revokes old sessions within this window without a restart,
// while steady-state requests cost at most one settings lookup per window.
var passHashCacheTTL = 2 * time.Second

// cachedPassHash returns the password hash, re-reading it from the DB once the
// cache is older than passHashCacheTTL.
func (s *Server) cachedPassHash() (string, error) {
	s.authMu.Lock()
	fresh := s.passHashLoaded && time.Since(s.passHashAt) < passHashCacheTTL
	h := s.passHash
	s.authMu.Unlock()
	if fresh {
		return h, nil
	}
	return s.reloadPassHash()
}

func (s *Server) setPassHash(h string) {
	s.authMu.Lock()
	s.passHash = h
	s.passHashLoaded = true
	s.passHashAt = time.Now()
	s.authMu.Unlock()
}

// reloadPassHash re-reads the hash from the DB (the password may have been changed
// outside this process by reset-password.sh) and refreshes the cache.
//
// On a read error the cache is left untouched, so a DB blip is never cached as
// "no password".
func (s *Server) reloadPassHash() (string, error) {
	h, err := s.readPassHash()
	if err != nil {
		return "", err
	}
	s.setPassHash(h)
	return h, nil
}

// verifyToken validates tok against the key derived from the current password
// hash. On failure it refreshes the cached hash once and retries, so an
// out-of-process password reset takes effect without a restart.
func (s *Server) verifyToken(tok string) bool {
	if tok == "" {
		return false
	}
	hash, err := s.cachedPassHash()
	if err != nil {
		return false
	}
	if verifyJWT(tok, s.signingKey(hash)) {
		return true
	}
	if fresh, err := s.reloadPassHash(); err == nil && fresh != hash {
		return verifyJWT(tok, s.signingKey(fresh))
	}
	return false
}

// bootstrapAuth runs once at startup. It caches the stored password hash and, when
// no password is set yet, initialises it from FORGE_ADMIN_PASSWORD for headless
// deployments.
func (s *Server) bootstrapAuth() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	hash, err := s.reloadPassHash()
	if err != nil {
		// Unknown whether a password exists: do not initialise from the env var.
		// authStatus re-reads on every request.
		log.Printf("[auth] cannot read password state; skipping first-run init: %v", err)
		return
	}
	if hash != "" {
		return
	}
	if pw := os.Getenv(adminPasswordEnv); pw != "" {
		if utf8.RuneCountInString(pw) < minPasswordLen {
			log.Printf("[auth] ignoring %s: shorter than %d characters; initialize via /setup", adminPasswordEnv, minPasswordLen)
		} else if len(pw) > maxPasswordBytes {
			log.Printf("[auth] ignoring %s: longer than %d bytes; initialize via /setup", adminPasswordEnv, maxPasswordBytes)
		} else if h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost); err != nil {
			log.Printf("[auth] %s: failed to hash the password: %v", adminPasswordEnv, err)
		} else if inserted, err := s.m.pg.InsertSettingIfAbsent(authPassKey, string(h)); err != nil {
			// Same first-set-only guarantee as authInit: an upsert here would let a
			// second instance starting with a different value overwrite the password.
			log.Printf("[auth] %s: failed to store the password: %v", adminPasswordEnv, err)
		} else if !inserted {
			// Another instance set the password between our read and this write.
			_, _ = s.reloadPassHash()
			return
		} else {
			s.setPassHash(string(h))
			log.Printf("[auth] admin password initialized from %s (username FORGE)", adminPasswordEnv)
			return
		}
	}
}

// limiter returns the per-client failed-attempt limiter shared by login and init.
func (s *Server) limiter() *authLimiter {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	if s.loginLimiter == nil {
		s.loginLimiter = newAuthLimiter()
	}
	return s.loginLimiter
}

// authLimiter throttles repeated authentication failures per client address: the
// first few failures are free, after that each further failure doubles a cooldown
// during which the client gets 429. A success clears the client's record.
type authLimiter struct {
	mu      sync.Mutex
	now     func() time.Time
	clients map[string]*authAttempts
}

type authAttempts struct {
	fails int
	last  time.Time
	until time.Time
}

const (
	authFreeFailures    = 5
	authFailureWindow   = 10 * time.Minute
	authCooldownBase    = 30 * time.Second
	authCooldownMax     = 10 * time.Minute
	authLimiterMaxItems = 10000
)

func newAuthLimiter() *authLimiter {
	return &authLimiter{now: time.Now, clients: map[string]*authAttempts{}}
}

// allow reports whether the client may attempt authentication right now.
func (l *authLimiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.clients[key]
	if a == nil {
		return true
	}
	now := l.now()
	if now.Sub(a.last) > authFailureWindow {
		delete(l.clients, key)
		return true
	}
	return !now.Before(a.until)
}

// fail records a failed attempt and, past the free allowance, starts a cooldown.
func (l *authLimiter) fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	a := l.clients[key]
	if a == nil || now.Sub(a.last) > authFailureWindow {
		if len(l.clients) >= authLimiterMaxItems {
			l.clients = map[string]*authAttempts{}
		}
		a = &authAttempts{}
		l.clients[key] = a
	}
	a.fails++
	a.last = now
	if extra := a.fails - authFreeFailures; extra >= 0 {
		cool := authCooldownBase << uint(extra)
		if cool > authCooldownMax || cool <= 0 {
			cool = authCooldownMax
		}
		a.until = now.Add(cool)
	}
}

func (l *authLimiter) reset(key string) {
	l.mu.Lock()
	delete(l.clients, key)
	l.mu.Unlock()
}

// clientKey identifies the client for throttling and audit logs. Forwarded
// addresses are accepted only from an explicitly trusted reverse-proxy peer.
func clientKey(r *http.Request) string {
	peer, ok := requestPeerIP(r)
	if !ok {
		return r.RemoteAddr
	}
	if !isTrustedProxy(peer) {
		return peer.String()
	}
	if client, ok := forwardedClientIP(r); ok {
		return client.String()
	}
	return peer.String()
}

func requestPeerIP(r *http.Request) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

func trustedProxyCIDRs() []netip.Prefix {
	var prefixes []netip.Prefix
	for _, entry := range strings.Split(os.Getenv(trustedProxyCIDRsEnv), ",") {
		entry = strings.TrimSpace(entry)
		if ip, err := netip.ParseAddr(entry); err == nil {
			ip = ip.Unmap()
			prefixes = append(prefixes, netip.PrefixFrom(ip, ip.BitLen()))
		} else if prefix, err := netip.ParsePrefix(entry); err == nil {
			prefixes = append(prefixes, prefix.Masked())
		}
	}
	return prefixes
}

func isTrustedProxy(peer netip.Addr) bool {
	for _, prefix := range trustedProxyCIDRs() {
		if prefix.Contains(peer) {
			return true
		}
	}
	return false
}

// forwardedClientIP uses the rightmost untrusted address, so a proxy that
// appends the TCP peer is not fooled by a client-supplied X-Forwarded-For prefix.
func forwardedClientIP(r *http.Request) (netip.Addr, bool) {
	parts := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	if len(parts) == 0 || strings.TrimSpace(parts[0]) == "" {
		return netip.Addr{}, false
	}
	addresses := make([]netip.Addr, len(parts))
	for i := range parts {
		ip, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
		if err != nil {
			return netip.Addr{}, false
		}
		addresses[i] = ip.Unmap()
	}
	for i := len(addresses) - 1; i >= 0; i-- {
		if !isTrustedProxy(addresses[i]) {
			return addresses[i], true
		}
	}
	return netip.Addr{}, false
}

func clientLogID(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		return r.RemoteAddr + " (X-Forwarded-For: " + xff + ")"
	}
	return r.RemoteAddr
}

// isLoopbackAddr reports whether a listen address only accepts local connections.
func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if host == "localhost" {
		return true
	}
	if host == "" { // ":8787" / "0.0.0.0:8787" style -- every interface
		return false
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// ValidatePlaintextHTTPBind rejects a plaintext listener reachable beyond the
// local host unless the operator explicitly opts into development mode.
func ValidatePlaintextHTTPBind(addr string) error {
	if isLoopbackAddr(addr) || os.Getenv(insecureHTTPEnv) == "1" {
		return nil
	}
	return fmt.Errorf("refusing non-loopback plaintext HTTP bind %q; terminate TLS at a reverse proxy or set %s=1 for development only", addr, insecureHTTPEnv)
}

var dockerGatewayIP = detectDockerGatewayIP

func detectDockerGatewayIP() netip.Addr {
	data, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return netip.Addr{}
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[1] != "00000000" {
			continue
		}
		gateway, err := strconv.ParseUint(fields[2], 16, 32)
		if err == nil && gateway != 0 {
			return netip.AddrFrom4([4]byte{byte(gateway), byte(gateway >> 8), byte(gateway >> 16), byte(gateway >> 24)})
		}
	}
	return netip.Addr{}
}

func configuredDockerGateway() netip.Addr {
	if raw := strings.TrimSpace(os.Getenv(dockerGatewayEnv)); raw != "" {
		ip, err := netip.ParseAddr(raw)
		if err != nil {
			return netip.Addr{}
		}
		return ip.Unmap()
	}
	return dockerGatewayIP().Unmap()
}

func authStatusCallerIsLocal(addr string) bool {
	if isLoopbackAddr(addr) {
		return true
	}
	if os.Getenv(trustDockerGatewayEnv) != "1" {
		return false
	}
	ip, ok := requestPeerIP(&http.Request{RemoteAddr: addr})
	gateway := configuredDockerGateway()
	return ok && gateway.IsValid() && ip == gateway
}

// WarnIfExposed logs a warning when the admin password is still unset and the
// server accepts connections from other hosts. An uninitialized public endpoint
// permits the first successful initialization request to claim the admin account.
func (s *Server) WarnIfExposed(addr string) {
	if s.m == nil || s.m.pg == nil || isLoopbackAddr(addr) {
		return
	}
	if h, err := s.cachedPassHash(); err != nil || h != "" {
		return
	}
	log.Printf("[auth] warning: admin password is not set but the server is bound to %q, so other hosts can reach it; the first init request claims the admin account - do not expose this port until setup is complete (default 127.0.0.1:8787)", addr)
}

// extractToken reads the JWT from Authorization: Bearer header or the
// forge_token cookie. EventSource sends the HttpOnly cookie with credentials;
// accepting a bearer token in a URL would expose it to history and proxy logs.
func extractToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	if r.URL.Path != "/api/tunnel/ws" {
		if c, err := r.Cookie("forge_token"); err == nil && c.Value != "" {
			return c.Value
		}
	}
	return ""
}

// requireAuth wraps h with JWT validation.
// /api/auth/* and /api/health are exempt. GET /api/system/run-metrics is
// also exempt (operator decision, local deployment): it serves only bounded
// aggregate counters and window denominators -- no per-run, per-task, or
// target data -- so the tokenless observation helper can probe it in-network.
// The per-run timeline endpoint stays authenticated.
func (s *Server) requireAuth(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.HasPrefix(p, "/api/auth/") || p == "/api/health" || (p == "/api/system/run-metrics" && r.Method == http.MethodGet) {
			h.ServeHTTP(w, r)
			return
		}
		tok := extractToken(r)
		if tok == "" {
			writeErr(w, 401, authErrUnauthorized)
			return
		}
		if !s.verifyToken(tok) {
			writeErr(w, 401, authErrTokenInvalid)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// GET /api/auth/status -- reports whether the admin password has been initialised.
func (s *Server) authStatus(w http.ResponseWriter, r *http.Request) {
	// Only local callers may learn whether setup is complete; a remote caller must
	// not learn that the first-run claim window is still open.
	if !authStatusCallerIsLocal(r.RemoteAddr) {
		writeErr(w, 503, authErrDataSourceUnavailable)
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}

	hash, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, authErrDataSourceUnavailable)
		return
	}
	s.setPassHash(hash)
	writeJSON(w, 200, map[string]any{"initialized": hash != ""})
}

func (s *Server) authSession(w http.ResponseWriter, r *http.Request) {
	if !s.verifyToken(extractToken(r)) {
		writeErr(w, http.StatusUnauthorized, authErrUnauthorized)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"authenticated": true})
}

func (s *Server) authLogout(w http.ResponseWriter, _ *http.Request) {
	clearAuthCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

// POST /api/auth/init -- sets the password for the first time; rejected if already
// set. The route is reachable without a session because no account exists yet.
func (s *Server) authInit(w http.ResponseWriter, r *http.Request) {
	if !authStatusCallerIsLocal(r.RemoteAddr) {
		writeErr(w, http.StatusForbidden, authErrSetupLocalOnly)
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	key := clientKey(r)
	if !s.limiter().allow(key) {
		writeErr(w, 429, authErrTooManyAttempts)
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, authErrBadRequest)
		return
	}
	// Serialise the check-then-set so two concurrent first-run requests cannot both
	// pass the "not yet set" check.
	s.initMu.Lock()
	defer s.initMu.Unlock()
	existing, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, authErrDataSourceUnavailable)
		return
	}
	s.setPassHash(existing)
	if existing != "" {
		writeErr(w, 403, authErrPasswordAlreadySet)
		return
	}
	if req.Password == "" {
		writeErr(w, 400, authErrPasswordEmpty)
		return
	}
	if utf8.RuneCountInString(req.Password) < minPasswordLen {
		writeErr(w, 400, authErrPasswordTooShort)
		return
	}
	if len(req.Password) > maxPasswordBytes {
		writeErr(w, 400, authErrPasswordTooLong)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, authErrPasswordHash)
		return
	}

	inserted, err := pg.InsertSettingIfAbsent(authPassKey, string(hash))
	if err != nil {
		writeErr(w, 500, authErrSaveFailedPrefix+err.Error())
		return
	}
	if !inserted {
		writeErr(w, 403, authErrPasswordAlreadySet)
		return
	}
	s.setPassHash(string(hash))
	s.limiter().reset(key)
	tok, err := signJWT(s.signingKey(string(hash)))
	if err != nil {
		writeErr(w, 500, authErrTokenGen)
		return
	}
	log.Printf("[auth] admin password initialized (client=%s)", clientLogID(r))
	setAuthCookie(w, r, tok)
	writeJSON(w, 200, map[string]any{"token": tok})
}

// POST /api/auth/change-password -- changes the admin password. Requires a valid
// token (this route is under /api/auth/* which requireAuth exempts, so the token
// is validated here) AND the current password. Every previously issued token
// stops working (the signing key is bound to the hash); the response carries a
// fresh token so the caller's own session continues.
func (s *Server) authChangePassword(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if !s.verifyToken(extractToken(r)) {
		writeErr(w, 401, authErrUnauthorized)
		return
	}
	key := clientKey(r)
	if !s.limiter().allow(key) {
		writeErr(w, 429, authErrTooManyAttempts)
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, authErrBadRequest)
		return
	}
	if req.NewPassword == "" {
		writeErr(w, 400, authErrNewPasswordEmpty)
		return
	}
	if utf8.RuneCountInString(req.NewPassword) < minPasswordLen {
		writeErr(w, 400, authErrPasswordTooShort)
		return
	}
	if len(req.NewPassword) > maxPasswordBytes {
		writeErr(w, 400, authErrPasswordTooLong)
		return
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, authErrDataSourceUnavailable)
		return
	}
	if !ok || hash == "" {
		writeErr(w, 403, authErrPasswordNotInit)
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.OldPassword)); err != nil {
		s.limiter().fail(key)
		log.Printf("[auth] password change rejected: current password does not match (client=%s)", clientLogID(r))
		writeErr(w, 401, authErrCurrentPasswordWrong)
		return
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, authErrPasswordHash)
		return
	}
	if err := pg.SetSetting(authPassKey, string(newHash)); err != nil {
		writeErr(w, 500, authErrSaveFailedPrefix+err.Error())
		return
	}
	s.setPassHash(string(newHash))
	s.limiter().reset(key)
	tok, err := signJWT(s.signingKey(string(newHash)))
	if err != nil {
		writeErr(w, 500, authErrTokenGen)
		return
	}
	log.Printf("[auth] admin password changed; all existing sessions are now invalid (client=%s)", clientLogID(r))
	setAuthCookie(w, r, tok)
	writeJSON(w, 200, map[string]any{"ok": true, "token": tok})
}

// POST /api/auth/login -- validates username/password and returns a JWT.
func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	key := clientKey(r)
	if !s.limiter().allow(key) {
		writeErr(w, 429, authErrTooManyAttempts)
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, authErrBadRequest)
		return
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, authErrDataSourceUnavailable)
		return
	}
	if !ok || hash == "" {
		writeErr(w, 403, authErrPasswordNotInit)
		return
	}
	// Always run the bcrypt comparison so a wrong username costs the same as a
	// wrong password (no username oracle, no timing shortcut).
	pwErr := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password))
	if req.Username != "FORGE" || pwErr != nil {
		s.limiter().fail(key)
		log.Printf("[auth] login failed (client=%s)", clientLogID(r))
		writeErr(w, 401, authErrBadCredential)
		return
	}
	s.setPassHash(hash)
	s.limiter().reset(key)
	tok, err := signJWT(s.signingKey(hash))
	if err != nil {
		writeErr(w, 500, authErrTokenGen)
		return
	}
	setAuthCookie(w, r, tok)
	writeJSON(w, 200, map[string]any{"token": tok})
}
