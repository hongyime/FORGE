package creds

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	kindBrowserLogin   = "browser-login"
	maxBrowserCopy     = 64 << 20
	browserConsentSkip = "browser stores skipped: consent not granted"
)

// browserReadObserver records every source file this stage opens. Tests use it
// to prove the consent gate performs zero reads; it is nil in production.
var browserReadObserver func(path string)

var errUnsupportedScheme = errors.New("unsupported password scheme")

func (c *collector) collectBrowser(ctx context.Context, opts Options) {
	if !opts.BrowserConsent {
		c.errs = append(c.errs, browserConsentSkip)
		return
	}
	if !platformSupportsBrowser() {
		c.errs = append(c.errs, "browser store decryption not implemented on "+runtime.GOOS)
		return
	}
	roots := opts.BrowserDataDirs
	if len(roots) == 0 {
		local := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
		if local == "" {
			c.errs = append(c.errs, "browser stores: LOCALAPPDATA unavailable")
			return
		}
		roots = []string{
			filepath.Join(local, "Google", "Chrome", "User Data"),
			filepath.Join(local, "Microsoft", "Edge", "User Data"),
		}
	}
	for _, root := range roots {
		if ctx.Err() != nil {
			return
		}
		c.collectBrowserRoot(ctx, root)
	}
}

func (c *collector) collectBrowserRoot(ctx context.Context, root string) {
	source := browserName(root)
	tmp, err := os.MkdirTemp("", "forge-creds-")
	if err != nil {
		c.errs = append(c.errs, source+": temp dir unavailable")
		return
	}
	defer os.RemoveAll(tmp)

	stateCopy := filepath.Join(tmp, "Local State")
	if err := copyBounded(filepath.Join(root, "Local State"), stateCopy, maxFileBytes); err != nil {
		c.noteBrowser(source, "Local State", err)
		return
	}
	state, err := os.ReadFile(stateCopy)
	if err != nil {
		c.errs = append(c.errs, source+": Local State unavailable")
		return
	}
	key, err := unwrapBrowserKey(state, source)
	if err != nil {
		c.errs = append(c.errs, source+": "+err.Error())
		return
	}

	for idx, dbPath := range loginDataFiles(root) {
		if ctx.Err() != nil {
			return
		}
		profile := filepath.Base(filepath.Dir(dbPath))
		dbSource := source + ":" + profile
		dbCopy := filepath.Join(tmp, "login-"+itoa(idx)+".sqlite")
		if err := copyBounded(dbPath, dbCopy, maxBrowserCopy); err != nil {
			c.noteBrowser(dbSource, "Login Data", err)
			continue
		}
		rows, err := readLoginRows(ctx, dbCopy)
		if err != nil {
			c.errs = append(c.errs, dbSource+": "+err.Error())
			continue
		}
		c.decryptRows(key, dbSource, rows)
	}
}

func (c *collector) decryptRows(key []byte, source string, rows []loginRow) {
	appBound, failed := 0, 0
	for _, row := range rows {
		if len(row.password) == 0 {
			continue
		}
		plain, err := decryptBrowserPassword(key, row.password)
		if err != nil {
			if errors.Is(err, errUnsupportedScheme) {
				appBound++
			} else {
				failed++
			}
			continue
		}
		c.addValue(source, kindBrowserLogin, hostOf(row.origin), plain)
	}
	if appBound > 0 {
		c.errs = append(c.errs, source+": unsupported password scheme v20 (app-bound encryption) on "+itoa(appBound)+" row(s)")
	}
	if failed > 0 {
		c.errs = append(c.errs, source+": "+itoa(failed)+" password(s) could not be decrypted")
	}
}

func (c *collector) noteBrowser(source, label string, err error) {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		c.errs = append(c.errs, source+": "+label+" missing")
	case errors.Is(err, fs.ErrPermission):
		c.errs = append(c.errs, source+": "+label+" permission denied")
	default:
		c.errs = append(c.errs, source+": "+label+" unavailable")
	}
}

func loginDataFiles(root string) []string {
	var out []string
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	for _, entry := range entries {
		if !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		candidate := filepath.Join(root, entry.Name(), "Login Data")
		if info, err := os.Lstat(candidate); err == nil && info.Mode().IsRegular() {
			out = append(out, candidate)
		}
	}
	direct := filepath.Join(root, "Login Data")
	if info, err := os.Lstat(direct); err == nil && info.Mode().IsRegular() {
		out = append(out, direct)
	}
	return out
}

func copyBounded(src, dst string, limit int64) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("source is not a regular file")
	}
	if info.Size() > limit {
		return errors.New("source exceeds size bound")
	}
	if browserReadObserver != nil {
		browserReadObserver(src)
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, io.LimitReader(in, limit)); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

type loginRow struct {
	origin   string
	password []byte
}

func hostOf(origin string) string {
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" {
		return "unknown"
	}
	return strings.ToLower(u.Hostname())
}

func browserName(root string) string {
	low := strings.ToLower(filepath.ToSlash(root))
	if strings.Contains(low, "microsoft/edge") || strings.Contains(low, "/edge/") {
		return "edge"
	}
	return "chrome"
}
