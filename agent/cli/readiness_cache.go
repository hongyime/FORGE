package cli

import (
	"os"
	"strconv"
	"sync"
	"time"
)

// discoveryCacheTTL keeps repeated discovery from re-spawning status children.
const discoveryCacheTTL = 60 * time.Second

type discoveryCacheKey struct {
	name, exe, from  string
	mtime, fromMtime int64
	level            int
	home             string
	profileID        int64
	sourceID         string
	credStamp        string
}

// fileStamp identifies a credential file by modification time AND size, so a
// host-side login/logout invalidates cached readiness even on coarse mtimes.
func fileStamp(p string) string {
	if p == "" {
		return ""
	}
	st, err := os.Stat(p)
	if err != nil {
		return ""
	}
	return strconv.FormatInt(st.ModTime().UnixNano(), 10) + ":" + strconv.FormatInt(st.Size(), 10)
}

type discoveryCacheEntry struct {
	row Discovery
	at  time.Time
}

var (
	discoveryCacheMu   sync.Mutex
	discoveryCacheRows = make(map[discoveryCacheKey]discoveryCacheEntry)
)

func discoveryCacheGet(k discoveryCacheKey) (Discovery, bool) {
	discoveryCacheMu.Lock()
	defer discoveryCacheMu.Unlock()
	e, ok := discoveryCacheRows[k]
	if !ok || time.Since(e.at) >= discoveryCacheTTL {
		return Discovery{}, false
	}
	return e.row, true
}

func discoveryCachePut(k discoveryCacheKey, d Discovery) {
	discoveryCacheMu.Lock()
	defer discoveryCacheMu.Unlock()
	discoveryCacheRows[k] = discoveryCacheEntry{row: d, at: time.Now()}
}

func fileMtime(p string) int64 {
	if p == "" {
		return 0
	}
	st, err := os.Stat(p)
	if err != nil {
		return 0
	}
	return st.ModTime().UnixNano()
}
