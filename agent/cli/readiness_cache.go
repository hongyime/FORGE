package cli

import (
	"os"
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
