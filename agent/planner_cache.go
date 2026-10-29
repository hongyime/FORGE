package agent

import "sync"

// CredentialKey identifies one credential at one provider. It is the cache key,
// so switching credentials or providers never reuses another identity result.
type CredentialKey struct {
	Credential string
	Provider   string
}

// TaskCache memoizes per-task lookups (caller identity, inventory listings)
// keyed by CredentialKey. Concurrent loads of the same key collapse into one
// call, so a credential is queried once per task until it is invalidated.
type TaskCache struct {
	mu      sync.Mutex
	entries map[CredentialKey]*cacheEntry
}

type cacheEntry struct {
	ready chan struct{}
	value any
	err   error
}

// NewTaskCache returns an empty cache. One cache belongs to one task.
func NewTaskCache() *TaskCache {
	return &TaskCache{entries: map[CredentialKey]*cacheEntry{}}
}

// Get returns the cached value for key, calling load exactly once on a miss.
// A load error is cached too: a failed identity call is not retried every round.
func (c *TaskCache) Get(key CredentialKey, load func() (any, error)) (any, error) {
	c.mu.Lock()
	if entry, ok := c.entries[key]; ok {
		c.mu.Unlock()
		<-entry.ready
		return entry.value, entry.err
	}
	entry := &cacheEntry{ready: make(chan struct{})}
	c.entries[key] = entry
	c.mu.Unlock()

	entry.value, entry.err = load()
	close(entry.ready)
	return entry.value, entry.err
}

// Invalidate drops key so the next Get loads fresh (for example after the
// credential is rotated or the provider reports it expired).
func (c *TaskCache) Invalidate(key CredentialKey) {
	c.mu.Lock()
	delete(c.entries, key)
	c.mu.Unlock()
}
