package creds

import (
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"
)

const (
	// DefaultVaultTTL bounds how long a discovered raw value may be redeemed.
	DefaultVaultTTL = 10 * time.Minute
	// DefaultVaultMaxEntries bounds how many raw values may be resident at once.
	DefaultVaultMaxEntries = 64
)

// vaultEntry holds one raw credential and its expiry. No field carries a json
// tag; the raw string is reachable only through Vault.Take.
type vaultEntry struct {
	raw     string
	expires time.Time
	seq     uint64
}

// Vault is a process-local, memory-only handoff for discovered credentials. A
// discovery run stores each accepted value under its full sha256; the masked
// Report exposes only the 16-character hex handle, which Take also accepts when
// it uniquely prefixes one stored key. Entries expire and are evicted so raw
// values cannot accumulate. Nothing here is persisted or serialized.
//
// All state lives behind st so the Vault value itself is a bare pointer: copying
// or formatting a Vault can never reach the entries (see Format).
type Vault struct {
	st *vaultState
}

// vaultState is the guarded store; see Vault for the invariant it protects.
type vaultState struct {
	mu      sync.Mutex
	entries map[string]*vaultEntry
	ttl     time.Duration
	max     int
	seq     uint64
	now     func() time.Time // injectable clock; tests replace it
}

// NewVault returns a vault with the production TTL and entry cap.
func NewVault() *Vault {
	return NewVaultWithLimits(DefaultVaultTTL, DefaultVaultMaxEntries)
}

// NewVaultWithLimits returns a vault with explicit bounds. Non-positive values
// fall back to the production defaults. Exposed so embedders and tests can
// exercise expiry/eviction without waiting ten minutes.
func NewVaultWithLimits(ttl time.Duration, maxEntries int) *Vault {
	if ttl <= 0 {
		ttl = DefaultVaultTTL
	}
	if maxEntries <= 0 {
		maxEntries = DefaultVaultMaxEntries
	}
	return &Vault{st: &vaultState{
		entries: make(map[string]*vaultEntry),
		ttl:     ttl,
		max:     maxEntries,
		now:     time.Now,
	}}
}

func (v *Vault) state() *vaultState {
	if v == nil {
		return nil
	}
	return v.st
}

func (st *vaultState) clock() time.Time {
	if st.now != nil {
		return st.now()
	}
	return time.Now()
}

// Put stores raw under hash (the full sha256 hex digest) and replaces any
// previous value for the same key. Put is a no-op for empty arguments. At the
// entry cap the oldest insertion is evicted first.
func (v *Vault) Put(hash, raw string) {
	st := v.state()
	if st == nil || hash == "" || raw == "" {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	now := st.clock()
	st.pruneLocked(now)
	if _, exists := st.entries[hash]; !exists {
		for len(st.entries) >= st.max {
			st.evictOldestLocked()
		}
	}
	st.seq++
	st.entries[hash] = &vaultEntry{raw: raw, expires: now.Add(st.ttl), seq: st.seq}
}

// Take redeems one raw value exactly once. hash may be the full sha256 digest or
// the 16-character handle stored in Finding.ValueHash; a truncated handle is
// accepted only when it prefixes exactly one live entry. Missing, expired, or
// ambiguous handles return ok=false and consume nothing.
func (v *Vault) Take(hash string) (string, bool) {
	st := v.state()
	if st == nil {
		return "", false
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.pruneLocked(st.clock())
	if e, ok := st.entries[hash]; ok {
		delete(st.entries, hash)
		return e.raw, true
	}
	if len(hash) != hashChars {
		return "", false
	}
	match := ""
	for key := range st.entries {
		if len(key) < len(hash) || key[:len(hash)] != hash {
			continue
		}
		if match != "" {
			return "", false
		}
		match = key
	}
	if match == "" {
		return "", false
	}
	e := st.entries[match]
	delete(st.entries, match)
	return e.raw, true
}

// Peek returns one raw value without consuming it, so auto-ingest can create a
// profile while leaving the handle available for an explicit redeem.
func (v *Vault) Peek(hash string) (string, bool) {
	st := v.state()
	if st == nil {
		return "", false
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.pruneLocked(st.clock())
	if e, ok := st.entries[hash]; ok {
		return e.raw, true
	}
	if len(hash) != hashChars {
		return "", false
	}
	match := ""
	for key := range st.entries {
		if len(key) < len(hash) || key[:len(hash)] != hash {
			continue
		}
		if match != "" {
			return "", false
		}
		match = key
	}
	if match == "" {
		return "", false
	}
	return st.entries[match].raw, true
}

// Len reports the number of live entries after pruning expired ones.
func (v *Vault) Len() int {
	st := v.state()
	if st == nil {
		return 0
	}
	return st.len()
}

func (st *vaultState) len() int {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.pruneLocked(st.clock())
	return len(st.entries)
}

// Reset drops every stored value; shutdown and test cleanup paths use it.
func (v *Vault) Reset() {
	st := v.state()
	if st == nil {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.entries = make(map[string]*vaultEntry)
}

// Format redacts the vault under EVERY fmt verb (%v, %+v, %#v, %s, ...). A raw
// value must never reach a log line, an error string or a test failure message
// through fmt; the value receiver means even a copied Vault is covered, and
// nothing but the redeemable count is ever rendered.
func (v Vault) Format(s fmt.State, verb rune) {
	n := 0
	if st := v.state(); st != nil {
		n = st.len()
	}
	io.WriteString(s, "creds.Vault(entries="+itoa(n)+")") //nolint:errcheck
}

// MarshalJSON pins the JSON form to an empty object. The vault has no exported
// fields, so this is also what encoding/json would emit; stating it explicitly
// keeps a future field addition from silently serializing a credential.
func (v Vault) MarshalJSON() ([]byte, error) { return []byte("{}"), nil }

// pruneLocked drops every entry whose TTL has elapsed. Caller holds st.mu.
func (st *vaultState) pruneLocked(now time.Time) {
	for key, e := range st.entries {
		if !now.Before(e.expires) {
			delete(st.entries, key)
		}
	}
}

// evictOldestLocked removes the entry with the smallest insertion sequence.
// Caller holds st.mu.
func (st *vaultState) evictOldestLocked() {
	var (
		oldestKey string
		oldestSeq uint64
	)
	for key, e := range st.entries {
		if oldestKey == "" || e.seq < oldestSeq {
			oldestKey, oldestSeq = key, e.seq
		}
	}
	if oldestKey != "" {
		delete(st.entries, oldestKey)
	}
}

var _ json.Marshaler = Vault{}
