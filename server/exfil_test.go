package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"forge/agent/behavior"
)

// exfilRecorder is a transport fake: it records delivered packets and can drop
// a chunk index a bounded number of times before delivering it.
type exfilRecorder struct {
	packets  []ExfilPacket
	attempts map[int]int
	failures map[int]int
}

func (r *exfilRecorder) Send(_ context.Context, p ExfilPacket) error {
	if r.attempts == nil {
		r.attempts = map[int]int{}
	}
	r.attempts[p.ChunkIndex]++
	if r.failures[p.ChunkIndex] > 0 {
		r.failures[p.ChunkIndex]--
		return errors.New("simulated drop")
	}
	r.packets = append(r.packets, p)
	return nil
}

type exfilClock struct {
	now    time.Time
	delays []time.Duration
}

func (c *exfilClock) sleep(_ context.Context, d time.Duration) error {
	c.delays = append(c.delays, d)
	c.now = c.now.Add(d)
	return nil
}

func testExfilKey(t *testing.T) (*ExfilKey, []byte) {
	t.Helper()
	raw := bytes.Repeat([]byte{0x5a}, exfilKeySize)
	key, err := newExfilKey(raw)
	if err != nil {
		t.Fatalf("newExfilKey: %v", err)
	}
	return key, raw
}

func testExfilEngine(t *testing.T, transport ExfilTransport, dir string) *ExfilEngine {
	t.Helper()
	key, _ := testExfilKey(t)
	clock := &exfilClock{now: time.Date(2026, 10, 30, 12, 0, 0, 0, time.Local)}
	jitter := behavior.New(behavior.Options{
		Config: behavior.DefaultConfig(), Seed: 11,
		Now:   func() time.Time { return clock.now },
		Sleep: clock.sleep,
	})
	return &ExfilEngine{
		Key:         key,
		Channel:     ExfilChannelHTTPS,
		Transport:   transport,
		EvidenceDir: dir,
		ChunkSize:   64,
		MaxRetries:  2,
		Pacer:       NewExfilPacer(10*time.Millisecond, jitter, clock.sleep),
	}
}

func TestExfilEngineRateLimitTimingWithInjectedClock(t *testing.T) {
	dir := t.TempDir()
	clock := &exfilClock{now: time.Date(2026, 10, 30, 12, 0, 0, 0, time.Local)}
	jitter := behavior.New(behavior.Options{
		Config: behavior.DefaultConfig(), Seed: 5,
		Now:   func() time.Time { return clock.now },
		Sleep: clock.sleep,
	})
	key, _ := testExfilKey(t)
	const interval = 100 * time.Millisecond
	engine := &ExfilEngine{
		Key: key, Channel: ExfilChannelHTTPS, Transport: &exfilRecorder{},
		EvidenceDir: dir, ChunkSize: 32, MaxRetries: 1,
		Pacer: NewExfilPacer(interval, jitter, clock.sleep),
	}
	start := clock.now
	result, err := engine.Transfer(context.Background(), "rate", bytes.Repeat([]byte("r"), 200))
	if err != nil {
		t.Fatalf("Transfer: %v", err)
	}
	if len(clock.delays) != result.Chunks {
		t.Fatalf("paced %d sends, want %d", len(clock.delays), result.Chunks)
	}
	for i, d := range clock.delays {
		if d < interval {
			t.Fatalf("delay %d = %s, below the %s rate limit", i, d, interval)
		}
		if d > interval+behavior.DefaultDwellMax {
			t.Fatalf("delay %d = %s, above the jitter bound", i, d)
		}
	}
	if elapsed := clock.now.Sub(start); elapsed < time.Duration(result.Chunks)*interval {
		t.Fatalf("elapsed = %s, want at least %s", elapsed, time.Duration(result.Chunks)*interval)
	}
}

func TestExfilKeyNeverAppearsInLogsOrResults(t *testing.T) {
	dir := t.TempDir()
	key, raw := testExfilKey(t)
	rawHex := hex.EncodeToString(raw)
	recorder := &exfilRecorder{}
	engine := &ExfilEngine{
		Key: key, Channel: ExfilChannelHTTPS, Transport: recorder,
		EvidenceDir: dir, ChunkSize: 32, MaxRetries: 1,
		Pacer: NewExfilPacer(0, nil, func(context.Context, time.Duration) error { return nil }),
	}

	var logs bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logs)
	result, err := engine.Transfer(context.Background(), "secret-artefact", []byte("top-secret-material"))
	log.SetOutput(previous)
	if err != nil {
		t.Fatalf("Transfer: %v", err)
	}

	rendered := []string{
		fmt.Sprintf("%v", key),
		fmt.Sprintf("%+v", key),
		fmt.Sprintf("%#v", key),
		fmt.Sprintf("%s", key),
		fmt.Sprintf("%q", key),
		fmt.Sprintf("%x", key),
		fmt.Sprintf("%X", key),
		fmt.Sprintf("%v", *key),
		fmt.Sprintf("%+v", *key),
		fmt.Sprintf("%#v", *key),
		fmt.Sprintf("%+v", engine),
		key.ID(),
	}
	meta, _ := json.Marshal(result)
	rendered = append(rendered, string(meta), logs.String())
	for _, s := range rendered {
		if strings.Contains(s, rawHex) {
			t.Fatalf("raw key material leaked in %q", s)
		}
	}
	if result.KeyID != key.ID() || result.KeyID == "" {
		t.Fatalf("result key id = %q, want the derived id %q", result.KeyID, key.ID())
	}
	if strings.Contains(logs.String(), rawHex) {
		t.Fatal("raw key material appeared in the log")
	}
}

func TestExfilEvidenceLandingWritesHashes(t *testing.T) {
	dir := t.TempDir()
	key, raw := testExfilKey(t)
	clock := &exfilClock{now: time.Date(2026, 10, 30, 12, 0, 0, 0, time.Local)}
	engine := &ExfilEngine{
		Key: key, Channel: ExfilChannelHTTPS, Transport: &exfilRecorder{},
		EvidenceDir: dir, ChunkSize: 48, MaxRetries: 1,
		Pacer: NewExfilPacer(0, nil, clock.sleep),
	}
	plaintext := []byte("evidence-only landing payload")
	result, err := engine.Transfer(context.Background(), "artefact-evidence", plaintext)
	if err != nil {
		t.Fatalf("Transfer: %v", err)
	}

	blobPath := filepath.Join(dir, "exfil", "blobs", result.SHA256[:2], result.SHA256+".bin")
	blob, err := os.ReadFile(blobPath)
	if err != nil {
		t.Fatalf("read landed blob: %v", err)
	}
	sum := sha256.Sum256(blob)
	if got := hex.EncodeToString(sum[:]); got != result.SHA256 {
		t.Fatalf("landed hash = %s, want %s", got, result.SHA256)
	}
	opened, err := key.Open(blob)
	if err != nil {
		t.Fatalf("landed blob is not sealed with the engagement key: %v", err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatal("landed blob did not decrypt to the artefact")
	}

	index, err := os.ReadFile(filepath.Join(dir, "exfil", "index.jsonl"))
	if err != nil {
		t.Fatalf("read index: %v", err)
	}
	if bytes.Contains(index, []byte(hex.EncodeToString(raw))) {
		t.Fatal("raw key material written to the exfil index")
	}
	var record ExfilResult
	if err := json.Unmarshal(bytes.TrimSpace(index), &record); err != nil {
		t.Fatalf("index is not JSON: %v", err)
	}
	if record.SHA256 != result.SHA256 || record.KeyID != key.ID() || record.Channel != ExfilChannelHTTPS {
		t.Fatalf("index record = %+v", record)
	}
}
