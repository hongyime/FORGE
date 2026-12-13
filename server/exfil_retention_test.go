package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pgdb "forge/db"
	"forge/evidence"
)

// A sealed exfil artefact must survive every retention entry point
// byte-for-byte, stay recoverable from key material stored outside the
// evidence root, and never be copied into a task archive.
func TestExfilArtefactSurvivesRetentionAndRecoversWithStoredKey(t *testing.T) {
	_, m, _, _ := newTestServerWithDisposableDB(t)
	ctx := context.Background()
	root := t.TempDir()
	store := evidence.New(m.pg, nil, root)

	_, raw := testExfilKey(t)
	keyDir := t.TempDir()
	keyPath := filepath.Join(keyDir, "exfil.key")
	if err := os.WriteFile(keyPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	plaintext := []byte("sealed-plaintext-sentinel")
	engine := testExfilEngine(t, &exfilRecorder{}, root)
	result, err := engine.Transfer(ctx, "retention-artefact", plaintext)
	if err != nil {
		t.Fatalf("Transfer: %v", err)
	}
	blobPath := filepath.Join(root, "exfil", "blobs", result.SHA256[:2], result.SHA256+".bin")
	indexPath := filepath.Join(root, "exfil", "index.jsonl")
	blobBefore, err := os.ReadFile(blobPath)
	if err != nil {
		t.Fatal(err)
	}
	indexBefore, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := m.pg.PurgeRetainedRecords(ctx, time.Now().Add(-pgdb.TransientRetention), 1000); err != nil {
		t.Fatalf("PurgeRetainedRecords: %v", err)
	}
	if err := store.Collect(ctx, time.Now()); err != nil {
		t.Fatalf("evidence Collect: %v", err)
	}

	blobAfter, err := os.ReadFile(blobPath)
	if err != nil {
		t.Fatalf("sealed blob removed by retention: %v", err)
	}
	indexAfter, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatalf("exfil index removed by retention: %v", err)
	}
	if !bytes.Equal(blobBefore, blobAfter) || !bytes.Equal(indexBefore, indexAfter) {
		t.Fatal("retention mutated the sealed blob or its index")
	}
	rawHex := []byte(hex.EncodeToString(raw))
	for name, content := range map[string][]byte{"blob": blobAfter, "index": indexAfter} {
		if bytes.Contains(content, plaintext) {
			t.Fatalf("plaintext present in sealed %s", name)
		}
		if bytes.Contains(content, raw) || bytes.Contains(content, rawHex) {
			t.Fatalf("key material present in sealed %s", name)
		}
	}

	storedKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	recoveredKey, err := newExfilKey(storedKey)
	if err != nil {
		t.Fatalf("recovery key rejected: %v", err)
	}
	opened, err := recoveredKey.Open(blobAfter)
	if err != nil {
		t.Fatalf("recovered key cannot open sealed blob: %v", err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatal("recovered plaintext mismatch")
	}
	wrongKey, err := newExfilKey(bytes.Repeat([]byte{0x11}, exfilKeySize))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrongKey.Open(blobAfter); err == nil {
		t.Fatal("wrong key opened the sealed blob")
	}

	task, err := m.pg.CreateTask("retention archive fixture", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteTask(task.ID) })
	const sentinel = "archive-raw-sentinel"
	if _, err := m.pg.Exec(`INSERT INTO activity(exploration_id,worker,kind,detail,metadata) VALUES($1,'worker','tool',$2,$3)`,
		task.ExplorationID, sentinel, `{"detail":"`+sentinel+`"}`); err != nil {
		t.Fatal(err)
	}
	snapshot, err := m.pg.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	marshaled, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	for _, leaked := range []string{sentinel, string(plaintext), result.SHA256} {
		if strings.Contains(string(marshaled), leaked) {
			t.Fatalf("archive snapshot leaked sealed/raw material: %q", leaked)
		}
	}
	blobFinal, err := os.ReadFile(blobPath)
	if err != nil || !bytes.Equal(blobBefore, blobFinal) {
		t.Fatalf("archiving disturbed the sealed blob: %v", err)
	}
}
