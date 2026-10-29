package server

import (
	"bytes"
	"context"
	"testing"
)

func TestExfilChunkSplitAndReassemblyOutOfOrder(t *testing.T) {
	data := []byte("abcdefghijklmnopqrstuvwxyz0123456789")
	chunks, err := SplitExfilChunks(data, 7)
	if err != nil {
		t.Fatalf("SplitExfilChunks: %v", err)
	}
	if len(chunks) != 6 {
		t.Fatalf("chunks = %d, want 6", len(chunks))
	}
	receiver, err := NewExfilReassembler(len(chunks))
	if err != nil {
		t.Fatalf("NewExfilReassembler: %v", err)
	}
	// Deliver out of order, then replay one chunk as a retry.
	for _, i := range []int{3, 0, 5, 1, 4, 2, 3} {
		if err := receiver.Add(chunks[i]); err != nil {
			t.Fatalf("Add(%d): %v", i, err)
		}
	}
	got, err := receiver.Assemble()
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("reassembled %q, want %q", got, data)
	}
}

func TestExfilChunkDroppedChunkRetry(t *testing.T) {
	chunks, err := SplitExfilChunks([]byte("0123456789abcdef"), 4)
	if err != nil {
		t.Fatalf("SplitExfilChunks: %v", err)
	}
	receiver, _ := NewExfilReassembler(len(chunks))
	for _, i := range []int{0, 3} {
		if err := receiver.Add(chunks[i]); err != nil {
			t.Fatalf("Add(%d): %v", i, err)
		}
	}
	if missing := receiver.Missing(); len(missing) != 2 || missing[0] != 1 || missing[1] != 2 {
		t.Fatalf("missing = %v, want [1 2]", missing)
	}
	if batch := receiver.NextRetry(1); len(batch) != 1 || batch[0] != 1 {
		t.Fatalf("NextRetry(1) = %v, want [1]", batch)
	}
	for _, idx := range receiver.Missing() {
		if err := receiver.Add(chunks[idx]); err != nil {
			t.Fatalf("retry Add(%d): %v", idx, err)
		}
	}
	got, err := receiver.Assemble()
	if err != nil {
		t.Fatalf("Assemble after retry: %v", err)
	}
	if string(got) != "0123456789abcdef" {
		t.Fatalf("reassembled %q", got)
	}
}

func TestExfilEngineRetriesDroppedChunk(t *testing.T) {
	dir := t.TempDir()
	recorder := &exfilRecorder{failures: map[int]int{1: 1}}
	engine := testExfilEngine(t, recorder, dir)
	plaintext := bytes.Repeat([]byte("sensitive-but-never-returned"), 9)
	result, err := engine.Transfer(context.Background(), "artefact-1", plaintext)
	if err != nil {
		t.Fatalf("Transfer: %v", err)
	}
	if result.Retries != 1 {
		t.Fatalf("retries = %d, want 1", result.Retries)
	}
	if len(recorder.packets) != result.Chunks {
		t.Fatalf("delivered %d packets, want %d", len(recorder.packets), result.Chunks)
	}
	receiver, _ := NewExfilReassembler(result.Chunks)
	for _, pkt := range recorder.packets {
		if err := receiver.Add(ExfilChunk{Index: pkt.ChunkIndex, Total: pkt.ChunkTotal, Data: pkt.Data}); err != nil {
			t.Fatalf("receiver.Add: %v", err)
		}
	}
	sealed, err := receiver.Assemble()
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}
	opened, err := engine.Key.Open(sealed)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatal("round trip did not recover the artefact")
	}
}
