package server

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
)

// Bounds keep one artefact and its transfer under reviewable limits.
const (
	exfilMaxChunkSize = 64 * 1024
	exfilMaxChunks    = 4096
	exfilMaxRetries   = 3
)

// ExfilChunk is one ordered slice of a sealed artefact. Data is already
// encrypted; the sender never sees plaintext once the artefact is sealed.
type ExfilChunk struct {
	Index int
	Total int
	Data  []byte
}

// SplitExfilChunks cuts data into fixed-size chunks. The final chunk is short;
// an empty input is refused because there is nothing to transfer.
func SplitExfilChunks(data []byte, size int) ([]ExfilChunk, error) {
	if len(data) == 0 {
		return nil, errors.New("exfil chunk: empty artefact")
	}
	if size <= 0 || size > exfilMaxChunkSize {
		return nil, fmt.Errorf("exfil chunk: size %d out of range 1..%d", size, exfilMaxChunkSize)
	}
	total := (len(data) + size - 1) / size
	if total > exfilMaxChunks {
		return nil, fmt.Errorf("exfil chunk: %d chunks exceeds the %d bound", total, exfilMaxChunks)
	}
	out := make([]ExfilChunk, 0, total)
	for i := 0; i < total; i++ {
		start := i * size
		end := start + size
		if end > len(data) {
			end = len(data)
		}
		out = append(out, ExfilChunk{Index: i, Total: total, Data: append([]byte(nil), data[start:end]...)})
	}
	return out, nil
}

// ExfilReassembler collects chunks in any order, de-duplicates retries and
// reports which chunks are still missing.
type ExfilReassembler struct {
	total    int
	chunks   map[int][]byte
	received int
}

// NewExfilReassembler prepares a receiver for total chunks.
func NewExfilReassembler(total int) (*ExfilReassembler, error) {
	if total <= 0 || total > exfilMaxChunks {
		return nil, fmt.Errorf("exfil chunk: total %d out of range 1..%d", total, exfilMaxChunks)
	}
	return &ExfilReassembler{total: total, chunks: make(map[int][]byte, total)}, nil
}

// Add stores one chunk. A repeated index is accepted when its bytes match (a
// retry), but a conflicting retry is rejected rather than silently overwriting.
func (r *ExfilReassembler) Add(c ExfilChunk) error {
	if r == nil {
		return errors.New("exfil chunk: nil reassembler")
	}
	if c.Total != r.total {
		return fmt.Errorf("exfil chunk: chunk declares %d total, receiver expects %d", c.Total, r.total)
	}
	if c.Index < 0 || c.Index >= r.total {
		return fmt.Errorf("exfil chunk: index %d out of range 0..%d", c.Index, r.total-1)
	}
	if len(c.Data) == 0 {
		return fmt.Errorf("exfil chunk: index %d has no data", c.Index)
	}
	if existing, ok := r.chunks[c.Index]; ok {
		if !bytes.Equal(existing, c.Data) {
			return fmt.Errorf("exfil chunk: index %d retried with different bytes", c.Index)
		}
		return nil
	}
	r.chunks[c.Index] = append([]byte(nil), c.Data...)
	r.received++
	return nil
}

// Complete reports whether every index has arrived.
func (r *ExfilReassembler) Complete() bool { return r != nil && r.received == r.total }

// Missing lists the indices still needed, ascending.
func (r *ExfilReassembler) Missing() []int {
	if r == nil {
		return nil
	}
	out := make([]int, 0, r.total-r.received)
	for i := 0; i < r.total; i++ {
		if _, ok := r.chunks[i]; !ok {
			out = append(out, i)
		}
	}
	return out
}

// NextRetry returns at most limit missing indices, ascending, so a receiver can
// request a bounded retry batch instead of the whole artefact.
func (r *ExfilReassembler) NextRetry(limit int) []int {
	missing := r.Missing()
	if limit > 0 && len(missing) > limit {
		missing = missing[:limit]
	}
	return missing
}

// Assemble returns the ordered bytes once every chunk is present.
func (r *ExfilReassembler) Assemble() ([]byte, error) {
	if r == nil {
		return nil, errors.New("exfil chunk: nil reassembler")
	}
	missing := r.Missing()
	if len(missing) > 0 {
		sort.Ints(missing)
		return nil, fmt.Errorf("exfil chunk: still missing indices %v", missing)
	}
	var out bytes.Buffer
	for i := 0; i < r.total; i++ {
		out.Write(r.chunks[i])
	}
	return out.Bytes(), nil
}
