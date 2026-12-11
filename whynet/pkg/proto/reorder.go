package proto

import (
	"errors"
	"io"
	"sync"
)

const (
	// MaxReorderWindow limits how many out-of-order chunks can be buffered per stream.
	MaxReorderWindow = 2048
)

var ErrReorderOverflow = errors.New("reorder buffer window exceeded")

// ReorderBuffer reassembles ordered stream chunks arriving out-of-order across
// multiple transport lanes (TLS + UDP) and deduplicates identical sequence numbers
// produced by redundant/racing transmission modes.
type ReorderBuffer struct {
	mu      sync.Mutex
	cond    *sync.Cond
	nextSeq uint32
	pending map[uint32][]byte
	ready   [][]byte
	cur     []byte

	finSet bool
	finSeq uint32
	closed bool
	err    error

	// Telemetry counters
	Duplicates uint64
	OutOfOrder uint64
}

// NewReorderBuffer creates a new per-stream reorder buffer starting at Seq 1.
func NewReorderBuffer() *ReorderBuffer {
	rb := &ReorderBuffer{
		nextSeq: 1,
		pending: make(map[uint32][]byte),
	}
	rb.cond = sync.NewCond(&rb.mu)
	return rb
}

// Push inserts a DATA chunk with sequence number seq (>= 1).
// Duplicate or already-delivered sequences are silently ignored.
func (rb *ReorderBuffer) Push(seq uint32, data []byte) error {
	rb.mu.Lock()
	defer rb.mu.Unlock()

	if rb.closed {
		return io.ErrClosedPipe
	}
	if seq == 0 {
		return nil
	}
	if seq < rb.nextSeq {
		rb.Duplicates++
		return nil
	}
	if _, exists := rb.pending[seq]; exists {
		rb.Duplicates++
		return nil
	}
	if seq-rb.nextSeq >= MaxReorderWindow {
		return ErrReorderOverflow
	}

	if seq == rb.nextSeq {
		if len(data) > 0 {
			rb.ready = append(rb.ready, data)
		}
		rb.nextSeq++
		rb.drainLocked()
		rb.cond.Broadcast()
		return nil
	}

	cp := make([]byte, len(data))
	copy(cp, data)
	rb.OutOfOrder++
	rb.pending[seq] = cp
	return nil
}

// PushFin marks the final sequence number for EOF.
// When all chunks with seq < finSeq have been delivered, Read returns io.EOF.
func (rb *ReorderBuffer) PushFin(finSeq uint32) {
	rb.mu.Lock()
	defer rb.mu.Unlock()

	if !rb.finSet || finSeq < rb.finSeq {
		rb.finSet = true
		rb.finSeq = finSeq
	}
	rb.drainLocked()
	rb.cond.Broadcast()
}

// CloseWithError immediately terminates waiting Readers with err.
func (rb *ReorderBuffer) CloseWithError(err error) {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if rb.closed {
		return
	}
	rb.closed = true
	if err == nil {
		err = io.EOF
	}
	rb.err = err
	rb.cond.Broadcast()
}

func (rb *ReorderBuffer) drainLocked() {
	for {
		chunk, ok := rb.pending[rb.nextSeq]
		if !ok {
			break
		}
		delete(rb.pending, rb.nextSeq)
		if len(chunk) > 0 {
			rb.ready = append(rb.ready, chunk)
		}
		rb.nextSeq++
	}
}

// Stats returns thread-safe deduplication and out-of-order reassembly counts.
func (rb *ReorderBuffer) Stats() (duplicates, outOfOrder uint64) {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	return rb.Duplicates, rb.OutOfOrder
}

// Read implements io.Reader, delivering contiguous, deduplicated stream bytes.
func (rb *ReorderBuffer) Read(p []byte) (int, error) {
	rb.mu.Lock()
	defer rb.mu.Unlock()

	for {
		if len(rb.cur) > 0 {
			n := copy(p, rb.cur)
			rb.cur = rb.cur[n:]
			return n, nil
		}
		if len(rb.ready) > 0 {
			rb.cur = rb.ready[0]
			rb.ready[0] = nil
			rb.ready = rb.ready[1:]
			continue
		}
		if rb.finSet && rb.nextSeq >= rb.finSeq {
			return 0, io.EOF
		}
		if rb.closed {
			return 0, rb.err
		}
		rb.cond.Wait()
	}
}
