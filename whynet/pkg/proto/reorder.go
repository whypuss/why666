package proto

import (
	"errors"
	"io"
	"os"
	"sync"
	"time"
)

const (
	// MaxReorderWindow is the default hard cap on buffered out-of-order chunks.
	// The effective value is also bounded by MaxReorderBytes so a single stream
	// can never hold tens of megabytes of reassembly state.
	MaxReorderWindow = 256
)

var (
	ErrReorderOverflow = errors.New("reorder buffer window exceeded")

	// MaxReorderBytes is the per-stream byte budget for out-of-order chunks.
	// It defaults to 1MiB and is lowered automatically on memory-constrained
	// routers / NAT VPS instances (see SetReorderBudget).
	MaxReorderBytes = 1 << 20

	// MaxReorderChunks is the per-stream chunk-count budget.
	MaxReorderChunks = MaxReorderWindow
)

var reorderBudgetOnce sync.Once

// SetReorderBudget tunes the out-of-order reassembly limits once at startup
// with values derived from the host's available memory (race-free under concurrent sessions).
func SetReorderBudget(maxBytes, maxChunks int) {
	reorderBudgetOnce.Do(func() {
		if maxBytes > 0 {
			MaxReorderBytes = maxBytes
		}
		if maxChunks > 0 {
			MaxReorderChunks = maxChunks
		}
	})
}

// ReorderBuffer reassembles ordered stream chunks arriving out-of-order across
// multiple transport lanes (TLS + UDP) and deduplicates identical sequence numbers
// produced by redundant/racing transmission modes.
//
// Push takes ownership of the supplied slice: callers must not reuse it. This
// removes a full payload copy on the out-of-order path.
type ReorderBuffer struct {
	mu       sync.Mutex
	cond     *sync.Cond
	nextSeq  uint32
	pending  map[uint32][]byte
	pendingN int
	ready    [][]byte
	cur      []byte

	finSet   bool
	finSeq   uint32
	closed   bool
	err      error
	readDL   time.Time
	dlTimer  *time.Timer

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
// The buffer takes ownership of data.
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
	if seq-rb.nextSeq >= uint32(MaxReorderChunks) || rb.pendingN >= MaxReorderChunks {
		return ErrReorderOverflow
	}
	if rb.pendingN > 0 && rb.pendingBytesLocked()+len(data) > MaxReorderBytes {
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

	rb.OutOfOrder++
	rb.pending[seq] = data
	rb.pendingN++
	return nil
}

func (rb *ReorderBuffer) pendingBytesLocked() int {
	total := 0
	for _, chunk := range rb.pending {
		total += len(chunk)
	}
	return total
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
	if rb.dlTimer != nil {
		rb.dlTimer.Stop()
		rb.dlTimer = nil
	}
	rb.closed = true
	if err == nil {
		err = io.EOF
	}
	rb.err = err
	rb.pending = map[uint32][]byte{}
	rb.pendingN = 0
	rb.cond.Broadcast()
}

func (rb *ReorderBuffer) drainLocked() {
	for {
		chunk, ok := rb.pending[rb.nextSeq]
		if !ok {
			break
		}
		delete(rb.pending, rb.nextSeq)
		rb.pendingN--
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

// Buffered reports how many bytes are currently queued for the reader.
func (rb *ReorderBuffer) Buffered() int {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	n := len(rb.cur)
	for _, chunk := range rb.ready {
		n += len(chunk)
	}
	return n
}

// SetReadDeadline sets the deadline for future and currently-blocked Read calls.
// A zero value for t means Read will not time out.
func (rb *ReorderBuffer) SetReadDeadline(t time.Time) {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if rb.dlTimer != nil {
		rb.dlTimer.Stop()
		rb.dlTimer = nil
	}
	rb.readDL = t
	if !t.IsZero() {
		wait := time.Until(t)
		if wait <= 0 {
			rb.cond.Broadcast()
			return
		}
		rb.dlTimer = time.AfterFunc(wait, func() {
			rb.mu.Lock()
			rb.cond.Broadcast()
			rb.mu.Unlock()
		})
	}
	rb.cond.Broadcast()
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
		if !rb.readDL.IsZero() && !time.Now().Before(rb.readDL) {
			return 0, os.ErrDeadlineExceeded
		}
		rb.cond.Wait()
	}
}
