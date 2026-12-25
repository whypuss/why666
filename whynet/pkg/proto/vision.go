package proto

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// VisionStopFrames is the number of initial handshake writes shaped with
	// random padding before switching to 100% raw zero-framing TLS direct splice.
	VisionStopFrames = 6

	// VisionMaxChunk fits cleanly inside a single 16,384B TLS 1.3 record with padding.
	VisionMaxChunk = 15800

	// visionRawMarkerPad is the sentinel padLen (with dataLen==0) signaling switch to raw splice.
	visionRawMarkerPad = 0xFFFF

	visionIdleTTL = 30 * time.Second
)

// VisionConn wraps an authenticated WhyTLS 1-to-1 net.Conn:
//   - On the client side, the first Write(p) coalesces the TypeVisionOpenTCP header AND
//     the first shaped payload chunk into ONE single TLS write (0-RTT!).
//   - The first VisionStopFrames writes on each side carry lightweight random padding
//     ([2B dataLen][2B padLen][data][pad]) to defeat TLS-in-TLS length fingerprinting.
//   - Right after frame #VisionStopFrames, it appends the 4-byte [0x00,0x00,0xFF,0xFF]
//     raw-splice marker and switches to 100% raw unframed net.Conn I/O (zero headers,
//     zero per-chunk heap allocations, zero ReorderBuffer, full Linux TCP BBR speed!).
type VisionConn struct {
	net.Conn
	r io.Reader // May be a *bufio.Reader preserving already-read pipelined bytes

	// Client-side optional lazy 0-RTT targetAddr open header.
	targetAddr string
	openSent   atomic.Bool

	// TX state (protected by writeMu until txRaw becomes true).
	writeMu    sync.Mutex
	writesSent int
	padProfile WhyTLSPadProfile
	txRaw      atomic.Bool

	// RX state (protected by readMu until rxRaw becomes true).
	readMu  sync.Mutex
	rxRaw   atomic.Bool
	rxRem   int // Remaining unread payload bytes in current shaped chunk
	rxPad   int // Trailing padding bytes to discard after rxRem hits 0
	onBytes func(tx, rx uint64)
	onClose func()
	closed  atomic.Bool
}

// NewServerVisionConn wraps an accepted WhyTLS connection after TypeVisionOpenTCP has been read.
func NewServerVisionConn(conn net.Conn, r io.Reader) *VisionConn {
	if r == nil {
		r = conn
	}
	vc := &VisionConn{
		Conn:       conn,
		r:          r,
		padProfile: DefaultWhyTLSPadProfile(),
	}
	vc.openSent.Store(true)
	return vc
}

// NewClientVisionConn wraps a pre-warmed WhyTLS connection for a 0-RTT direct stream to targetAddr.
func NewClientVisionConn(conn net.Conn, r io.Reader, targetAddr string, onBytes func(tx, rx uint64)) *VisionConn {
	if r == nil {
		r = conn
	}
	return &VisionConn{
		Conn:       conn,
		r:          r,
		targetAddr: targetAddr,
		padProfile: DefaultWhyTLSPadProfile(),
		onBytes:    onBytes,
	}
}

// SetPadProfile configures the per-session dynamic Anti-TLS-in-TLS shaping profile.
func (v *VisionConn) SetPadProfile(p WhyTLSPadProfile) {
	v.writeMu.Lock()
	if p.StopFrames > 0 {
		v.padProfile = p
	}
	v.writeMu.Unlock()
}

// NeedHandshake reports whether the 0-RTT TypeVisionOpenTCP header has not yet been written.
func (v *VisionConn) NeedHandshake() bool {
	return !v.openSent.Load()
}

func encodeVisionOpenFrame(targetAddr string) ([]byte, error) {
	enc, err := EncodeAddr(targetAddr)
	if err != nil {
		return nil, err
	}
	padLen := 32 + RandIntn(97)
	padded := WrapPaddedPayload(enc, padLen)
	buf := make([]byte, HeaderSize+len(padded))
	buf[0] = Version2
	buf[1] = TypeVisionOpenTCP
	buf[2] = FlagHighPrio | FlagPadded
	// StreamID=0, Seq=0
	binary.BigEndian.PutUint32(buf[11:15], uint32(len(padded)))
	copy(buf[HeaderSize:], padded)
	return buf, nil
}

func (v *VisionConn) ensureOpenSent() error {
	if v.openSent.Load() {
		return nil
	}
	v.writeMu.Lock()
	defer v.writeMu.Unlock()
	if v.openSent.Load() {
		return nil
	}
	hdr, err := encodeVisionOpenFrame(v.targetAddr)
	if err != nil {
		return err
	}
	if _, err := v.Conn.Write(hdr); err != nil {
		return err
	}
	v.openSent.Store(true)
	return nil
}

func (v *VisionConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	// Fast path: already in 100% raw zero-framing direct splice mode!
	if v.txRaw.Load() {
		n, err := v.Conn.Write(p)
		if n > 0 && v.onBytes != nil {
			v.onBytes(uint64(n), 0)
		}
		return n, err
	}

	v.writeMu.Lock()
	defer v.writeMu.Unlock()
	if v.txRaw.Load() {
		n, err := v.Conn.Write(p)
		if n > 0 && v.onBytes != nil {
			v.onBytes(uint64(n), 0)
		}
		return n, err
	}

	var openPrefix []byte
	if !v.openSent.Load() {
		var err error
		openPrefix, err = encodeVisionOpenFrame(v.targetAddr)
		if err != nil {
			return 0, err
		}
	}

	prof := v.padProfile
	stopFrames := int(prof.StopFrames)
	if stopFrames <= 0 {
		stopFrames = VisionStopFrames
	}
	minPad := prof.MinPad
	maxPad := prof.MaxPad
	if minPad <= 0 {
		minPad = 48
	}
	if maxPad <= minPad {
		maxPad = minPad + 192
	}

	totalWritten := 0
	for len(p) > 0 && !v.txRaw.Load() {
		n := len(p)
		if n > VisionMaxChunk {
			n = VisionMaxChunk
		}
		// AnyTLS-grade Anti-TLS-in-TLS record splitting:
		// Split initial handshake-sized writes (inner TLS ClientHello 350..2400B on write #0,
		// or server ServerHello+Certificate bursts 1200..6500B on writes #0..2) into two
		// uneven outer TLS 1.3 records so ML record-length classifiers cannot fingerprint TLS-in-TLS!
		if prof.SplitFirst && ((v.writesSent == 0 && n >= 350 && n <= 2400) || (v.writesSent <= 2 && n >= 1200 && n <= 6500)) {
			pct := 25 + RandIntn(41) // 25%..65% uneven split
			splitAt := (n * pct) / 100
			if splitAt >= 64 && n-splitAt >= 64 {
				n = splitAt
			}
		}

		padLen := 0
		if n <= 6500 {
			padLen = minPad + RandIntn(maxPad-minPad+1)
			if padLen > 1024 {
				padLen = 1024
			}
		}
		v.writesSent++
		switchToRaw := v.writesSent >= stopFrames
		markerLen := 0
		if switchToRaw {
			markerLen = 4
		}

		frameLen := len(openPrefix) + 4 + n + padLen + markerLen
		buf := make([]byte, frameLen)
		off := 0
		if len(openPrefix) > 0 {
			copy(buf[off:], openPrefix)
			off += len(openPrefix)
			openPrefix = nil
		}
		binary.BigEndian.PutUint16(buf[off:off+2], uint16(n))
		binary.BigEndian.PutUint16(buf[off+2:off+4], uint16(padLen))
		off += 4
		copy(buf[off:off+n], p[:n])
		off += n
		if padLen > 0 {
			_, _ = rand.Read(buf[off : off+padLen])
			off += padLen
		}
		if switchToRaw {
			buf[off] = 0
			buf[off+1] = 0
			buf[off+2] = 0xFF
			buf[off+3] = 0xFF
		}

		if _, err := v.Conn.Write(buf); err != nil {
			return totalWritten, err
		}
		v.openSent.Store(true)
		if switchToRaw {
			v.txRaw.Store(true)
		} else if v.writesSent == 1 && prof.ChaffProb > 0 && RandIntn(100) < prof.ChaffProb {
			// Optional 0-data decoy padding record (100% wire-compatible with VisionConn.Read).
			chaffLen := 32 + RandIntn(161)
			chaff := make([]byte, 4+chaffLen)
			binary.BigEndian.PutUint16(chaff[2:4], uint16(chaffLen))
			_, _ = rand.Read(chaff[4:])
			_, _ = v.Conn.Write(chaff)
		}
		totalWritten += n
		p = p[n:]
	}

	if len(p) > 0 {
		n, err := v.Conn.Write(p)
		totalWritten += n
		if totalWritten > 0 && v.onBytes != nil {
			v.onBytes(uint64(totalWritten), 0)
		}
		return totalWritten, err
	}
	if totalWritten > 0 && v.onBytes != nil {
		v.onBytes(uint64(totalWritten), 0)
	}
	return totalWritten, nil
}

func (v *VisionConn) Read(p []byte) (int, error) {
	// Fast path: already in 100% raw zero-framing direct splice mode!
	if v.rxRaw.Load() {
		n, err := v.r.Read(p)
		if n > 0 && v.onBytes != nil {
			v.onBytes(0, uint64(n))
		}
		return n, err
	}

	// Ensure 0-RTT open header is flushed if caller is a server-speaks-first protocol.
	if !v.openSent.Load() {
		if err := v.ensureOpenSent(); err != nil {
			return 0, err
		}
	}

	v.readMu.Lock()
	defer v.readMu.Unlock()

	for {
		if v.rxRaw.Load() {
			n, err := v.r.Read(p)
			if n > 0 && v.onBytes != nil {
				v.onBytes(0, uint64(n))
			}
			return n, err
		}
		if v.rxRem > 0 {
			lim := len(p)
			if lim > v.rxRem {
				lim = v.rxRem
			}
			n, err := v.r.Read(p[:lim])
			v.rxRem -= n
			if v.rxRem == 0 && v.rxPad > 0 {
				var discard [512]byte
				for v.rxPad > 0 {
					d := v.rxPad
					if d > len(discard) {
						d = len(discard)
					}
					if _, derr := io.ReadFull(v.r, discard[:d]); derr != nil {
						if n > 0 {
							return n, nil
						}
						return 0, derr
					}
					v.rxPad -= d
				}
			}
			if n > 0 && v.onBytes != nil {
				v.onBytes(0, uint64(n))
			}
			return n, err
		}

		var hdr [4]byte
		if _, err := io.ReadFull(v.r, hdr[:]); err != nil {
			return 0, err
		}
		dataLen := int(binary.BigEndian.Uint16(hdr[0:2]))
		padLen := int(binary.BigEndian.Uint16(hdr[2:4]))
		if dataLen == 0 && padLen == visionRawMarkerPad {
			v.rxRaw.Store(true)
			continue
		}
		if dataLen == 0 {
			if padLen > 4096 {
				return 0, errors.New("whytls vision invalid pad length")
			}
			if padLen > 0 {
				var discard [512]byte
				rem := padLen
				for rem > 0 {
					d := rem
					if d > len(discard) {
						d = len(discard)
					}
					if _, err := io.ReadFull(v.r, discard[:d]); err != nil {
						return 0, err
					}
					rem -= d
				}
			}
			continue
		}
		if padLen > 4096 {
			return 0, fmt.Errorf("whytls vision invalid chunk pad: %d", padLen)
		}
		v.rxRem = dataLen
		v.rxPad = padLen
	}
}

// SetOnClose registers a callback invoked once when the VisionConn closes.
func (v *VisionConn) SetOnClose(fn func()) {
	v.onClose = fn
}

func (v *VisionConn) CloseWrite() error {
	if cw, ok := v.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (v *VisionConn) Close() error {
	if v.closed.CompareAndSwap(false, true) && v.onClose != nil {
		v.onClose()
	}
	return v.Conn.Close()
}

type visionIdleEntry struct {
	conn      net.Conn
	createdAt time.Time
}

// VisionPool maintains pre-warmed Ghost-Gate-authenticated WhyTLS TLS 1.3 connections
// so WhyTLS-Vision streams launch in 0-RTT with zero extra handshake latency.
type VisionPool struct {
	mu      sync.Mutex
	idle    []visionIdleEntry
	maxIdle int
	dialFn  func(ctx context.Context) (net.Conn, error)
	dialing atomic.Int32
	closed  atomic.Bool
}

// NewVisionPool constructs a bounded pool of pre-warmed WhyTLS connections.
func NewVisionPool(maxIdle int, dialFn func(ctx context.Context) (net.Conn, error)) *VisionPool {
	if maxIdle < 1 {
		maxIdle = 1
	}
	return &VisionPool{
		maxIdle: maxIdle,
		dialFn:  dialFn,
	}
}

func (p *VisionPool) pruneLocked() {
	now := time.Now()
	kept := p.idle[:0]
	for _, e := range p.idle {
		if now.Sub(e.createdAt) < visionIdleTTL {
			kept = append(kept, e)
		} else {
			_ = e.conn.Close()
		}
	}
	p.idle = kept
}

// Len returns the number of fresh idle connections currently ready in the pool.
func (p *VisionPool) Len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pruneLocked()
	return len(p.idle)
}

// Acquire returns a fresh, live pre-warmed WhyTLS connection in 0ms, or nil if empty.
func (p *VisionPool) Acquire() net.Conn {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pruneLocked()
	for len(p.idle) > 0 {
		last := p.idle[len(p.idle)-1]
		p.idle = p.idle[:len(p.idle)-1]
		if isConnAlive(last.conn) {
			return last.conn
		}
		_ = last.conn.Close()
	}
	return nil
}

// Prewarm asynchronously dials up to target idle connections (capped by maxIdle).
func (p *VisionPool) Prewarm(ctx context.Context, target int) {
	if p.closed.Load() {
		return
	}
	if target > p.maxIdle {
		target = p.maxIdle
	}
	have := p.Len()
	inFlight := int(p.dialing.Load())
	need := target - (have + inFlight)
	if need <= 0 {
		return
	}
	for i := 0; i < need; i++ {
		p.dialing.Add(1)
		go func() {
			defer p.dialing.Add(-1)
			dctx, cancel := context.WithTimeout(ctx, 6*time.Second)
			defer cancel()
			conn, err := p.dialFn(dctx)
			if err != nil {
				return
			}
			p.mu.Lock()
			if p.closed.Load() || len(p.idle) >= p.maxIdle {
				p.mu.Unlock()
				_ = conn.Close()
				return
			}
			p.idle = append(p.idle, visionIdleEntry{conn: conn, createdAt: time.Now()})
			p.mu.Unlock()
		}()
	}
}

// CloseAll closes all idle pooled connections and prevents further prewarming.
func (p *VisionPool) CloseAll() {
	p.closed.Store(true)
	p.mu.Lock()
	idle := p.idle
	p.idle = nil
	p.mu.Unlock()
	for _, e := range idle {
		_ = e.conn.Close()
	}
}
