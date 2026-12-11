package transport

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/whypuss/why666/whynet/pkg/proto"
)

// LaneKind identifies the underlying transport plane.
type LaneKind string

const (
	LaneTLS LaneKind = "tls"
	LaneUDP LaneKind = "udp"
)

// LaneStats captures real-time telemetry for a single transport lane.
type LaneStats struct {
	Kind      LaneKind      `json:"kind"`
	Healthy   bool          `json:"healthy"`
	RTT       time.Duration `json:"rtt_ns"`
	Jitter    time.Duration `json:"jitter_ns"`
	InFlight  int64         `json:"in_flight_bytes"`
	BytesTx   uint64        `json:"bytes_tx"`
	BytesRx   uint64        `json:"bytes_rx"`
	FramesTx  uint64        `json:"frames_tx"`
	FramesRx  uint64        `json:"frames_rx"`
}

// Lane wraps a single bidirectional WhyNet transport connection (TLS or QUIC/UDP).
type Lane struct {
	Kind     LaneKind
	rwc      io.ReadWriteCloser
	quicConn *quic.Conn     // Optional: non-nil for QUIC/UDP lanes to enable RFC 9221 Datagrams
	pktConn  net.PacketConn // Optional: owned client UDP PacketConn closed on lane teardown

	writeMu sync.Mutex

	healthy  atomic.Bool
	closed   atomic.Bool
	rttNs    atomic.Int64
	jitterNs atomic.Int64
	inFlight atomic.Int64
	bytesTx  atomic.Uint64
	bytesRx  atomic.Uint64
	framesTx atomic.Uint64
	framesRx atomic.Uint64
	lastSeen atomic.Int64
}

// NewLane creates a healthy transport lane.
func NewLane(kind LaneKind, rwc io.ReadWriteCloser, qconn *quic.Conn) *Lane {
	l := &Lane{
		Kind:     kind,
		rwc:      rwc,
		quicConn: qconn,
	}
	l.healthy.Store(true)
	// Seed initial RTT estimate slightly favoring UDP until real PING probes arrive.
	if kind == LaneUDP {
		l.rttNs.Store(int64(20 * time.Millisecond))
	} else {
		l.rttNs.Store(int64(25 * time.Millisecond))
	}
	l.lastSeen.Store(time.Now().UnixNano())
	return l
}

func (l *Lane) IsHealthy() bool {
	return l != nil && l.healthy.Load() && !l.closed.Load()
}

func (l *Lane) MarkUnhealthy() {
	if l != nil {
		l.healthy.Store(false)
	}
}

// SetPacketConn attaches an owned client PacketConn to be closed when the lane closes.
func (l *Lane) SetPacketConn(pc net.PacketConn) {
	if l != nil {
		l.pktConn = pc
	}
}

func (l *Lane) Close() error {
	if l == nil {
		return nil
	}
	if !l.closed.CompareAndSwap(false, true) {
		return nil
	}
	l.healthy.Store(false)
	err := l.rwc.Close()
	if l.quicConn != nil {
		_ = l.quicConn.CloseWithError(0, "lane closed")
	}
	if l.pktConn != nil {
		_ = l.pktConn.Close()
	}
	return err
}

func (l *Lane) IdleDuration() time.Duration {
	if l == nil {
		return time.Hour
	}
	last := l.lastSeen.Load()
	if last <= 0 {
		return 0
	}
	return time.Since(time.Unix(0, last))
}

// WriteFrame writes a WhyNet frame atomically on this lane and updates telemetry.
func (l *Lane) WriteFrame(f *proto.Frame) error {
	if !l.IsHealthy() {
		return io.ErrClosedPipe
	}
	sz := int64(proto.HeaderSize + len(f.Payload))
	l.inFlight.Add(sz)
	defer l.inFlight.Add(-sz)

	l.writeMu.Lock()
	if wd, ok := l.rwc.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = wd.SetWriteDeadline(time.Now().Add(6 * time.Second))
	}
	err := proto.WriteFrame(l.rwc, f)
	if wd, ok := l.rwc.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = wd.SetWriteDeadline(time.Time{})
	}
	l.writeMu.Unlock()

	if err != nil {
		l.healthy.Store(false)
		_ = l.Close()
		return err
	}
	l.bytesTx.Add(uint64(sz))
	l.framesTx.Add(1)
	return nil
}

// ReadFrame reads the next WhyNet frame from this lane.
func (l *Lane) ReadFrame() (*proto.Frame, error) {
	f, err := proto.ReadFrame(l.rwc)
	if err != nil {
		l.healthy.Store(false)
		return nil, err
	}
	l.bytesRx.Add(uint64(proto.HeaderSize + len(f.Payload)))
	l.framesRx.Add(1)
	l.lastSeen.Store(time.Now().UnixNano())
	return f, nil
}

// RecordRTT updates EWMA RTT and jitter from a PING/PONG sample.
func (l *Lane) RecordRTT(sample time.Duration) {
	if sample <= 0 {
		sample = 100 * time.Microsecond
	}
	prev := time.Duration(l.rttNs.Load())
	if prev <= 0 {
		l.rttNs.Store(int64(sample))
		return
	}
	// EWMA alpha = 0.25
	next := (prev*3 + sample) / 4
	diff := sample - prev
	if diff < 0 {
		diff = -diff
	}
	prevJit := time.Duration(l.jitterNs.Load())
	nextJit := (prevJit*3 + diff) / 4

	l.rttNs.Store(int64(next))
	l.jitterNs.Store(int64(nextJit))
	l.lastSeen.Store(time.Now().UnixNano())
}

// Score returns a scheduling cost (lower is better) balancing RTT, jitter, and in-flight load.
func (l *Lane) Score() float64 {
	if !l.IsHealthy() {
		return 1e18
	}
	rttMs := float64(l.rttNs.Load()) / float64(time.Millisecond)
	if rttMs < 0.2 {
		rttMs = 0.2
	}
	jitMs := float64(l.jitterNs.Load()) / float64(time.Millisecond)
	inFlightKB := float64(l.inFlight.Load()) / 1024.0
	// Cost = RTT + 0.5*Jitter + 0.08ms per KB currently queued in flight
	return rttMs + 0.5*jitMs + inFlightKB*0.08
}

// SendDatagram sends an unreliable UDP datagram over QUIC (RFC 9221) if supported.
func (l *Lane) SendDatagram(b []byte) error {
	if !l.IsHealthy() || l.quicConn == nil {
		return io.ErrClosedPipe
	}
	err := l.quicConn.SendDatagram(b)
	if err == nil {
		l.bytesTx.Add(uint64(len(b)))
		l.framesTx.Add(1)
	}
	return err
}

// ReceiveDatagram reads an unreliable UDP datagram over QUIC.
func (l *Lane) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	if l.quicConn == nil {
		return nil, io.ErrClosedPipe
	}
	b, err := l.quicConn.ReceiveDatagram(ctx)
	if err == nil {
		l.bytesRx.Add(uint64(len(b)))
		l.framesRx.Add(1)
		l.lastSeen.Store(time.Now().UnixNano())
	}
	return b, err
}

func (l *Lane) HasDatagrams() bool {
	return l != nil && l.quicConn != nil && l.IsHealthy()
}

func (l *Lane) Stats() LaneStats {
	if l == nil {
		return LaneStats{}
	}
	return LaneStats{
		Kind:     l.Kind,
		Healthy:  l.IsHealthy(),
		RTT:      time.Duration(l.rttNs.Load()),
		Jitter:   time.Duration(l.jitterNs.Load()),
		InFlight: l.inFlight.Load(),
		BytesTx:  l.bytesTx.Load(),
		BytesRx:  l.bytesRx.Load(),
		FramesTx: l.framesTx.Load(),
		FramesRx: l.framesRx.Load(),
	}
}

// DefaultQUICConfig returns a high-throughput, stealth-tuned QUIC configuration:
// - InitialPacketSize 1200 fits cleanly inside 1500 MTU with our 19-byte StealthPacketConn wrapper
// - Large receive windows (8-64 MiB) maximize international high-BDP throughput
// - KeepAlivePeriod disabled so jittered application probes avoid periodic QUIC PING signatures
func DefaultQUICConfig() *quic.Config {
	return &quic.Config{
		HandshakeIdleTimeout:           10 * time.Second,
		MaxIdleTimeout:                 60 * time.Second,
		KeepAlivePeriod:                0,
		InitialPacketSize:              1200,
		InitialStreamReceiveWindow:     8 * 1024 * 1024,  // 8 MiB
		MaxStreamReceiveWindow:         32 * 1024 * 1024, // 32 MiB
		InitialConnectionReceiveWindow: 16 * 1024 * 1024, // 16 MiB
		MaxConnectionReceiveWindow:     64 * 1024 * 1024, // 64 MiB
		EnableDatagrams:                true,
	}
}
