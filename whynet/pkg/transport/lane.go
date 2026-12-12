package transport

import (
	"bufio"
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/congestion"
	bbr2 "github.com/sagernet/sing-quic/congestion_meta2"
	hycong "github.com/sagernet/sing-quic/hysteria/congestion"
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

// Lane wraps a single bidirectional WhyNet transport connection (WhyTLS or WhyUDP/QUIC).
type Lane struct {
	Kind     LaneKind
	rwc      io.ReadWriteCloser
	bw       *bufio.Writer  // 128 KiB coalescing writer for WhyTLS (eliminates 16KB+21B TLS record tail fragments)
	quicConn *quic.Conn     // Optional: non-nil for WhyUDP/QUIC lanes (enables native multi-stream & RFC 9221 Datagrams)
	pktConn  net.PacketConn // Optional: owned client UDP PacketConn closed on lane teardown

	writeMu sync.Mutex

	healthy        atomic.Bool
	closed         atomic.Bool
	activeStreams  atomic.Int32
	rttNs          atomic.Int64
	minRttNs       atomic.Int64
	rttSamples     atomic.Uint32
	inflatedStreak atomic.Int32
	jitterNs       atomic.Int64
	inFlight       atomic.Int64
	bytesTx        atomic.Uint64
	bytesRx        atomic.Uint64
	framesTx       atomic.Uint64
	framesRx       atomic.Uint64
	lastSeen       atomic.Int64
	lastDataNano   atomic.Int64
}

// NewLane creates a healthy transport lane.
func NewLane(kind LaneKind, rwc io.ReadWriteCloser, qconn *quic.Conn) *Lane {
	l := &Lane{
		Kind:     kind,
		rwc:      rwc,
		quicConn: qconn,
	}
	if kind == LaneTLS {
		l.bw = bufio.NewWriterSize(rwc, 128*1024)
	}
	l.healthy.Store(true)
	if kind == LaneUDP {
		l.rttNs.Store(int64(20 * time.Millisecond))
	} else {
		l.rttNs.Store(int64(25 * time.Millisecond))
	}
	now := time.Now().UnixNano()
	l.lastSeen.Store(now)
	l.lastDataNano.Store(now)
	return l
}

// QUICConn returns the underlying QUIC connection for native multi-stream fast path.
func (l *Lane) QUICConn() *quic.Conn {
	if l == nil || !l.IsHealthy() {
		return nil
	}
	return l.quicConn
}

// RecordNativeBytes updates lane telemetry and liveness from native QUIC stream I/O.
func (l *Lane) RecordNativeBytes(tx, rx uint64) {
	if l == nil {
		return
	}
	if tx > 0 {
		l.bytesTx.Add(tx)
		l.framesTx.Add(1)
	}
	if rx > 0 {
		l.bytesRx.Add(rx)
		l.framesRx.Add(1)
		l.lastSeen.Store(time.Now().UnixNano())
	}
}

func (l *Lane) ActiveStreams() int32 {
	if l == nil {
		return 0
	}
	return l.activeStreams.Load()
}

func (l *Lane) IncActiveStreams() {
	if l != nil {
		l.activeStreams.Add(1)
		l.lastDataNano.Store(time.Now().UnixNano())
	}
}

func (l *Lane) DecActiveStreams() {
	if l != nil {
		l.activeStreams.Add(-1)
		l.lastDataNano.Store(time.Now().UnixNano())
	}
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

// DataIdleDuration returns how long this lane has carried zero proxy stream activity
// (unaffected by background PING/PONG keepalives), used to shrink extra standby WhyTLS lanes.
func (l *Lane) DataIdleDuration() time.Duration {
	if l == nil {
		return time.Hour
	}
	if l.activeStreams.Load() > 0 {
		return 0
	}
	last := l.lastDataNano.Load()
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
	var err error
	if l.bw != nil {
		err = proto.WriteFrame(l.bw, f)
		if err == nil {
			err = l.bw.Flush()
		}
	} else {
		err = proto.WriteFrame(l.rwc, f)
	}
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
	if f.Type != proto.TypePing && f.Type != proto.TypePong && f.Type != proto.TypePad {
		l.lastDataNano.Store(time.Now().UnixNano())
	}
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

// RecordRTT updates EWMA RTT, minRTT baseline, and jitter from a real PING/PONG sample.
func (l *Lane) RecordRTT(sample time.Duration) {
	if sample <= 0 {
		sample = 100 * time.Microsecond
	}
	n := l.rttSamples.Add(1)
	if n == 1 {
		// Seed directly from the first real sample (no fake 20ms/25ms placeholder skew!).
		l.rttNs.Store(int64(sample))
		l.minRttNs.Store(int64(sample))
		l.jitterNs.Store(0)
		l.lastSeen.Store(time.Now().UnixNano())
		return
	}
	prev := time.Duration(l.rttNs.Load())
	next := (prev*3 + sample) / 4
	diff := sample - prev
	if diff < 0 {
		diff = -diff
	}
	prevJit := time.Duration(l.jitterNs.Load())
	nextJit := (prevJit*3 + diff) / 4

	l.rttNs.Store(int64(next))
	l.jitterNs.Store(int64(nextJit))
	for {
		curMin := l.minRttNs.Load()
		if curMin > 0 && int64(sample) >= curMin {
			break
		}
		if l.minRttNs.CompareAndSwap(curMin, int64(sample)) {
			break
		}
	}
	l.lastSeen.Store(time.Now().UnixNano())
}

// UpdateMeltState evaluates sustained severe RTT inflation against this lane's own
// minRTT baseline AND a healthy peer lane, avoiding false triggers during normal
// full-speed download bufferbloat or before both lanes have real RTT samples.
func (l *Lane) UpdateMeltState(peer *Lane) {
	if l == nil || peer == nil || !peer.IsHealthy() {
		if l != nil {
			l.inflatedStreak.Store(0)
		}
		return
	}
	if l.rttSamples.Load() < 2 || peer.rttSamples.Load() < 2 {
		l.inflatedStreak.Store(0)
		return
	}
	curRTT := time.Duration(l.rttNs.Load())
	minRTT := time.Duration(l.minRttNs.Load())
	peerRTT := time.Duration(peer.rttNs.Load())
	if minRTT <= 0 {
		minRTT = curRTT
	}
	// Require BOTH severe self-inflation (>3x minRTT AND >+250ms) AND severe gap vs peer (>2.5x AND >+180ms).
	selfSevere := curRTT > minRTT*3 && curRTT-minRTT > 250*time.Millisecond
	peerSevere := peerRTT > 0 && curRTT*2 > peerRTT*5 && curRTT-peerRTT > 180*time.Millisecond
	if selfSevere && peerSevere {
		if l.inflatedStreak.Load() < 5 {
			l.inflatedStreak.Add(1)
		}
	} else {
		l.inflatedStreak.Store(0)
	}
}

// IsMelted returns true only after 2 consecutive severe RTT-inflation samples.
func (l *Lane) IsMelted(peer *Lane) bool {
	if l == nil || peer == nil || !peer.IsHealthy() {
		return false
	}
	if l.rttSamples.Load() < 2 || peer.rttSamples.Load() < 2 {
		return false
	}
	return l.inflatedStreak.Load() >= 2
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

// ApplyWhyUDPCongestion replaces quic-go's timid default Cubic/Reno congestion control
// with Aggressive BBRv2 (default, zero-config high-BDP cross-border turbo) or
// Hysteria2-grade Brutal congestion control when an explicit Mbps target is configured.
func ApplyWhyUDPCongestion(qconn *quic.Conn, mbps uint32) {
	if qconn == nil {
		return
	}
	const initMSS = congestion.ByteCount(1280)
	if mbps > 0 {
		bps := uint64(mbps) * 125_000 // Mbps -> bytes/sec
		if bps < 65536 {
			bps = 65536
		}
		qconn.SetCongestionControl(hycong.NewBrutalSender(bps, initMSS, false, nil))
		return
	}
	qconn.SetCongestionControl(bbr2.NewBbrSenderWithProfile(initMSS, bbr2.ProfileAggressive))
}

// DefaultQUICConfig returns a high-throughput, stealth-tuned WhyUDP QUIC configuration:
// - InitialPacketSize 1200 fits cleanly inside 1500 MTU with our 19-byte StealthPacketConn wrapper
// - MaxIncomingStreams 4096 enables massive concurrent native QUIC streams (like Hysteria2)
// - Large receive windows (8-64 MiB) maximize international high-BDP throughput
// - KeepAlivePeriod disabled so jittered application probes avoid periodic QUIC PING signatures
func DefaultQUICConfig() *quic.Config {
	return &quic.Config{
		HandshakeIdleTimeout:           10 * time.Second,
		MaxIdleTimeout:                 60 * time.Second,
		KeepAlivePeriod:                0,
		InitialPacketSize:              1280,
		DisablePathMTUDiscovery:        true,
		MaxIncomingStreams:             4096,
		InitialStreamReceiveWindow:     8 * 1024 * 1024,  // 8 MiB
		MaxStreamReceiveWindow:         32 * 1024 * 1024, // 32 MiB
		InitialConnectionReceiveWindow: 16 * 1024 * 1024, // 16 MiB
		MaxConnectionReceiveWindow:     64 * 1024 * 1024, // 64 MiB
		EnableDatagrams:                true,
	}
}
