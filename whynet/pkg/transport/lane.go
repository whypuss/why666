package transport

import (
	"bufio"
	"context"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
	bbr2 "github.com/sagernet/sing-quic/congestion_meta2"
	hycong "github.com/sagernet/sing-quic/hysteria/congestion"
	"github.com/whypuss/why666/whynet/pkg/proto"
	"github.com/whypuss/why666/whynet/pkg/transport/whybbr"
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
	MinRTT    time.Duration `json:"min_rtt_ns"`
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
	quicConn  *quic.Conn     // Optional: non-nil for WhyUDP/QUIC lanes (enables native multi-stream & RFC 9221 Datagrams)
	pktConn   net.PacketConn // Optional: owned client UDP PacketConn closed on lane teardown
	stealthPC net.PacketConn // Optional: StealthPacketConn receiving live loss updates
	fecMu     sync.Mutex
	fecEnc    atomic.Pointer[proto.DatagramFECEncoder]
	fecDec    atomic.Pointer[proto.DatagramFECDecoder]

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

// SetStealthPacketConn attaches the StealthPacketConn for live Tail-Loss Guard loss updates.
func (l *Lane) SetStealthPacketConn(pc net.PacketConn) {
	if l != nil {
		l.stealthPC = pc
	}
}

// EnableDatagramFEC toggles Adaptive GF(256) Datagram FEC once both peers negotiate FlagDatagramFEC.
// Lazily allocated so clean links carry zero Datagram FEC memory overhead.
func (l *Lane) EnableDatagramFEC(on bool) {
	if l == nil || l.quicConn == nil {
		return
	}
	if !on {
		if enc := l.fecEnc.Load(); enc != nil {
			enc.SetEnabled(false)
		}
		return
	}
	l.fecMu.Lock()
	enc := l.fecEnc.Load()
	if enc == nil && !l.closed.Load() {
		enc = proto.NewDatagramFECEncoder(l.sendRawDatagram)
		l.fecEnc.Store(enc)
	}
	l.fecMu.Unlock()
	if enc != nil {
		enc.SetEnabled(true)
	}
}

// EnablePacketFEC toggles Extreme-Loss QUIC Packet FEC on this lane's StealthPacketConn.
func (l *Lane) EnablePacketFEC(on bool) {
	if l != nil && l.stealthPC != nil {
		proto.SetStealthPacketFEC(l.stealthPC, on)
	}
}

// SetLossRate feeds live verified random channel loss into Datagram FEC and Tail-Loss Guard.
func (l *Lane) SetLossRate(loss float64) {
	if l == nil {
		return
	}
	if enc := l.fecEnc.Load(); enc != nil {
		enc.SetLossRate(loss)
	}
	if l.stealthPC != nil {
		proto.SetStealthLossRate(l.stealthPC, loss)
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
	if enc := l.fecEnc.Load(); enc != nil {
		enc.Close()
	}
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

func (l *Lane) sendRawDatagram(b []byte) error {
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

// SendDatagram sends an unreliable UDP datagram over QUIC (RFC 9221), transparently
// applying Adaptive GF(256) Datagram FEC when negotiated and channel loss >= 1%.
func (l *Lane) SendDatagram(b []byte) error {
	if !l.IsHealthy() || l.quicConn == nil {
		return io.ErrClosedPipe
	}
	if enc := l.fecEnc.Load(); enc != nil {
		return enc.Send(b)
	}
	return l.sendRawDatagram(b)
}

// DecodeDatagram decodes a received QUIC datagram (passing plain datagrams straight through
// or lazily initializing the GF(256) decoder only if a FEC-tagged datagram arrives).
func (l *Lane) DecodeDatagram(raw []byte) [][]byte {
	if l == nil || len(raw) == 0 {
		return [][]byte{raw}
	}
	if dec := l.fecDec.Load(); dec != nil {
		return dec.Decode(raw)
	}
	if proto.IsDatagramFECPacket(raw) {
		l.fecMu.Lock()
		dec := l.fecDec.Load()
		if dec == nil {
			dec = proto.NewDatagramFECDecoder()
			l.fecDec.Store(dec)
		}
		l.fecMu.Unlock()
		return dec.Decode(raw)
	}
	return [][]byte{raw}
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
		MinRTT:   time.Duration(l.minRttNs.Load()),
		Jitter:   time.Duration(l.jitterNs.Load()),
		InFlight: l.inFlight.Load(),
		BytesTx:  l.bytesTx.Load(),
		BytesRx:  l.bytesRx.Load(),
		FramesTx: l.framesTx.Load(),
		FramesRx: l.framesRx.Load(),
	}
}

// ApplyWhyUDPCongestion installs WhyNet's default BBR congestion controller
// (proven QUICHE BBR standard — 315+ Mbps / 2-6ms jitter on 5G without heuristic collapse),
// opt-in WhyBBRv3.5 (WHYNET_CC=bbr3), quic-go default Cubic (WHYNET_CC=cubic), or
// Hysteria2 Brutal (WHYNET_CC=brutal or mbps>0 when not forced to bbr2/bbr3/cubic).
//
// Env overrides:
//   - WHYNET_CC=bbr2|bbr3|cubic|brutal (default: bbr2)
//   - WHYNET_BBR_PROFILE=standard|conservative|aggressive (for bbr2)
func ApplyWhyUDPCongestion(qconn *quic.Conn, mbps uint32) {
	ApplyWhyUDPCongestionWithLoss(qconn, mbps, nil)
}

// ApplyWhyUDPCongestionWithLoss installs WhyUDP's congestion controller (default bbr2 standard;
// opt-in WHYNET_CC=bbr3 for WhyBBRv3.5 with live random-loss feedback).
func ApplyWhyUDPCongestionWithLoss(qconn *quic.Conn, mbps uint32, onLoss func(float64)) {
	if qconn == nil {
		return
	}
	const initMSS = congestion.ByteCount(1252)
	ccEnv := strings.ToLower(strings.TrimSpace(os.Getenv("WHYNET_CC")))
	if ccEnv == "cubic" {
		// Leave quic-go's built-in Cubic active.
		return
	}
	allowBrutal := mbps > 0 && ccEnv != "bbr3" && ccEnv != "bbr2" && (!LowMemory() || ccEnv == "brutal")
	if allowBrutal {
		rate := mbps
		if LowMemory() && rate > 300 {
			rate = 300
		}
		bps := uint64(rate) * 125_000 // Mbps -> bytes/sec
		if bps < 65536 {
			bps = 65536
		}
		qconn.SetCongestionControl(hycong.NewBrutalSender(bps, initMSS, false, nil))
		return
	}
	if ccEnv == "bbr3" {
		sender := whybbr.NewBbrSenderWithProfile(initMSS, whybbr.ProfileWhyNet)
		if cacheKey := whybbr.KeyFromAddr(qconn.RemoteAddr()); cacheKey != "" {
			if hint, ok := whybbr.DefaultPathCache.Lookup(cacheKey); ok {
				sender.SetResumeHint(hint)
			}
			sender.SetHintCallback(func(h whybbr.ResumeHint) {
				whybbr.DefaultPathCache.Store(cacheKey, h)
			})
		}
		if onLoss != nil {
			sender.SetLossCallback(onLoss)
		}
		qconn.SetCongestionControl(sender)
		return
	}
	// Default: proven QUICHE BBR (bbr2 ProfileStandard on normal hosts, ProfileConservative on <640MiB NAT VPS).
	profile := bbr2.ProfileStandard
	if LowMemory() {
		profile = bbr2.ProfileConservative
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("WHYNET_BBR_PROFILE"))) {
	case "conservative":
		profile = bbr2.ProfileConservative
	case "standard":
		profile = bbr2.ProfileStandard
	case "aggressive":
		profile = bbr2.ProfileAggressive
	}
	sender := bbr2.NewBbrSenderWithProfile(initMSS, profile)
	if onLoss != nil {
		if ex, ok := any(sender).(congestion.CongestionControlEx); ok {
			qconn.SetCongestionControl(newLossObservingCCEx(ex, onLoss))
			return
		}
		qconn.SetCongestionControl(newLossObservingCC(sender, onLoss))
		return
	}
	qconn.SetCongestionControl(sender)
}

// lossTracker computes a conservative, allocation-free EWMA post-Startup packet loss rate
// from QUIC ACK/loss callbacks so default bbr2 drives TailDup (>=4%), PacketFEC (>=5%),
// DatagramFEC (>=1%), and RuntimeBlackholeProbe (>=50%) without false-triggering during
// BBR Startup queue-overflow probing (which caused congestion collapse on normal webpages!).
type lossTracker struct {
	acked      uint64
	lost       uint64
	ewma       float64
	lastReport float64
	lastEmit   monotime.Time
	onLoss     func(float64)
}

func (t *lossTracker) record(acked, lost int, inSlowStart bool, now monotime.Time) {
	if acked <= 0 && lost <= 0 {
		return
	}
	// Never count BBR Startup (2.89x ramp) queue-overflow probes as random channel loss!
	if inSlowStart {
		return
	}
	t.acked += uint64(acked)
	t.lost += uint64(lost)
	total := t.acked + t.lost
	if total < 40 && (t.lastEmit == 0 || now.Sub(t.lastEmit) < 800*time.Millisecond) {
		return
	}
	if total < 10 {
		return
	}
	sample := float64(t.lost) / float64(total)
	if t.lastEmit == 0 {
		// Start conservatively (require sustained loss across >=2 windows to cross 5% FEC).
		t.ewma = sample * 0.5
	} else {
		alpha := 0.25
		if sample > t.ewma {
			alpha = 0.35
		}
		t.ewma = alpha*sample + (1-alpha)*t.ewma
	}
	if t.ewma < 0.002 {
		t.ewma = 0
	}
	t.acked = 0
	t.lost = 0
	t.lastEmit = now
	diff := t.ewma - t.lastReport
	if diff < 0 {
		diff = -diff
	}
	if diff >= 0.005 || (t.ewma == 0 && t.lastReport > 0) || (t.ewma >= proto.PktFECActivateLoss && t.lastReport < proto.PktFECActivateLoss) {
		t.lastReport = t.ewma
		t.onLoss(t.ewma)
	}
}

type lossObservingCC struct {
	congestion.CongestionControl
	tracker lossTracker
}

func newLossObservingCC(base congestion.CongestionControl, onLoss func(float64)) *lossObservingCC {
	return &lossObservingCC{
		CongestionControl: base,
		tracker:           lossTracker{onLoss: onLoss},
	}
}

func (c *lossObservingCC) OnPacketAcked(number congestion.PacketNumber, ackedBytes, priorInFlight congestion.ByteCount, eventTime monotime.Time) {
	c.CongestionControl.OnPacketAcked(number, ackedBytes, priorInFlight, eventTime)
	c.tracker.record(1, 0, c.CongestionControl.InSlowStart(), eventTime)
}

func (c *lossObservingCC) OnCongestionEvent(number congestion.PacketNumber, lostBytes, priorInFlight congestion.ByteCount) {
	c.CongestionControl.OnCongestionEvent(number, lostBytes, priorInFlight)
	c.tracker.record(0, 1, c.CongestionControl.InSlowStart(), monotime.Now())
}

type lossObservingCCEx struct {
	congestion.CongestionControlEx
	tracker lossTracker
}

func newLossObservingCCEx(base congestion.CongestionControlEx, onLoss func(float64)) *lossObservingCCEx {
	return &lossObservingCCEx{
		CongestionControlEx: base,
		tracker:             lossTracker{onLoss: onLoss},
	}
}

func (c *lossObservingCCEx) OnPacketAcked(number congestion.PacketNumber, ackedBytes, priorInFlight congestion.ByteCount, eventTime monotime.Time) {
	c.CongestionControlEx.OnPacketAcked(number, ackedBytes, priorInFlight, eventTime)
	c.tracker.record(1, 0, c.CongestionControlEx.InSlowStart(), eventTime)
}

func (c *lossObservingCCEx) OnCongestionEvent(number congestion.PacketNumber, lostBytes, priorInFlight congestion.ByteCount) {
	c.CongestionControlEx.OnCongestionEvent(number, lostBytes, priorInFlight)
	c.tracker.record(0, 1, c.CongestionControlEx.InSlowStart(), monotime.Now())
}

func (c *lossObservingCCEx) OnCongestionEventEx(priorInFlight congestion.ByteCount, eventTime monotime.Time, ackedPackets []congestion.AckedPacketInfo, lostPackets []congestion.LostPacketInfo) {
	c.CongestionControlEx.OnCongestionEventEx(priorInFlight, eventTime, ackedPackets, lostPackets)
	c.tracker.record(len(ackedPackets), len(lostPackets), c.CongestionControlEx.InSlowStart(), eventTime)
}

// DefaultQUICConfig returns a high-throughput, low-jitter, stealth-tuned WhyUDP QUIC configuration:
// - InitialPacketSize 1320 + 19B StealthPacketConn header = 1339B (<1350B MTU cap for 4G/5G/PPPoE)
// - MaxIncomingStreams 1024 enables concurrent native QUIC streams (like Hysteria2)
// - Memory-adaptive receive windows (8-64 MiB normal, 16-24 MiB on ~1GB VPS, 2-16 MiB low-mem)
func DefaultQUICConfig() *quic.Config {
	streamWin := QUICStreamWindow()
	connWin := QUICConnWindow()
	maxStreamWin := streamWin * 4
	maxConnWin := connWin * 4
	// On ~1GB VPS (640MiB..2GiB), cap max windows to 16MiB/24MiB (>900Mbps @ 140ms RTT)
	// so Go heap never balloons to 250MB and triggers GC pauses during speedtests.
	if total := totalMemoryBytes(); total > 0 && total < 2<<30 {
		if maxStreamWin > 16<<20 {
			maxStreamWin = 16 << 20
		}
		if maxConnWin > 24<<20 {
			maxConnWin = 24 << 20
		}
	}
	return &quic.Config{
		HandshakeIdleTimeout:           10 * time.Second,
		MaxIdleTimeout:                 45 * time.Second,
		KeepAlivePeriod:                15 * time.Second,
		InitialPacketSize:              1252,
		DisablePathMTUDiscovery:        false,
		MaxIncomingStreams:             1024,
		InitialStreamReceiveWindow:     uint64(streamWin),
		MaxStreamReceiveWindow:         uint64(maxStreamWin),
		InitialConnectionReceiveWindow: uint64(connWin),
		MaxConnectionReceiveWindow:     uint64(maxConnWin),
		EnableDatagrams:                true,
	}
}
