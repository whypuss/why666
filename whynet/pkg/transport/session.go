package transport

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/whypuss/why666/whynet/pkg/proto"
)

const (
	// MaxTLSPoolSize caps the parallel WhyTLS warm connection pool (1-to-1 stream isolation
	// up to 8 concurrent streams, eliminating cross-stream TCP-over-TCP HoL like AnyTLS).
	MaxTLSPoolSize = 8

	// StreamChunkSize is aligned to EXACTLY one 16,384-byte TLS 1.3 plaintext record
	// minus our 15-byte frame header (15 + 16369 = 16384 bytes), eliminating runt tail
	// TLS records and minimizing mux queueing latency on high-RTT links!
	StreamChunkSize = 16384 - proto.HeaderSize

	// MaxQUICDatagramPayload caps raw datagram writes before falling back to framed UDP_DATA.
	MaxQUICDatagramPayload = 1150
)

// ProxyConn is a full-duplex proxied TCP stream (either a native WhyUDP QUIC stream
// or a multiplexed WhyTLS stream) supporting clean TCP half-close via CloseWrite.
type ProxyConn interface {
	net.Conn
	CloseWrite() error
}

var (
	ErrNoHealthyLane = errors.New("no healthy transport lane available")
	ErrSessionClosed = errors.New("whynet session closed")
)

// OpenTCPHandler is invoked on the server when a client opens a new TCP stream.
type OpenTCPHandler func(stream *Stream, targetAddr string)

// UDPDataHandler is invoked when a UDP relay packet arrives (via QUIC datagram or framed fallback).
type UDPDataHandler func(assocID uint32, addr string, payload []byte)

// Session binds a dynamic 1..4 parallel WhyTLS (TCP) connection pool and a WhyUDP (QUIC)
// lane under a single SessionID, providing bidirectional zero-drop TCP <-> UDP failover,
// zero TCP head-of-line blocking, per-session dynamic anti-TLS-in-TLS padding, and native UDP relay.
type Session struct {
	ID       [proto.SessionIDSize]byte
	IsClient bool
	Mode     proto.Mode

	ctx    context.Context
	cancel context.CancelFunc

	laneMu   sync.RWMutex
	tlsLanes []*Lane // Parallel WhyTLS connection pool (up to MaxTLSPoolSize)
	udpLane  *Lane

	stripeCounter atomic.Uint64
	tlsRR         atomic.Uint64
	pacer         *Pacer
	brutalActive  bool

	padMu      sync.RWMutex
	padProfile proto.WhyTLSPadProfile

	streamMu     sync.RWMutex
	streams      map[uint32]*Stream
	nextStreamID atomic.Uint32
	activeNative atomic.Int32

	onOpenTCP OpenTCPHandler
	onUDPData UDPDataHandler
	onLaneEnd func(kind LaneKind)

	closed atomic.Bool
}

// NewSession creates a multi-path WhyNet v2.1 session (WhyTLS Pool + WhyUDP).
func NewSession(
	parent context.Context,
	id [proto.SessionIDSize]byte,
	isClient bool,
	mode proto.Mode,
	upMbps uint32,
	onOpenTCP OpenTCPHandler,
	onUDPData UDPDataHandler,
	onLaneEnd func(kind LaneKind),
) *Session {
	ctx, cancel := context.WithCancel(parent)
	if mode == "" {
		mode = proto.ModeHybrid
	}
	// Size the reassembly budget once per process from host RAM. On a small
	// NAT VPS / router this drops the per-stream window from ~32MiB to ~256KiB,
	// which is the difference between "speed test finishes" and "OOM kill".
	proto.SetReorderBudget(ReorderBudgetBytes(), ReorderChunks())
	s := &Session{
		ID:         id,
		IsClient:   isClient,
		Mode:       mode,
		ctx:        ctx,
		cancel:     cancel,
		pacer:        NewPacer(upMbps),
		brutalActive: upMbps > 0,
		padProfile: proto.DefaultWhyTLSPadProfile(),
		streams:    make(map[uint32]*Stream),
		onOpenTCP:  onOpenTCP,
		onUDPData:  onUDPData,
		onLaneEnd:  onLaneEnd,
	}
	if isClient {
		s.nextStreamID.Store(1)
	} else {
		s.nextStreamID.Store(2)
	}
	return s
}

func (s *Session) SetPadProfile(p proto.WhyTLSPadProfile) {
	s.padMu.Lock()
	s.padProfile = p
	s.padMu.Unlock()
}

func (s *Session) getPadProfile() proto.WhyTLSPadProfile {
	s.padMu.RLock()
	p := s.padProfile
	s.padMu.RUnlock()
	return p
}

func (s *Session) IDHex() string {
	return hex.EncodeToString(s.ID[:])
}

// AttachLane attaches a WhyTLS lane into the parallel TLS pool (up to MaxTLSPoolSize)
// or attaches/hot-replaces the WhyUDP lane, starting its background receive loops.
func (s *Session) AttachLane(lane *Lane) {
	if s.closed.Load() {
		_ = lane.Close()
		return
	}

	var evicted *Lane
	s.laneMu.Lock()
	if lane.Kind == LaneTLS {
		// Prune unhealthy lanes before appending.
		alive := s.tlsLanes[:0]
		for _, l := range s.tlsLanes {
			if l.IsHealthy() && l != lane {
				alive = append(alive, l)
			}
		}
		alive = append(alive, lane)
		if len(alive) > MaxTLSPoolSize {
			evicted = alive[0]
			alive = alive[1:]
		}
		s.tlsLanes = alive
	} else {
		evicted = s.udpLane
		s.udpLane = lane
	}
	s.laneMu.Unlock()

	if evicted != nil && evicted != lane {
		_ = evicted.Close()
	}

	go s.readLoop(lane)
	if lane.HasDatagrams() {
		go s.datagramReadLoop(lane)
	}
}

// TLSLaneCount returns the number of currently healthy parallel WhyTLS lanes.
func (s *Session) TLSLaneCount() int {
	s.laneMu.RLock()
	n := 0
	for _, l := range s.tlsLanes {
		if l.IsHealthy() {
			n++
		}
	}
	s.laneMu.RUnlock()
	return n
}

// ActiveStreamCount returns the number of open multiplexed + native QUIC streams.
func (s *Session) ActiveStreamCount() int {
	s.streamMu.RLock()
	n := len(s.streams)
	s.streamMu.RUnlock()
	return n + int(s.activeNative.Load())
}

// FramedStreamCount returns only the number of active framed (WhyTLS) streams.
func (s *Session) FramedStreamCount() int {
	s.streamMu.RLock()
	n := len(s.streams)
	s.streamMu.RUnlock()
	return n
}

// pickBestTLSLaneLocked selects the least-loaded healthy WhyTLS lane from the warm pool:
// prefers idle lanes (ActiveStreams == 0) for true 1-to-1 stream isolation (eliminating
// cross-stream TCP-over-TCP HoL like AnyTLS), breaking ties by lowest RTT/in-flight score.
func (s *Session) pickBestTLSLaneLocked() *Lane {
	var healthy []*Lane
	for _, l := range s.tlsLanes {
		if l.IsHealthy() {
			healthy = append(healthy, l)
		}
	}
	if len(healthy) == 0 {
		return nil
	}
	if len(healthy) == 1 {
		return healthy[0]
	}
	start := int(s.tlsRR.Add(1) % uint64(len(healthy)))
	best := healthy[start]
	bestLoad := best.ActiveStreams()
	bestScore := best.Score()
	for i := 1; i < len(healthy); i++ {
		cand := healthy[(start+i)%len(healthy)]
		load := cand.ActiveStreams()
		sc := cand.Score()
		if load < bestLoad || (load == bestLoad && sc < bestScore) {
			best = cand
			bestLoad = load
			bestScore = sc
		}
	}
	return best
}

// StartProbing launches jittered RTT/jitter probing, silent-lane failover reaping,
// and idle WhyTLS pool auto-shrinking (keeps 1 warm primary lane when idle).
func (s *Session) StartProbing(interval time.Duration) {
	if interval <= 0 {
		interval = 3 * time.Second
	}
	go func() {
		initWait := time.Duration(100+proto.RandIntn(300)) * time.Millisecond
		t := time.NewTimer(initWait)
		select {
		case <-s.ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		s.probeAllLanes(10*time.Second, 0)

		for {
			active := s.ActiveStreamCount() > 0

			var nextWait, minIdle, silentTimeout time.Duration
			if active {
				nextWait = time.Duration(4000+proto.RandIntn(3000)) * time.Millisecond
				minIdle = 4 * time.Second
				silentTimeout = 12 * time.Second
			} else {
				// Wide randomized idle interval (30..60s) eliminates fixed-period
				// heartbeat fingerprints on idle TCP/UDP connections.
				nextWait = time.Duration(30000+proto.RandIntn(30000)) * time.Millisecond
				minIdle = 25 * time.Second
				silentTimeout = 90 * time.Second
			}

			timer := time.NewTimer(nextWait)
			select {
			case <-s.ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
				s.probeAllLanes(silentTimeout, minIdle)
			}
		}
	}()
}

func (s *Session) probeAllLanes(silentTimeout, minIdle time.Duration) {
	s.laneMu.RLock()
	tlsCopy := make([]*Lane, len(s.tlsLanes))
	copy(tlsCopy, s.tlsLanes)
	ul := s.udpLane
	s.laneMu.RUnlock()

	// Always shrink extra WhyTLS pool connections (>1) once they carry zero streams for >35s
	// (even while WhyUDP is busy), preserving only 1 silent warm standby WhyTLS lane.
	if len(tlsCopy) > 1 {
		for i := 1; i < len(tlsCopy); i++ {
			if tlsCopy[i].IsHealthy() && tlsCopy[i].ActiveStreams() == 0 && tlsCopy[i].DataIdleDuration() > 35*time.Second {
				_ = tlsCopy[i].Close()
			}
		}
	}

	all := append(tlsCopy, ul)
	for _, l := range all {
		if !l.IsHealthy() {
			continue
		}
		// WhyUDP native QUIC lanes rely on quic-go's transport-level KeepAlivePeriod (15s)
		// & MaxIdleTimeout (45s) for liveness so active uploads are NEVER falsely killed.
		// We still emit periodic TypePing probes so minRTT/RTT/melt-breaker state stay fresh!
		isNativeQUIC := l.Kind == LaneUDP && l.QUICConn() != nil
		idle := l.IdleDuration()
		if !isNativeQUIC && idle > silentTimeout {
			_ = l.Close()
			continue
		}
		if minIdle > 0 && idle < minIdle {
			continue
		}
		var ts [8]byte
		binary.BigEndian.PutUint64(ts[:], uint64(time.Now().UnixNano()))
		padLen := 24 + proto.RandIntn(73)
		ping := &proto.Frame{
			Version: proto.Version2,
			Type:    proto.TypePing,
			Flags:   proto.FlagHighPrio | proto.FlagPadded,
			Payload: proto.WrapPaddedPayload(ts[:], padLen),
		}
		if err := l.WriteFrame(ping); err != nil {
			_ = l.Close()
		}
	}
}

// LaneSnapshot returns live aggregated telemetry of the WhyTLS pool and WhyUDP lane.
func (s *Session) LaneSnapshot() (tlsStats LaneStats, udpStats LaneStats) {
	s.laneMu.RLock()
	tlsCopy := make([]*Lane, len(s.tlsLanes))
	copy(tlsCopy, s.tlsLanes)
	ul := s.udpLane
	s.laneMu.RUnlock()

	tlsStats = LaneStats{Kind: LaneTLS}
	var minRTT time.Duration
	for _, tl := range tlsCopy {
		st := tl.Stats()
		if st.Healthy {
			tlsStats.Healthy = true
			if minRTT == 0 || (st.RTT > 0 && st.RTT < minRTT) {
				minRTT = st.RTT
				tlsStats.RTT = st.RTT
				tlsStats.Jitter = st.Jitter
			}
		}
		tlsStats.InFlight += st.InFlight
		tlsStats.BytesTx += st.BytesTx
		tlsStats.BytesRx += st.BytesRx
		tlsStats.FramesTx += st.FramesTx
		tlsStats.FramesRx += st.FramesRx
	}
	if ul != nil {
		udpStats = ul.Stats()
	} else {
		udpStats = LaneStats{Kind: LaneUDP}
	}
	return tlsStats, udpStats
}

// HasAnyHealthyLane returns true if at least one WhyTLS or WhyUDP lane is active.
func (s *Session) HasAnyHealthyLane() bool {
	s.laneMu.RLock()
	ok := s.udpLane.IsHealthy()
	if !ok {
		for _, tl := range s.tlsLanes {
			if tl.IsHealthy() {
				ok = true
				break
			}
		}
	}
	s.laneMu.RUnlock()
	return ok
}

// Close closes the session, all streams, and all attached lanes.
func (s *Session) Close() error {
	if !s.closed.CompareAndSwap(false, true) {
		return nil
	}
	s.cancel()

	s.laneMu.Lock()
	tlsCopy := s.tlsLanes
	ul := s.udpLane
	s.tlsLanes = nil
	s.udpLane = nil
	s.laneMu.Unlock()

	for _, tl := range tlsCopy {
		if tl != nil {
			_ = tl.Close()
		}
	}
	if ul != nil {
		_ = ul.Close()
	}

	s.streamMu.Lock()
	for id, st := range s.streams {
		st.closeLocal(ErrSessionClosed)
		delete(s.streams, id)
	}
	s.streamMu.Unlock()
	return nil
}

// OpenTCPConn opens a high-speed proxied TCP connection using WhyNet v2.2 Turbo:
//   - WhyUDP (BBRv2 / Brutal): opens an independent native QUIC stream with zero
//     single-stream HoL blocking, zero per-chunk framing, and zero writeMu contention.
//   - WhyTLS (TCP): opens a multiplexed stream on the 1..4 parallel BBR TLS pool with
//     dynamic per-session anti-TLS-in-TLS padding and 128KB record coalescing.
//   - Hybrid 2.0: UDP-priority for single flows, 70/30 WhyUDP+WhyTLS dual-plane
//     aggregation under multi-stream concurrency, automatic slow-UDP melt-breaker,
//     and 0ms bidirectional failover if either plane drops!
func (s *Session) OpenTCPConn(ctx context.Context, targetAddr string) (ProxyConn, error) {
	if s.closed.Load() {
		return nil, ErrSessionClosed
	}
	if s.Mode == proto.ModeRace {
		return s.OpenTCP(ctx, targetAddr)
	}

	s.laneMu.RLock()
	tl := s.pickBestTLSLaneLocked()
	ul := s.udpLane
	s.laneMu.RUnlock()

	tlsOK := tl.IsHealthy()
	udpOK := ul.IsHealthy() && ul.QUICConn() != nil

	if !tlsOK && !udpOK {
		return nil, ErrNoHealthyLane
	}

	// 1. Strict WhyTLS mode or WhyUDP unavailable -> WhyTLS parallel pool.
	if s.Mode == proto.ModeTLS || !udpOK {
		return s.OpenTCP(ctx, targetAddr)
	}

	// 2. UDP-preferred mode or WhyTLS unavailable -> Native QUIC stream (+ instant TLS fallback).
	if s.Mode == proto.ModeUDP || !tlsOK {
		conn, err := s.openNativeQUICStream(ctx, ul, targetAddr)
		if err == nil {
			return conn, nil
		}
		if tlsOK && ctx.Err() == nil {
			return s.OpenTCP(ctx, targetAddr)
		}
		return nil, err
	}

	// 3. Hybrid Single-Primary + Instant Failover (low dual-plane correlation):
	//    - Normally route 100% of flows over WhyUDP while WhyTLS stays on 1 silent warm standby.
	//    - Only melt over to WhyTLS after sustained severe WhyUDP RTT inflation (2+ probes >3x minRTT
	//      and >2.5x WhyTLS RTT) so normal full-speed download bufferbloat NEVER false-triggers!
	useNativeUDP := !ul.IsMelted(tl)

	if useNativeUDP {
		conn, err := s.openNativeQUICStream(ctx, ul, targetAddr)
		if err == nil {
			return conn, nil
		}
		if ctx.Err() == nil && tlsOK {
			return s.OpenTCP(ctx, targetAddr)
		}
		return nil, err
	}

	// Routed to WhyTLS pool (with instant fallback to WhyUDP native stream on error).
	st, err := s.OpenTCP(ctx, targetAddr)
	if err == nil {
		return st, nil
	}
	if ctx.Err() == nil && udpOK {
		return s.openNativeQUICStream(ctx, ul, targetAddr)
	}
	return nil, err
}

func (s *Session) openNativeQUICStream(ctx context.Context, ul *Lane, targetAddr string) (ProxyConn, error) {
	qconn := ul.QUICConn()
	if qconn == nil {
		return nil, ErrNoHealthyLane
	}
	qst, err := qconn.OpenStream()
	if err != nil {
		qst, err = qconn.OpenStreamSync(ctx)
		if err != nil {
			return nil, err
		}
	}
	s.activeNative.Add(1)
	return &NativeQUICStream{
		stream:     qst,
		targetAddr: targetAddr,
		lane:       ul,
		session:    s,
	}, nil
}

// NativeQUICStream wraps an independent native QUIC stream as a 0-RTT EarlyConn ProxyConn:
//   - Dial returns in 0ms without blocking for a cross-border OpenAck RTT.
//   - First Write(p) coalesces [NativeOpenTCP(targetAddr) + p] into ONE single QUIC packet.
//   - First Read(p) lazily parses NativeOpenAck (and auto-flushes NativeOpenTCP first if
//     the caller is a server-speaks-first protocol that calls Read before Write).
type NativeQUICStream struct {
	stream     *quic.Stream
	targetAddr string
	lane       *Lane
	session    *Session

	writeMu   sync.Mutex
	reqSent   atomic.Bool
	readMu    sync.Mutex
	ackRead   bool
	closed    atomic.Bool
}

var _ ProxyConn = (*NativeQUICStream)(nil)

func (n *NativeQUICStream) ensureReqSent() error {
	if n.reqSent.Load() {
		return nil
	}
	n.writeMu.Lock()
	defer n.writeMu.Unlock()
	if n.reqSent.Load() {
		return nil
	}
	padLen := 32 + proto.RandIntn(65)
	if err := proto.WriteNativeOpenTCP(n.stream, n.targetAddr, padLen); err != nil {
		return err
	}
	n.reqSent.Store(true)
	return nil
}

func (n *NativeQUICStream) Read(p []byte) (int, error) {
	if !n.ackRead {
		n.readMu.Lock()
		if !n.ackRead {
			if err := n.ensureReqSent(); err != nil {
				n.readMu.Unlock()
				return 0, err
			}
			if err := proto.ReadNativeOpenAck(n.stream); err != nil {
				n.readMu.Unlock()
				return 0, err
			}
			n.ackRead = true
		}
		n.readMu.Unlock()
	}
	nr, err := n.stream.Read(p)
	if nr > 0 {
		n.lane.RecordNativeBytes(0, uint64(nr))
	}
	return nr, err
}

func (n *NativeQUICStream) Write(p []byte) (int, error) {
	if !n.reqSent.Load() {
		n.writeMu.Lock()
		if !n.reqSent.Load() {
			padLen := 32 + proto.RandIntn(65)
			err := proto.WriteNativeOpenTCPWithData(n.stream, n.targetAddr, padLen, p)
			if err == nil {
				n.reqSent.Store(true)
			}
			n.writeMu.Unlock()
			if err != nil {
				return 0, err
			}
			if len(p) > 0 {
				n.lane.RecordNativeBytes(uint64(len(p)), 0)
			}
			return len(p), nil
		}
		n.writeMu.Unlock()
	}
	nw, err := n.stream.Write(p)
	if nw > 0 {
		n.lane.RecordNativeBytes(uint64(nw), 0)
	}
	return nw, err
}

func (n *NativeQUICStream) CloseWrite() error {
	return n.stream.Close()
}

func (n *NativeQUICStream) Close() error {
	if n.closed.CompareAndSwap(false, true) {
		n.session.activeNative.Add(-1)
	}
	n.stream.CancelRead(0)
	return n.stream.Close()
}

func (n *NativeQUICStream) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}
}

func (n *NativeQUICStream) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}
}

func (n *NativeQUICStream) SetDeadline(t time.Time) error      { return n.stream.SetDeadline(t) }
func (n *NativeQUICStream) SetReadDeadline(t time.Time) error  { return n.stream.SetReadDeadline(t) }
func (n *NativeQUICStream) SetWriteDeadline(t time.Time) error { return n.stream.SetWriteDeadline(t) }

// OpenTCP opens a new multiplexed TCP stream over WhyTLS Pool / framed fallback.
func (s *Session) OpenTCP(ctx context.Context, targetAddr string) (*Stream, error) {
	if s.closed.Load() {
		return nil, ErrSessionClosed
	}
	encoded, err := proto.EncodeAddr(targetAddr)
	if err != nil {
		return nil, err
	}

	id := s.nextStreamID.Add(2) - 2
	st := newStream(s, id)
	s.streamMu.Lock()
	s.streams[id] = st
	s.streamMu.Unlock()

	padProf := s.getPadProfile()
	// Occasional random decoy chaff frame to break stream-open burst regularity.
	if padProf.ChaffProb > 0 && proto.RandIntn(100) < padProf.ChaffProb {
		chaff := make([]byte, 32+proto.RandIntn(160))
		_ = s.sendFrame(ctx, &proto.Frame{
			Version: proto.Version2,
			Type:    proto.TypePad,
			Payload: chaff,
		}, false)
	}

	openPad := padProf.MinPad + proto.RandIntn(129)
	openFrame := &proto.Frame{
		Version:  proto.Version2,
		Type:     proto.TypeOpenTCP,
		Flags:    proto.FlagHighPrio | proto.FlagPadded,
		StreamID: id,
		Seq:      0,
		Payload:  proto.WrapPaddedPayload(encoded, openPad),
	}
	if err := s.sendFrame(ctx, openFrame, false); err != nil {
		s.removeStream(id)
		return nil, err
	}

	select {
	case err := <-st.openAckCh:
		if err != nil {
			s.removeStream(id)
			return nil, err
		}
		return st, nil
	case <-ctx.Done():
		s.removeStream(id)
		_ = s.sendFrame(context.Background(), &proto.Frame{
			Version:  proto.Version2,
			Type:     proto.TypeRst,
			StreamID: id,
		}, false)
		return nil, ctx.Err()
	case <-s.ctx.Done():
		s.removeStream(id)
		return nil, ErrSessionClosed
	}
}

// SendUDP transmits a UDP relay datagram using QUIC Datagrams when available,
// falling back seamlessly to framed TypeUDPData over any healthy WhyTLS lane.
func (s *Session) SendUDP(ctx context.Context, assocID uint32, targetAddr string, payload []byte) error {
	if s.closed.Load() {
		return ErrSessionClosed
	}
	packed, err := proto.EncodeUDPPacket(assocID, targetAddr, payload)
	if err != nil {
		return err
	}

	if s.Mode != proto.ModeTLS && len(packed) <= MaxQUICDatagramPayload {
		s.laneMu.RLock()
		ul := s.udpLane
		s.laneMu.RUnlock()
		if ul.HasDatagrams() {
			if err := ul.SendDatagram(packed); err == nil {
				return nil
			}
		}
	}

	f := &proto.Frame{
		Version: proto.Version2,
		Type:    proto.TypeUDPData,
		Flags:   proto.FlagHighPrio,
		Payload: packed,
	}
	return s.sendFrame(ctx, f, false)
}

// sendFrame implements the WhyNet v2.1 Scheduler across the parallel WhyTLS pool and WhyUDP.
func (s *Session) sendFrame(ctx context.Context, f *proto.Frame, _ bool) error {
	if s.closed.Load() {
		return ErrSessionClosed
	}
	if s.pacer != nil && f.Type == proto.TypeData {
		if err := s.pacer.Wait(ctx, len(f.Payload)); err != nil {
			return err
		}
	}

	s.laneMu.RLock()
	tl := s.pickBestTLSLaneLocked()
	ul := s.udpLane
	s.laneMu.RUnlock()

	tlsOK := tl.IsHealthy()
	udpOK := ul.IsHealthy()

	if !tlsOK && !udpOK {
		return ErrNoHealthyLane
	}

	// 1. Strict WhyTLS (TCP) mode -> fan out across parallel WhyTLS pool.
	if s.Mode == proto.ModeTLS {
		if !tlsOK {
			return ErrNoHealthyLane
		}
		primary := s.pickStreamOrPoolLane(tl, nil, f.StreamID)
		if err := primary.WriteFrame(f); err == nil {
			return nil
		}
		// Instant failover to another healthy WhyTLS lane in the pool!
		s.laneMu.RLock()
		alt := s.pickBestTLSLaneLocked()
		s.laneMu.RUnlock()
		if alt.IsHealthy() && alt != primary {
			return alt.WriteFrame(f)
		}
		return ErrNoHealthyLane
	}

	// 2. UDP-preferred mode with automatic WhyTLS failover.
	if s.Mode == proto.ModeUDP {
		if udpOK {
			if err := ul.WriteFrame(f); err == nil {
				return nil
			}
		}
		if tlsOK {
			return tl.WriteFrame(f)
		}
		return ErrNoHealthyLane
	}

	// 3. Single-plane fallback when only one plane is currently alive.
	if tlsOK && !udpOK {
		primary := s.pickStreamOrPoolLane(tl, nil, f.StreamID)
		if err := primary.WriteFrame(f); err == nil {
			return nil
		}
		s.laneMu.RLock()
		alt := s.pickBestTLSLaneLocked()
		s.laneMu.RUnlock()
		if alt.IsHealthy() && alt != primary {
			return alt.WriteFrame(f)
		}
		return ErrNoHealthyLane
	}
	if udpOK && !tlsOK {
		return ul.WriteFrame(f)
	}

	// Both WhyTLS Pool and WhyUDP are healthy!

	// 4. Race mode: explicit dual-path redundancy for extreme lossy networks.
	if s.Mode == proto.ModeRace {
		primary, secondary := ul, tl
		if tl.Score() < ul.Score() {
			primary, secondary = tl, ul
		}
		err1 := primary.WriteFrame(f)
		dup := *f
		dup.Flags |= proto.FlagDup
		err2 := secondary.WriteFrame(&dup)
		if err1 == nil || err2 == nil {
			return nil
		}
		return err1
	}

	// 5. Hybrid Smart Primary / Warm-Standby:
	// - Per-stream exact *Lane affinity (spreads concurrent streams across UDP + WhyTLS pool)
	// - Automatic QoS evasion when UDP degrades > 1.8x WhyTLS
	// - Instant zero-drop failover to surviving lane on write error!
	primary, secondary := s.pickHybridLanes(tl, ul, f.StreamID)
	if err := primary.WriteFrame(f); err == nil {
		return nil
	}
	if secondary.IsHealthy() {
		return secondary.WriteFrame(f)
	}
	return ErrNoHealthyLane
}

func (s *Session) pickStreamOrPoolLane(tl, ul *Lane, streamID uint32) *Lane {
	if streamID != 0 {
		s.streamMu.RLock()
		st := s.streams[streamID]
		s.streamMu.RUnlock()
		if st != nil {
			if bound := st.boundLane(); bound.IsHealthy() {
				if ul == nil && bound.Kind == LaneTLS {
					return bound
				}
				if ul != nil {
					return bound
				}
			}
			chosen := tl
			if chosen == nil {
				chosen = ul
			}
			if chosen != nil {
				st.setBoundLane(chosen)
			}
			return chosen
		}
	}
	if tl != nil {
		return tl
	}
	return ul
}

func (s *Session) pickHybridLanes(tl, ul *Lane, streamID uint32) (primary, secondary *Lane) {
	if streamID != 0 {
		s.streamMu.RLock()
		st := s.streams[streamID]
		s.streamMu.RUnlock()
		if st != nil {
			if bound := st.boundLane(); bound.IsHealthy() {
				if bound.Kind == LaneUDP {
					return bound, tl
				}
				return bound, ul
			}
			p, sec := s.pickWeightedLane(tl, ul)
			st.setBoundLane(p)
			return p, sec
		}
	}
	return s.pickWeightedLane(tl, ul)
}

func (s *Session) pickWeightedLane(tl, ul *Lane) (primary, secondary *Lane) {
	tScore := tl.Score()
	uScore := ul.Score()

	// Automatic ISP UDP-QoS evasion: if UDP latency/jitter degrades > 1.8x WhyTLS,
	// route new streams cleanly over the parallel WhyTLS pool until UDP recovers.
	if uScore > tScore*1.8 {
		return tl, ul
	}
	if tScore > uScore*1.8 {
		return ul, tl
	}
	total := tScore + uScore
	udpWeight := int((tScore / total) * 100.0)
	if udpWeight < 20 {
		udpWeight = 20
	} else if udpWeight > 80 {
		udpWeight = 80
	}

	slot := int(s.stripeCounter.Add(1) % 100)
	if slot < udpWeight {
		return ul, tl
	}
	return tl, ul
}

func (s *Session) readLoop(lane *Lane) {
	defer func() {
		_ = lane.Close()
		s.laneMu.Lock()
		if lane.Kind == LaneTLS {
			alive := s.tlsLanes[:0]
			for _, l := range s.tlsLanes {
				if l != lane && l.IsHealthy() {
					alive = append(alive, l)
				}
			}
			s.tlsLanes = alive
		} else if lane.Kind == LaneUDP && s.udpLane == lane {
			s.udpLane = nil
		}
		anyLeft := s.udpLane.IsHealthy() || len(s.tlsLanes) > 0
		s.laneMu.Unlock()

		// Abort streams bound to the dead lane (or all streams if no lane remains)
		// so callers never hang forever on a dropped pooled TLS lane.
		s.streamMu.Lock()
		for id, st := range s.streams {
			if !anyLeft || st.lanePtr.Load() == lane {
				st.closeLocal(ErrNoHealthyLane)
				delete(s.streams, id)
			}
		}
		s.streamMu.Unlock()
		if s.onLaneEnd != nil && !s.closed.Load() {
			s.onLaneEnd(lane.Kind)
		}
	}()

	for {
		f, err := lane.ReadFrame()
		if err != nil {
			return
		}
		s.dispatchFrame(lane, f)
	}
}

func (s *Session) datagramReadLoop(lane *Lane) {
	for {
		b, err := lane.ReceiveDatagram(s.ctx)
		if err != nil {
			return
		}
		for _, decoded := range lane.DecodeDatagram(b) {
			assocID, addr, payload, err := proto.DecodeUDPPacket(decoded)
			if err != nil {
				continue
			}
			if s.onUDPData != nil {
				s.onUDPData(assocID, addr, payload)
			}
		}
	}
}

func (s *Session) dispatchFrame(lane *Lane, f *proto.Frame) {
	switch f.Type {
	case proto.TypeHelloAck:
		// Received pipelined WhyTLS / WhyUDP HelloAck; lazily activate negotiated FEC if requested.
		if f.Flags&proto.FlagDatagramFEC != 0 {
			lane.EnableDatagramFEC(true)
		}
		if f.Flags&proto.FlagPacketFEC != 0 {
			lane.EnablePacketFEC(true)
		}
		return

	case proto.TypePing:
		padLen := 24 + proto.RandIntn(73)
		pong := &proto.Frame{
			Version: proto.Version2,
			Type:    proto.TypePong,
			Flags:   proto.FlagHighPrio | proto.FlagPadded,
			Payload: proto.WrapPaddedPayload(f.Payload, padLen),
		}
		_ = lane.WriteFrame(pong)

	case proto.TypePad:
		return

	case proto.TypePong:
		if len(f.Payload) == 8 {
			sent := int64(binary.BigEndian.Uint64(f.Payload))
			rtt := time.Duration(time.Now().UnixNano() - sent)
			lane.RecordRTT(rtt)
			if lane.Kind == LaneUDP {
				s.laneMu.RLock()
				tl := s.pickBestTLSLaneLocked()
				s.laneMu.RUnlock()
				lane.UpdateMeltState(tl)
			}
		}

	case proto.TypeOpenTCP:
		s.streamMu.Lock()
		if _, exists := s.streams[f.StreamID]; exists {
			s.streamMu.Unlock()
			return
		}
		st := newStream(s, f.StreamID)
		st.setBoundLane(lane)
		s.streams[f.StreamID] = st
		s.streamMu.Unlock()

		addr, _, err := proto.DecodeAddr(f.Payload)
		if err != nil {
			s.sendOpenAck(f.StreamID, err)
			s.removeStream(f.StreamID)
			return
		}
		if s.onOpenTCP != nil {
			go s.onOpenTCP(st, addr)
		} else {
			s.sendOpenAck(f.StreamID, errors.New("tcp handler not configured"))
			s.removeStream(f.StreamID)
		}

	case proto.TypeOpenAck:
		s.streamMu.RLock()
		st := s.streams[f.StreamID]
		s.streamMu.RUnlock()
		if st == nil {
			return
		}
		var ackErr error
		if len(f.Payload) == 0 || f.Payload[0] != 0 {
			msg := "open failed"
			if len(f.Payload) > 1 {
				msg = string(f.Payload[1:])
			}
			ackErr = errors.New(msg)
		}
		st.deliverOpenAck(ackErr)

	case proto.TypeData:
		s.streamMu.RLock()
		st := s.streams[f.StreamID]
		s.streamMu.RUnlock()
		if st == nil {
			return
		}
		if err := st.rb.Push(f.Seq, f.Payload); err != nil && errors.Is(err, proto.ErrReorderOverflow) {
			st.closeLocal(err)
			s.removeStream(f.StreamID)
		}

	case proto.TypeFin:
		s.streamMu.RLock()
		st := s.streams[f.StreamID]
		s.streamMu.RUnlock()
		if st != nil {
			st.rb.PushFin(f.Seq)
		}

	case proto.TypeRst:
		s.streamMu.RLock()
		st := s.streams[f.StreamID]
		s.streamMu.RUnlock()
		if st != nil {
			st.closeLocal(io.ErrUnexpectedEOF)
			s.removeStream(f.StreamID)
		}

	case proto.TypeUDPData:
		assocID, addr, payload, err := proto.DecodeUDPPacket(f.Payload)
		if err != nil {
			return
		}
		if s.onUDPData != nil {
			s.onUDPData(assocID, addr, payload)
		}
	}
}

func (s *Session) sendOpenAck(streamID uint32, dialErr error) {
	var payload []byte
	if dialErr == nil {
		payload = []byte{0}
	} else {
		msg := dialErr.Error()
		if len(msg) > 256 {
			msg = msg[:256]
		}
		payload = append([]byte{1}, []byte(msg)...)
	}
	padProf := s.getPadProfile()
	ackPad := padProf.MinPad + proto.RandIntn(129)
	_ = s.sendFrame(s.ctx, &proto.Frame{
		Version:  proto.Version2,
		Type:     proto.TypeOpenAck,
		Flags:    proto.FlagHighPrio | proto.FlagPadded,
		StreamID: streamID,
		Payload:  proto.WrapPaddedPayload(payload, ackPad),
	}, false)
}

// SendOpenAck lets the server TCP handler acknowledge a stream open request.
func (s *Session) SendOpenAck(streamID uint32, dialErr error) {
	s.sendOpenAck(streamID, dialErr)
}

func (s *Session) removeStream(id uint32) {
	s.streamMu.Lock()
	delete(s.streams, id)
	s.streamMu.Unlock()
}

// Stream is a bidirectional ordered byte stream multiplexed across the Session's
// parallel WhyTLS pool and WhyUDP lane.
type Stream struct {
	ID      uint32
	session *Session
	rb      *proto.ReorderBuffer

	writeMu    sync.Mutex
	nextSeq    uint32
	framesSent uint32
	writeDone  bool
	closed     atomic.Bool
	lanePtr    atomic.Pointer[Lane]

	ackOnce   sync.Once
	openAckCh chan error
}

func (st *Stream) boundLane() *Lane {
	return st.lanePtr.Load()
}

func (st *Stream) setBoundLane(l *Lane) {
	old := st.lanePtr.Swap(l)
	if old != l {
		if old != nil {
			old.DecActiveStreams()
		}
		if l != nil {
			l.IncActiveStreams()
		}
	}
}

func newStream(s *Session, id uint32) *Stream {
	return &Stream{
		ID:        id,
		session:   s,
		rb:        proto.NewReorderBuffer(),
		nextSeq:   1,
		openAckCh: make(chan error, 1),
	}
}

func (st *Stream) deliverOpenAck(err error) {
	st.ackOnce.Do(func() {
		st.openAckCh <- err
	})
}

func (st *Stream) Read(p []byte) (int, error) {
	return st.rb.Read(p)
}

func (st *Stream) Write(p []byte) (int, error) {
	if st.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	st.writeMu.Lock()
	defer st.writeMu.Unlock()

	if st.writeDone || st.closed.Load() {
		return 0, io.ErrClosedPipe
	}

	padProf := st.session.getPadProfile()
	written := 0
	for len(p) > 0 {
		chunkLen := len(p)
		if chunkLen > StreamChunkSize {
			chunkLen = StreamChunkSize
		}

		// WhyTLS Dynamic First-Packet Uneven Splitting:
		// On ~50% of sessions, split an initial handshake-sized write (400..1500B, e.g. inner TLS ClientHello)
		// into 2 unevenly-sized padded frames to destroy inner TLS handshake length signatures.
		if st.framesSent == 0 && padProf.SplitFirst && chunkLen >= 400 && chunkLen <= 1500 {
			splitAt := 120 + proto.RandIntn(chunkLen-240)
			if splitAt > 80 && splitAt < chunkLen-80 {
				chunkLen = splitAt
			}
		}

		chunk := p[:chunkLen]

		seq := st.nextSeq
		st.nextSeq++
		fIdx := st.framesSent
		st.framesSent++

		flags := byte(0)
		payload := chunk
		// Per-session dynamic Anti-TLS-in-TLS Padding (first StopFrames only; ZERO bulk overhead after!).
		// Covers both ClientHello (~517B) AND ServerHello+Certificate chains (up to ~6KB).
		if fIdx < padProf.StopFrames && chunkLen >= 80 && chunkLen <= 6144 {
			span := padProf.MaxPad - padProf.MinPad
			if span < 32 {
				span = 32
			}
			padLen := padProf.MinPad + proto.RandIntn(span)
			if chunkLen > 900 && padLen > 256 {
				padLen = 64 + proto.RandIntn(193)
			}
			payload = proto.WrapPaddedPayload(chunk, padLen)
			flags |= proto.FlagPadded
		}

		f := &proto.Frame{
			Version:  proto.Version2,
			Type:     proto.TypeData,
			Flags:    flags,
			StreamID: st.ID,
			Seq:      seq,
			Payload:  payload,
		}
		if err := st.session.sendFrame(st.session.ctx, f, false); err != nil {
			return written, fmt.Errorf("whynet stream %d write: %w", st.ID, err)
		}
		written += chunkLen
		p = p[chunkLen:]
	}
	return written, nil
}

// CloseWrite sends a FIN frame carrying the exact final sequence number.
func (st *Stream) CloseWrite() error {
	if st.closed.Load() {
		return nil
	}
	st.writeMu.Lock()
	if st.writeDone || st.closed.Load() {
		st.writeMu.Unlock()
		return nil
	}
	st.writeDone = true
	finSeq := st.nextSeq
	st.writeMu.Unlock()

	return st.session.sendFrame(st.session.ctx, &proto.Frame{
		Version:  proto.Version2,
		Type:     proto.TypeFin,
		Flags:    proto.FlagEOF,
		StreamID: st.ID,
		Seq:      finSeq,
	}, false)
}

func (st *Stream) closeLocal(err error) {
	if st.closed.CompareAndSwap(false, true) {
		st.setBoundLane(nil)
	}
	st.rb.CloseWithError(err)
	st.deliverOpenAck(err)
}

func (st *Stream) Close() error {
	_ = st.CloseWrite()
	if st.closed.CompareAndSwap(false, true) {
		st.setBoundLane(nil)
	}
	st.rb.CloseWithError(io.EOF)
	st.session.removeStream(st.ID)
	return nil
}

// ReorderStats returns deduplication and out-of-order reassembly counts for diagnostics.
func (st *Stream) ReorderStats() (duplicates, outOfOrder uint64) {
	return st.rb.Stats()
}

func (st *Stream) LocalAddr() net.Addr                { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0} }
func (st *Stream) RemoteAddr() net.Addr               { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0} }
func (st *Stream) SetDeadline(t time.Time) error      { _ = st.SetReadDeadline(t); return st.SetWriteDeadline(t) }
func (st *Stream) SetReadDeadline(t time.Time) error  { st.rb.SetReadDeadline(t); return nil }
func (st *Stream) SetWriteDeadline(t time.Time) error { return nil }
