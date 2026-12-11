package transport

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/whypuss/why666/whynet/pkg/proto"
)

const (
	// SmallPacketRaceThreshold: in hybrid mode, frames <= this payload size are
	// dual-path raced across both TLS and UDP for minimum tail latency.
	SmallPacketRaceThreshold = 512

	// StreamChunkSize is the maximum payload size per DATA frame during stream Write.
	StreamChunkSize = 32 * 1024

	// MaxQUICDatagramPayload caps raw datagram writes before falling back to framed UDP_DATA.
	MaxQUICDatagramPayload = 1150
)

var (
	ErrNoHealthyLane = errors.New("no healthy transport lane available")
	ErrSessionClosed = errors.New("whynet session closed")
)

// OpenTCPHandler is invoked on the server when a client opens a new TCP stream.
type OpenTCPHandler func(stream *Stream, targetAddr string)

// UDPDataHandler is invoked when a UDP relay packet arrives (via QUIC datagram or framed fallback).
type UDPDataHandler func(assocID uint32, addr string, payload []byte)

// Session binds a TLS 1.3 lane and a QUIC/UDP lane under a single SessionID,
// providing multi-path hybrid acceleration, automatic zero-drop failover,
// per-stream ordered reassembly, and native UDP relay.
type Session struct {
	ID       [proto.SessionIDSize]byte
	IsClient bool
	Mode     proto.Mode

	ctx    context.Context
	cancel context.CancelFunc

	laneMu  sync.RWMutex
	tlsLane *Lane
	udpLane *Lane

	stripeCounter atomic.Uint64
	pacer         *Pacer

	streamMu     sync.RWMutex
	streams      map[uint32]*Stream
	nextStreamID atomic.Uint32

	onOpenTCP OpenTCPHandler
	onUDPData UDPDataHandler
	onLaneEnd func(kind LaneKind)

	closed atomic.Bool
}

// NewSession creates a multi-path WhyNet session.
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
	s := &Session{
		ID:        id,
		IsClient:  isClient,
		Mode:      mode,
		ctx:       ctx,
		cancel:    cancel,
		pacer:     NewPacer(upMbps),
		streams:   make(map[uint32]*Stream),
		onOpenTCP: onOpenTCP,
		onUDPData: onUDPData,
		onLaneEnd: onLaneEnd,
	}
	if isClient {
		// Client allocates odd StreamIDs; server (if ever needed) allocates even.
		s.nextStreamID.Store(1)
	} else {
		s.nextStreamID.Store(2)
	}
	return s
}

func (s *Session) IDHex() string {
	return hex.EncodeToString(s.ID[:])
}

// AttachLane attaches (or hot-replaces) either the TLS or UDP lane on this session
// and starts its background receive loop (plus QUIC Datagram reader if applicable).
func (s *Session) AttachLane(lane *Lane) {
	if s.closed.Load() {
		_ = lane.Close()
		return
	}

	s.laneMu.Lock()
	var old *Lane
	if lane.Kind == LaneTLS {
		old = s.tlsLane
		s.tlsLane = lane
	} else {
		old = s.udpLane
		s.udpLane = lane
	}
	s.laneMu.Unlock()

	if old != nil && old != lane {
		_ = old.Close()
	}

	go s.readLoop(lane)
	if lane.HasDatagrams() {
		go s.datagramReadLoop(lane)
	}
}

// StartProbing launches jittered RTT/jitter probing and silent-lane failover reaping.
// Randomized intervals + padded PING/PONG eliminate fixed-cadence beacon fingerprints.
func (s *Session) StartProbing(interval time.Duration) {
	if interval <= 0 {
		interval = 3 * time.Second
	}
	go func() {
		// Initial RTT sample after a short random jitter (100-400ms).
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
			s.streamMu.RLock()
			active := len(s.streams) > 0
			s.streamMu.RUnlock()

			var nextWait, minIdle, silentTimeout time.Duration
			if active {
				// Active browsing: jittered 2.5s..5.5s, only probe if lane idle >= 2.5s.
				nextWait = time.Duration(2500+proto.RandIntn(3000)) * time.Millisecond
				minIdle = 2500 * time.Millisecond
				silentTimeout = 10 * time.Second
			} else {
				// Completely idle: jittered 8s..16s backoff to save battery & stay quiet.
				nextWait = time.Duration(8000+proto.RandIntn(8000)) * time.Millisecond
				minIdle = 7 * time.Second
				silentTimeout = 28 * time.Second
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
	lanes := []*Lane{s.tlsLane, s.udpLane}
	s.laneMu.RUnlock()

	for _, l := range lanes {
		if !l.IsHealthy() {
			continue
		}
		idle := l.IdleDuration()
		if idle > silentTimeout {
			_ = l.Close()
			continue
		}
		// Skip PING while real traffic is already proving liveness!
		if minIdle > 0 && idle < minIdle {
			continue
		}
		var ts [8]byte
		binary.BigEndian.PutUint64(ts[:], uint64(time.Now().UnixNano()))
		padLen := 24 + proto.RandIntn(73) // 24..96 random bytes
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

// LaneSnapshot returns live telemetry of both TLS and UDP lanes.
func (s *Session) LaneSnapshot() (tlsStats LaneStats, udpStats LaneStats) {
	s.laneMu.RLock()
	tl, ul := s.tlsLane, s.udpLane
	s.laneMu.RUnlock()
	if tl != nil {
		tlsStats = tl.Stats()
	} else {
		tlsStats = LaneStats{Kind: LaneTLS}
	}
	if ul != nil {
		udpStats = ul.Stats()
	} else {
		udpStats = LaneStats{Kind: LaneUDP}
	}
	return tlsStats, udpStats
}

// HasAnyHealthyLane returns true if at least one transport plane is active.
func (s *Session) HasAnyHealthyLane() bool {
	s.laneMu.RLock()
	ok := s.tlsLane.IsHealthy() || s.udpLane.IsHealthy()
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
	tl, ul := s.tlsLane, s.udpLane
	s.tlsLane = nil
	s.udpLane = nil
	s.laneMu.Unlock()

	if tl != nil {
		_ = tl.Close()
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

// OpenTCP opens a new multiplexed hybrid-accelerated TCP stream to targetAddr.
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

	openPad := 32 + proto.RandIntn(129) // 32..160 random bytes to mask stream-open size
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
			Version:  proto.Version1,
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
// falling back seamlessly to framed TypeUDPData over the active lane.
func (s *Session) SendUDP(ctx context.Context, assocID uint32, targetAddr string, payload []byte) error {
	if s.closed.Load() {
		return ErrSessionClosed
	}
	packed, err := proto.EncodeUDPPacket(assocID, targetAddr, payload)
	if err != nil {
		return err
	}

	// Prefer native QUIC Datagram (unreliable, zero HoL blocking) unless strict TLS mode.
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

	// Fallback to framed UDP_DATA over TLS / QUIC stream.
	f := &proto.Frame{
		Version: proto.Version1,
		Type:    proto.TypeUDPData,
		Flags:   proto.FlagHighPrio,
		Payload: packed,
	}
	return s.sendFrame(ctx, f, false)
}

// sendFrame implements the core WhyNet Hybrid Scheduler across TLS and UDP lanes.
func (s *Session) sendFrame(ctx context.Context, f *proto.Frame, raceEligible bool) error {
	if s.closed.Load() {
		return ErrSessionClosed
	}
	if s.pacer != nil && f.Type == proto.TypeData {
		if err := s.pacer.Wait(ctx, len(f.Payload)); err != nil {
			return err
		}
	}

	s.laneMu.RLock()
	tl := s.tlsLane
	ul := s.udpLane
	s.laneMu.RUnlock()

	tlsOK := tl.IsHealthy()
	udpOK := ul.IsHealthy()

	if !tlsOK && !udpOK {
		return ErrNoHealthyLane
	}

	// 1. Strict TLS mode.
	if s.Mode == proto.ModeTLS {
		if !tlsOK {
			return ErrNoHealthyLane
		}
		return tl.WriteFrame(f)
	}

	// 2. UDP-preferred mode with automatic TLS failover.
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

	// 3. Single-lane fallback when only one plane is currently alive.
	if tlsOK && !udpOK {
		return tl.WriteFrame(f)
	}
	if udpOK && !tlsOK {
		return ul.WriteFrame(f)
	}

	// Both TLS and UDP lanes are healthy!

	// 4. Race mode: explicit dual-path redundancy for extreme packet-loss networks.
	// In hybrid mode we intentionally avoid dual-sending every small packet so passive
	// DPI cannot correlate identical simultaneous TCP+UDP traffic bursts.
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

	// 5. Hybrid Smart Primary / Warm-Standby scheduling:
	// - Per-stream lane affinity prevents cross-lane ReorderBuffer stalls
	// - Automatic QoS evasion shifts new streams away from throttled UDP -> TCP
	// - Instant zero-drop failover to the surviving lane on any write error!
	primary, secondary := s.pickLaneForFrame(tl, ul, f.StreamID)
	if err := primary.WriteFrame(f); err == nil {
		return nil
	}
	return secondary.WriteFrame(f)
}

func (s *Session) pickLaneForFrame(tl, ul *Lane, streamID uint32) (primary, secondary *Lane) {
	// Keep all bulk chunks of the same stream on one healthy lane while balancing
	// concurrent streams across TCP and UDP by live RTT/jitter/in-flight score.
	if streamID != 0 {
		s.streamMu.RLock()
		st := s.streams[streamID]
		s.streamMu.RUnlock()
		if st != nil {
			pref := st.preferredLane()
			if pref == LaneUDP {
				return ul, tl
			}
			if pref == LaneTLS {
				return tl, ul
			}
			p, sec := s.pickWeightedLane(tl, ul)
			st.setPreferredLane(p.Kind)
			return p, sec
		}
	}
	return s.pickWeightedLane(tl, ul)
}

func (s *Session) pickWeightedLane(tl, ul *Lane) (primary, secondary *Lane) {
	tScore := tl.Score()
	uScore := ul.Score()

	// Automatic ISP UDP-QoS evasion: if UDP latency/jitter degrades > 1.8x TCP,
	// route new streams cleanly over TCP until UDP recovers.
	if uScore > tScore*1.8 {
		return tl, ul
	}
	// When both are healthy, prefer UDP/QUIC (no TCP HoL blocking) ~75% while still
	// letting TCP share concurrent streams cleanly without unnatural double-flooding.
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
		if lane.Kind == LaneTLS && s.tlsLane == lane {
			s.tlsLane = nil
		} else if lane.Kind == LaneUDP && s.udpLane == lane {
			s.udpLane = nil
		}
		s.laneMu.Unlock()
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
		assocID, addr, payload, err := proto.DecodeUDPPacket(b)
		if err != nil {
			continue
		}
		if s.onUDPData != nil {
			s.onUDPData(assocID, addr, payload)
		}
	}
}

func (s *Session) dispatchFrame(lane *Lane, f *proto.Frame) {
	switch f.Type {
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
		// Decoy chaff frame — intentionally discarded.
		return

	case proto.TypePong:
		if len(f.Payload) == 8 {
			sent := int64(binary.BigEndian.Uint64(f.Payload))
			rtt := time.Duration(time.Now().UnixNano() - sent)
			lane.RecordRTT(rtt)
		}

	case proto.TypeOpenTCP:
		// Deduplicate raced OPEN_TCP frames arriving on both TLS & UDP!
		s.streamMu.Lock()
		if _, exists := s.streams[f.StreamID]; exists {
			s.streamMu.Unlock()
			return
		}
		st := newStream(s, f.StreamID)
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
	ackPad := 32 + proto.RandIntn(129)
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
// TLS and UDP lanes.
type Stream struct {
	ID      uint32
	session *Session
	rb      *proto.ReorderBuffer

	writeMu    sync.Mutex
	nextSeq    uint32
	framesSent uint32
	writeDone  bool
	closed     atomic.Bool
	prefLane   atomic.Int32 // 0=unset, 1=TLS, 2=UDP

	ackOnce   sync.Once
	openAckCh chan error
}

func (st *Stream) preferredLane() LaneKind {
	switch st.prefLane.Load() {
	case 1:
		return LaneTLS
	case 2:
		return LaneUDP
	default:
		return ""
	}
}

func (st *Stream) setPreferredLane(k LaneKind) {
	if k == LaneTLS {
		st.prefLane.Store(1)
	} else if k == LaneUDP {
		st.prefLane.Store(2)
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

	written := 0
	for len(p) > 0 {
		chunkLen := len(p)
		if chunkLen > StreamChunkSize {
			chunkLen = StreamChunkSize
		}
		chunk := make([]byte, chunkLen)
		copy(chunk, p[:chunkLen])

		seq := st.nextSeq
		st.nextSeq++
		fIdx := st.framesSent
		st.framesSent++

		flags := byte(0)
		payload := chunk
		// Anti-TLS-in-TLS Smart Padding (AnyTLS-inspired):
		// Only shape the first 8 frames of each stream where inner TLS ClientHello/ServerHello
		// handshakes live; frames 9+ run with ZERO padding for full wire-speed bulk throughput!
		if fIdx < 8 && chunkLen >= 160 && chunkLen <= 2048 {
			var padLen int
			if chunkLen <= 900 {
				padLen = 64 + proto.RandIntn(257) // 64..320 random bytes
			} else {
				padLen = 32 + proto.RandIntn(113) // 32..144 random bytes (MTU-friendly for QUIC)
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

// CloseWrite sends a FIN frame carrying the exact final sequence number so the peer
// delivers io.EOF only after all preceding out-of-order chunks have arrived.
func (st *Stream) CloseWrite() error {
	st.writeMu.Lock()
	if st.writeDone {
		st.writeMu.Unlock()
		return nil
	}
	st.writeDone = true
	finSeq := st.nextSeq
	st.writeMu.Unlock()

	return st.session.sendFrame(st.session.ctx, &proto.Frame{
		Version:  proto.Version1,
		Type:     proto.TypeFin,
		Flags:    proto.FlagEOF,
		StreamID: st.ID,
		Seq:      finSeq,
	}, true)
}

func (st *Stream) closeLocal(err error) {
	st.closed.Store(true)
	st.rb.CloseWithError(err)
	st.deliverOpenAck(err)
}

func (st *Stream) Close() error {
	_ = st.CloseWrite()
	st.closed.Store(true)
	st.rb.CloseWithError(io.EOF)
	st.session.removeStream(st.ID)
	return nil
}

// ReorderStats returns deduplication and out-of-order reassembly counts for diagnostics.
func (st *Stream) ReorderStats() (duplicates, outOfOrder uint64) {
	return st.rb.Stats()
}
