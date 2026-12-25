package proto

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/metacubex/utls"
	"golang.org/x/crypto/blake2b"
)

const (
	// StealthUDPHeaderSize is the fixed outer framing overhead of StealthPacketConn:
	// [1B QUIC-like short header][8B salt][8B MAC tag][2B masked orig length].
	StealthUDPHeaderSize = 19

	// MaxStealthUDPPacketSize caps outer UDP payload for Long-Header Initial tail-padding
	// (staying <= 1350B so Initial handshakes never fragment on narrow 4G/5G/PPPoE links).
	MaxStealthUDPPacketSize = 1350

	// MaxInnerQUICPacketSize caps 1-RTT QUIC payloads at 1420B so BOTH raw 1-RTT packets
	// (1420 + 19 = 1439B) AND adaptive Packet FEC data/parity packets (1420 + 6 + 2 + 19 = 1447B)
	// fit strictly inside quic-go's 1452B receive buffer AND 1500B IPv4/IPv6 Ethernet MTU!
	MaxInnerQUICPacketSize = 1420
	MaxOuterUDPPacketSize  = MaxInnerQUICPacketSize + StealthUDPHeaderSize // 1439B

	// StealthCtrlPrefix marks authenticated internal StealthPacketConn control datagrams
	// (0x00 is guaranteed non-QUIC because RFC 9000 Fixed Bit 0x40 is always 1).
	StealthCtrlPrefix    byte = 0x00
	StealthCtrlECMPReq   byte = 0x01 // [0x00][0x01][8B clientNonce][4B authBucket][0..48B random pad]
	StealthCtrlECMPReply byte = 0x02 // [0x00][0x02][8B clientNonce]
	maxStealthPeers           = 4096

	// TailDupMaxPayload caps the Adaptive QUIC Tail-Loss Guard so only small packets
	// (QUIC Handshake, DNS, API/burst tails <= 380B) are duplicated under >=4% sustained loss.
	TailDupMaxPayload = 380
	// TailDupLossThreshold is the minimum observed channel random loss (4%) before Tail Dup activates.
	TailDupLossThreshold = 0.04
	// tailDupMinIntervalNs throttles TailDup to at most 1 duplicate per 3ms (~333 pkt/s)
	// so continuous high-rate QUIC ACK streams during 300+ Mbps downloads are never doubled.
	tailDupMinIntervalNs = int64(3 * time.Millisecond)
)

// ReplayCache is a bounded, lock-safe TTL replay detector used to reject GFW active
// replay probes on both TCP ClientHello SessionIDs and UDP QUIC Initial packets.
type ReplayCache struct {
	mu      sync.Mutex
	ttlSec  int64
	maxSize int
	seen    map[[16]byte]int64
}

func NewReplayCache(ttl time.Duration, maxSize int) *ReplayCache {
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	if maxSize <= 0 {
		maxSize = 65536
	}
	return &ReplayCache{
		ttlSec:  int64(ttl.Seconds()),
		maxSize: maxSize,
		seen:    make(map[[16]byte]int64, 1024),
	}
}

// CheckAndAdd returns true if nonce has not been seen within the TTL window,
// and records it atomically. Returns false on replay.
func (rc *ReplayCache) CheckAndAdd(nonce []byte, nowUnix int64) bool {
	if rc == nil {
		return true
	}
	var key [16]byte
	copy(key[:], nonce)

	rc.mu.Lock()
	defer rc.mu.Unlock()

	if exp, exists := rc.seen[key]; exists && exp > nowUnix {
		return false
	}
	if len(rc.seen) >= rc.maxSize {
		for k, exp := range rc.seen {
			if exp <= nowUnix {
				delete(rc.seen, k)
			}
		}
		// If still full under flood, evict oldest quarter safely.
		if len(rc.seen) >= rc.maxSize {
			removed := 0
			target := rc.maxSize / 4
			for k := range rc.seen {
				delete(rc.seen, k)
				removed++
				if removed >= target {
					break
				}
			}
		}
	}
	rc.seen[key] = nowUnix + rc.ttlSec
	return true
}

// ClockCalibrator computes an in-memory virtual UTC offset using public HTTPS Date headers.
// This allows unprivileged LXC/NAT VPS containers (which cannot change host system time)
// to maintain tight anti-replay auth windows without breaking on drifted host clocks.
type ClockCalibrator struct {
	offsetNs   atomic.Int64
	calibrated atomic.Bool
}

func NewClockCalibrator() *ClockCalibrator {
	return &ClockCalibrator{}
}

func (cc *ClockCalibrator) Now() time.Time {
	if cc == nil {
		return time.Now()
	}
	return time.Now().Add(time.Duration(cc.offsetNs.Load()))
}

func (cc *ClockCalibrator) IsCalibrated() bool {
	return cc != nil && cc.calibrated.Load()
}

func (cc *ClockCalibrator) Offset() time.Duration {
	if cc == nil {
		return 0
	}
	return time.Duration(cc.offsetNs.Load())
}

// Sync probes well-known HTTPS endpoints (HEAD only) to estimate UTC clock skew.
func (cc *ClockCalibrator) Sync(ctx context.Context) (time.Duration, bool) {
	if cc == nil {
		return 0, false
	}
	hc := &http.Client{
		Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	urls := []string{
		"https://www.cloudflare.com/",
		"https://www.apple.com/",
		"https://www.microsoft.com/",
	}
	for _, u := range urls {
		req, err := http.NewRequestWithContext(ctx, http.MethodHead, u, nil)
		if err != nil {
			continue
		}
		t0 := time.Now()
		resp, err := hc.Do(req)
		if err != nil {
			continue
		}
		_ = resp.Body.Close()
		dateHdr := resp.Header.Get("Date")
		if dateHdr == "" {
			continue
		}
		remoteTime, err := http.ParseTime(dateHdr)
		if err != nil {
			continue
		}
		mid := t0.Add(time.Since(t0) / 2)
		off := remoteTime.Sub(mid)
		// Ignore negligible <3s differences (HTTP Date has 1-second granularity).
		if off > -3*time.Second && off < 3*time.Second {
			off = 0
		}
		cc.offsetNs.Store(int64(off))
		cc.calibrated.Store(true)
		return off, true
	}
	return 0, false
}

// --- TCP Stealth Gate (REALITY-Style ClientHello SessionID Auth + Chrome uTLS) ---

func deriveTCPGateKey(token string) [32]byte {
	return sha256.Sum256([]byte("whynet-v2-tcp-gate:" + token))
}

func computeTCPGateTag(key []byte, nonce []byte, bucket int64) [16]byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(nonce)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(bucket))
	mac.Write(b[:])
	sum := mac.Sum(nil)
	var out [16]byte
	copy(out[:], sum[:16])
	return out
}

// MakeStealthSessionID creates a 32-byte TLS 1.3 legacy_session_id that is
// cryptographically indistinguishable from uniform random bytes to passive DPI,
// while authenticating the client to the WhyNet TCP Stealth Gate before TLS termination.
func MakeStealthSessionID(token string, now time.Time) ([32]byte, error) {
	var sid [32]byte
	if _, err := io.ReadFull(rand.Reader, sid[:16]); err != nil {
		return sid, err
	}
	key := deriveTCPGateKey(token)
	tag := computeTCPGateTag(key[:], sid[:16], CurrentAuthBucket(now))
	copy(sid[16:32], tag[:])
	return sid, nil
}

// VerifyStealthSessionID validates a 32-byte ClientHello SessionID against token,
// checking the replay cache to defeat GFW ClientHello replay probing.
func VerifyStealthSessionID(token string, sid [32]byte, now time.Time, tightWindow bool, rc *ReplayCache) bool {
	key := deriveTCPGateKey(token)
	nonce := sid[:16]
	gotTag := sid[16:32]
	cur := CurrentAuthBucket(now)

	matched := false
	// Fast path: ±3 minutes (±6 buckets).
	for delta := int64(-6); delta <= 6; delta++ {
		exp := computeTCPGateTag(key[:], nonce, cur+delta)
		if subtle.ConstantTimeCompare(gotTag, exp[:]) == 1 {
			matched = true
			break
		}
	}
	if !matched && !tightWindow {
		// Fallback only when server could not calibrate UTC clock (e.g. offline LAN/LXC).
		for delta := int64(7); delta <= AuthMaxSkewBuckets; delta++ {
			expPos := computeTCPGateTag(key[:], nonce, cur+delta)
			if subtle.ConstantTimeCompare(gotTag, expPos[:]) == 1 {
				matched = true
				break
			}
			expNeg := computeTCPGateTag(key[:], nonce, cur-delta)
			if subtle.ConstantTimeCompare(gotTag, expNeg[:]) == 1 {
				matched = true
				break
			}
		}
	}
	if !matched {
		return false
	}
	return rc.CheckAndAdd(nonce, now.Unix())
}

// ReadTLSClientHelloRecord reads the initial TLS ClientHello record from conn without
// terminating TLS, returning the exact raw bytes so unauthorized traffic can be
// transparently spliced to the real SNI target (REALITY-grade active-probing defense).
func ReadTLSClientHelloRecord(r io.Reader) (raw []byte, sid [32]byte, hasSID bool, err error) {
	var recHdr [5]byte
	if _, err = io.ReadFull(r, recHdr[:]); err != nil {
		return nil, sid, false, err
	}
	// Must be TLS Handshake record (0x16) with major version 0x03.
	if recHdr[0] != 0x16 || recHdr[1] != 0x03 {
		return recHdr[:], sid, false, nil
	}
	recLen := int(binary.BigEndian.Uint16(recHdr[3:5]))
	if recLen <= 0 || recLen > 16384 {
		return recHdr[:], sid, false, nil
	}
	raw = make([]byte, 5+recLen)
	copy(raw[:5], recHdr[:])
	if _, err = io.ReadFull(r, raw[5:]); err != nil {
		return raw[:5], sid, false, err
	}
	// Handshake header: [5]=0x01 (ClientHello), [6..8]=len, [9..10]=version,
	// [11..42]=random(32), [43]=session_id_len, [44..75]=session_id(32).
	if len(raw) >= 76 && raw[5] == 0x01 && raw[43] == 32 {
		copy(sid[:], raw[44:76])
		hasSID = true
	}
	return raw, sid, hasSID, nil
}

// DialWhyTLS performs a WhyTLS Chrome uTLS TLS 1.3 handshake over rawConn:
//   - Zero-SNI by default (omits SNI extension cleanly when sni is empty/IP/localhost,
//     eliminating third-party SNI blacklist & ASN-mismatch risks like AnyTLS).
//   - Embeds the hidden 32-byte anti-replay SessionID HMAC to unlock the Ghost Gate.
//   - ZERO custom ALPN strings ("h2", "http/1.1" only).
func DialWhyTLS(ctx context.Context, rawConn net.Conn, sni, token string, insecure bool, pinSHA256 string) (net.Conn, error) {
	cleanSNI := strings.TrimSpace(sni)
	if cleanSNI == "" || strings.EqualFold(cleanSNI, "localhost") || net.ParseIP(cleanSNI) != nil {
		cleanSNI = ""
	}
	cleanPin := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(pinSHA256), ":", ""))
	uCfg := &utls.Config{
		ServerName: cleanSNI,
		MinVersion: utls.VersionTLS13,
	}
	if cleanPin != "" {
		uCfg.InsecureSkipVerify = true
		uCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("peer presented no certificate")
			}
			sum := sha256.Sum256(rawCerts[0])
			got := hex.EncodeToString(sum[:])
			if got != cleanPin {
				return fmt.Errorf("certificate pinSHA256 mismatch: got %s, want %s", got, cleanPin)
			}
			return nil
		}
	} else if insecure || cleanSNI == "" {
		uCfg.InsecureSkipVerify = true
	}

	// Avoid JA4 / RFC extension contradictions on bare-IP Zero-SNI links:
	// Chrome never sends ALPN=h2, ALPS(h2), or ECH GREASE without SNI.
	// Strip ALPN + ALPS + ECH GREASE deterministically on Zero-SNI while keeping
	// full TLS 1.3 (supported_versions 0x0304 + 32B SessionID HMAC); when a concrete
	// SNI is configured, use full Chrome uTLS.
	var uconn *utls.UConn
	if cleanSNI == "" {
		if spec, specErr := utls.UTLSIdToSpec(utls.HelloChrome_Auto); specErr == nil {
			filtered := make([]utls.TLSExtension, 0, len(spec.Extensions))
			for _, ext := range spec.Extensions {
				switch ext.(type) {
				case *utls.ALPNExtension,
					*utls.ApplicationSettingsExtension,
					*utls.ApplicationSettingsExtensionNew,
					*utls.GREASEEncryptedClientHelloExtension:
					continue
				}
				filtered = append(filtered, ext)
			}
			spec.Extensions = filtered
			uconn = utls.UClient(rawConn, uCfg, utls.HelloCustom)
			if err := uconn.ApplyPreset(&spec); err != nil {
				return nil, fmt.Errorf("whytls apply preset: %w", err)
			}
		}
	}
	if uconn == nil {
		uconn = utls.UClient(rawConn, uCfg, utls.HelloChrome_Auto)
	}
	if err := uconn.BuildHandshakeState(); err != nil {
		return nil, fmt.Errorf("whytls build state: %w", err)
	}
	sid, err := MakeStealthSessionID(token, time.Now())
	if err != nil {
		return nil, fmt.Errorf("whytls sid: %w", err)
	}
	uconn.HandshakeState.Hello.SessionId = sid[:]
	if err := uconn.MarshalClientHello(); err != nil {
		return nil, fmt.Errorf("whytls marshal hello: %w", err)
	}
	if err := uconn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return uconn, nil
}

// DialStealthTLS is an alias for DialWhyTLS.
func DialStealthTLS(ctx context.Context, rawConn net.Conn, sni, token string, insecure bool, pinSHA256 string) (net.Conn, error) {
	return DialWhyTLS(ctx, rawConn, sni, token, insecure, pinSHA256)
}

// WhyTLSPadProfile holds a unique per-session dynamic Anti-TLS-in-TLS padding curve
// (unlike AnyTLS's public static padding_scheme, every session uses a distinct shape).
type WhyTLSPadProfile struct {
	StopFrames uint32 // Number of initial stream frames shaped (6..10); frames >= StopFrames have ZERO padding
	MinPad     int    // Minimum random padding bytes (48..127)
	MaxPad     int    // Maximum random padding bytes (208..496)
	SplitFirst bool   // Whether to split handshake-sized first writes into 2 uneven frames
	ChaffProb  int    // Percentage chance (0..100) to emit a decoy TypePad frame on stream open
}

// DefaultWhyTLSPadProfile returns a safe fallback dynamic padding profile.
func DefaultWhyTLSPadProfile() WhyTLSPadProfile {
	return WhyTLSPadProfile{
		StopFrames: 8,
		MinPad:     64,
		MaxPad:     320,
		SplitFirst: true,
		ChaffProb:  25,
	}
}

// NewWhyTLSPadProfile deterministically derives a per-session padding profile from token + sessionID.
func NewWhyTLSPadProfile(token string, sessionID [SessionIDSize]byte) WhyTLSPadProfile {
	h := sha256.New()
	h.Write([]byte("whytls-pad-curve:"))
	h.Write([]byte(token))
	h.Write([]byte(":"))
	h.Write(sessionID[:])
	seed := h.Sum(nil)

	minPad := 48 + int(seed[1]%80)
	maxPad := minPad + 160 + int(seed[2]%240)
	return WhyTLSPadProfile{
		StopFrames: uint32(6 + int(seed[0]%5)), // 6..10 frames
		MinPad:     minPad,
		MaxPad:     maxPad,
		SplitFirst: (seed[3] & 1) == 1,
		ChaffProb:  15 + int(seed[4]%26), // 15%..40%
	}
}

// --- UDP Stealth PacketConn (QUIC 1-RTT Masking + Zero-Response Silent Drop) ---

var udpBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 2048)
		return &b
	},
}

var gsoBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 65536)
		return &b
	},
}

// StealthPacketConn wraps a net.PacketConn so that:
//  1. Every outgoing UDP packet looks like an encrypted QUIC 1-RTT Short Header packet
//     with a per-packet 8-byte salt and 8-byte MAC tag (19B overhead).
//  2. QUIC Long Header packets (Initial/Handshake) are FULLY XOR-masked + randomly
//     tail-padded, preventing passive DPI from decrypting RFC 9001 Initial packets
//     (hiding SNI, ALPN, and certificates completely).
//  3. QUIC 1-RTT bulk packets only mask their first 30 header bytes (no double-encryption
//     of already AEAD-encrypted payloads!), keeping throughput ~99% of raw QUIC.
//  4. On the server, ANY unauthenticated or replayed UDP probe is SILENTLY DROPPED
//     before ever reaching quic-go, defeating active UDP/QUIC probing completely.
type stealthPeer struct {
	addr         net.Addr
	lossBits     atomic.Uint64
	safeWire     atomic.Int32
	fecEn        atomic.Bool
	fecActive    atomic.Bool // lock-free mirror of fecEnc.IsActive()
	workFlag     atomic.Bool // true iff loss >= TailDupLossThreshold or safeWire > 0
	lastSeenNano atomic.Int64
	mu           sync.Mutex
	fecEnc       *PacketFECEncoder
	fecDec       *PacketFECDecoder
}

type recoveredPkt struct {
	data []byte
	addr net.Addr
}

const maxRecoveredQueue = 64

type StealthPacketConn struct {
	net.PacketConn
	key          [32]byte
	isServer     bool
	replay       *ReplayCache
	bootKey0     uint64
	bootKey1     uint64
	saltSeq      atomic.Uint64
	fragSeq      atomic.Uint32
	lossRateBits atomic.Uint64 // lock-free float64 observed channel loss rate (0..1)
	maxSafeWire  atomic.Int32  // client lock-free discovered safe outer wire ceiling (0 = disabled)
	tailDupSent     atomic.Uint64
	lastTailDupNano atomic.Int64
	fragSent        atomic.Uint64

	// Client-mode Extreme-Loss Packet FEC (lazily initialized; 0 bytes RAM on clean links)
	pktFECEnabled atomic.Bool
	clientFECMu   sync.Mutex
	pktFECEnc     *PacketFECEncoder
	pktFECDec     *PacketFECDecoder
	clientRAddr   atomic.Value // stores net.Addr for async 8ms burst-tail FEC flush & runtime blackhole guard

	// Server-mode per-peer state.
	// peerActiveCount is non-zero ONLY when at least one peer has loss >= 3% or safeWire > 0,
	// keeping the clean-link server WriteTo hot path 100% zero-lock and zero-allocation!
	hasPeers        atomic.Bool
	peerActiveCount atomic.Int32
	peersMu         sync.RWMutex
	peers           map[string]*stealthPeer

	// Sub-MTU fragment reassembly (lazily allocated) & zero-delay FEC recovery queue
	fragOnce       sync.Once
	frags          *fragReassembler
	recoveredCount atomic.Int32
	recoveredMu    sync.Mutex
	recoveredQ     []recoveredPkt

	// Passive size-blackhole self-healing
	sizeProbeCh         chan sizeProbeEcho
	smallRxCount        atomic.Uint64
	lastRuntimeProbeSec atomic.Int64
	runtimeProbing      atomic.Bool
}

func (s *StealthPacketConn) stealthCore() *StealthPacketConn {
	return s
}

func (s *StealthPacketConn) getFragReassembler() *fragReassembler {
	s.fragOnce.Do(func() {
		s.frags = newFragReassembler()
	})
	return s.frags
}

// Close stops any active Packet FEC burst-tail flush timers and closes the underlying socket.
func (s *StealthPacketConn) Close() error {
	if s == nil {
		return nil
	}
	s.clientFECMu.Lock()
	if s.pktFECEnc != nil {
		s.pktFECEnc.Close()
	}
	s.clientFECMu.Unlock()

	if s.hasPeers.Load() {
		s.peersMu.Lock()
		for k, p := range s.peers {
			p.mu.Lock()
			if p.fecEnc != nil {
				p.fecEnc.Close()
			}
			p.mu.Unlock()
			delete(s.peers, k)
		}
		s.hasPeers.Store(false)
		s.peerActiveCount.Store(0)
		s.peersMu.Unlock()
	}
	return s.PacketConn.Close()
}

// SetLossRate updates the live observed channel random loss rate (0..1) used by
// the Adaptive QUIC Tail-Loss Guard, Extreme-Loss Packet FEC (>=10%), and runtime
// passive size-blackhole guard. Safe for concurrent calls.
func (s *StealthPacketConn) SetLossRate(loss float64) {
	if s == nil {
		return
	}
	if loss < 0 {
		loss = 0
	}
	if loss > 1 {
		loss = 1
	}
	s.lossRateBits.Store(math.Float64bits(loss))

	if !s.isServer && s.pktFECEnabled.Load() {
		s.clientFECMu.Lock()
		if s.pktFECEnc == nil && loss >= PktFECActivateLoss {
			s.pktFECEnc = NewPacketFECEncoder(s.flushClientFECParities)
			s.pktFECEnc.SetEnabled(true)
		}
		enc := s.pktFECEnc
		s.clientFECMu.Unlock()
		if enc != nil {
			enc.UpdateLoss(loss)
		}
	}

	// Runtime passive size-blackhole guard: if sustained severe loss (>=50%) occurs while
	// small packets are still flowing cleanly, quietly probe stepped sizes without dropping QUIC.
	if !s.isServer && loss >= 0.50 && s.maxSafeWire.Load() == 0 && s.smallRxCount.Load() >= 2 {
		s.maybeTriggerRuntimeBlackholeProbe()
	}
}

func (s *StealthPacketConn) maybeTriggerRuntimeBlackholeProbe() {
	raddrVal := s.clientRAddr.Load()
	raddr, ok := raddrVal.(net.Addr)
	if !ok || raddr == nil {
		return
	}
	nowSec := time.Now().Unix()
	last := s.lastRuntimeProbeSec.Load()
	if last != 0 && nowSec-last < int64(runtimeProbeCooldown.Seconds()) {
		return
	}
	if !s.runtimeProbing.CompareAndSwap(false, true) {
		return
	}
	s.lastRuntimeProbeSec.Store(nowSec)
	go func() {
		defer s.runtimeProbing.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), sizeProbeMaxWait+200*time.Millisecond)
		defer cancel()
		best, ok := ProbeSafeWireSize(ctx, s, raddr, RuntimeBlackholeSizeSteps, 150*time.Millisecond, false)
		if ok && best >= MinSafeWireSize && best < MaxStealthUDPPacketSize {
			s.SetMaxSafeWireSize(best)
			DefaultMTUPathCache.Store(raddr.String(), best)
			SendMTUHint(s, raddr, best)
		}
	}()
}

// SetPacketFECEnabled enables/disables Extreme-Loss QUIC Packet FEC on a client StealthPacketConn.
func (s *StealthPacketConn) SetPacketFECEnabled(on bool) {
	if s == nil {
		return
	}
	s.pktFECEnabled.Store(on)
	if !on {
		s.clientFECMu.Lock()
		if s.pktFECEnc != nil {
			s.pktFECEnc.SetEnabled(false)
		}
		s.clientFECMu.Unlock()
		return
	}
	// If loss is already >=10%, wake encoder immediately.
	if loss := s.LossRate(); loss >= PktFECActivateLoss {
		s.SetLossRate(loss)
	}
}

// SetMaxSafeWireSize clamps outgoing outer UDP packet size on blackholed/low-MTU links.
// Pass 0 to disable fragmentation (default on healthy links).
func (s *StealthPacketConn) SetMaxSafeWireSize(safeWire int) {
	if s == nil {
		return
	}
	if safeWire <= 0 || safeWire >= MaxStealthUDPPacketSize {
		s.maxSafeWire.Store(0)
		return
	}
	if safeWire < MinSafeWireSize {
		safeWire = MinSafeWireSize
	}
	s.maxSafeWire.Store(int32(safeWire))
}

// MaxSafeWireSize returns the active safe outer wire ceiling (0 if disabled).
func (s *StealthPacketConn) MaxSafeWireSize() int {
	if s == nil {
		return 0
	}
	return int(s.maxSafeWire.Load())
}

// PacketFECActive reports whether Extreme-Loss QUIC Packet FEC is currently emitting parity.
func (s *StealthPacketConn) PacketFECActive() bool {
	if s == nil {
		return false
	}
	s.clientFECMu.Lock()
	enc := s.pktFECEnc
	s.clientFECMu.Unlock()
	return enc != nil && enc.IsActive()
}

// PacketFECRecoveredCount returns total lost QUIC packets reconstructed by Packet FEC.
func (s *StealthPacketConn) PacketFECRecoveredCount() uint64 {
	if s == nil {
		return 0
	}
	var total uint64
	s.clientFECMu.Lock()
	if s.pktFECDec != nil {
		total += s.pktFECDec.RecoveredCount()
	}
	s.clientFECMu.Unlock()
	if s.hasPeers.Load() {
		s.peersMu.RLock()
		for _, p := range s.peers {
			p.mu.Lock()
			if p.fecDec != nil {
				total += p.fecDec.RecoveredCount()
			}
			p.mu.Unlock()
		}
		s.peersMu.RUnlock()
	}
	return total
}

// FragSentCount returns the number of sub-MTU StealthCtrlFrag packets emitted.
func (s *StealthPacketConn) FragSentCount() uint64 {
	if s == nil {
		return 0
	}
	return s.fragSent.Load()
}

func (s *StealthPacketConn) getOrCreatePeer(addr net.Addr) *stealthPeer {
	key := addr.String()
	now := time.Now().UnixNano()
	s.peersMu.RLock()
	p := s.peers[key]
	s.peersMu.RUnlock()
	if p != nil {
		p.lastSeenNano.Store(now)
		return p
	}
	s.peersMu.Lock()
	if s.peers == nil {
		s.peers = make(map[string]*stealthPeer, 8)
	}
	p = s.peers[key]
	if p == nil {
		if len(s.peers) >= maxStealthPeers {
			// Evict stale entries before accepting a new peer (prevents unbounded growth on NAT rebind).
			cutoff := now - int64(2*time.Minute)
			for k, existing := range s.peers {
				if existing.lastSeenNano.Load() < cutoff {
					s.evictPeerLocked(k, existing)
				}
			}
			if len(s.peers) >= maxStealthPeers {
				for k, existing := range s.peers {
					s.evictPeerLocked(k, existing)
					break
				}
			}
		}
		p = &stealthPeer{addr: addr}
		p.lastSeenNano.Store(now)
		s.peers[key] = p
		s.hasPeers.Store(true)
	} else {
		p.lastSeenNano.Store(now)
	}
	s.peersMu.Unlock()
	return p
}

func (s *StealthPacketConn) evictPeerLocked(key string, p *stealthPeer) {
	if p.workFlag.CompareAndSwap(true, false) {
		s.peerActiveCount.Add(-1)
	}
	p.mu.Lock()
	if p.fecEnc != nil {
		p.fecEnc.Close()
	}
	p.mu.Unlock()
	delete(s.peers, key)
}

// ReapStalePeers evicts server per-peer entries idle longer than maxIdle (fixes NAT rebind leaks).
func (s *StealthPacketConn) ReapStalePeers(maxIdle time.Duration) int {
	if s == nil || !s.isServer || !s.hasPeers.Load() {
		return 0
	}
	if maxIdle <= 0 {
		maxIdle = 2 * time.Minute
	}
	cutoff := time.Now().Add(-maxIdle).UnixNano()
	reaped := 0
	s.peersMu.Lock()
	for k, p := range s.peers {
		if p.lastSeenNano.Load() < cutoff {
			s.evictPeerLocked(k, p)
			reaped++
		}
	}
	if len(s.peers) == 0 {
		s.hasPeers.Store(false)
	}
	s.peersMu.Unlock()
	return reaped
}

// ReapStealthPeers reaps idle per-peer states on any wrapped server StealthPacketConn.
func ReapStealthPeers(pc net.PacketConn, maxIdle time.Duration) int {
	if s := unwrapStealthCore(pc); s != nil {
		return s.ReapStalePeers(maxIdle)
	}
	return 0
}

func (s *StealthPacketConn) lookupPeer(addr net.Addr) *stealthPeer {
	if !s.hasPeers.Load() || addr == nil {
		return nil
	}
	s.peersMu.RLock()
	p := s.peers[addr.String()]
	s.peersMu.RUnlock()
	return p
}

func (s *StealthPacketConn) updatePeerWorkFlag(p *stealthPeer) {
	if p == nil {
		return
	}
	need := math.Float64frombits(p.lossBits.Load()) >= TailDupLossThreshold || p.safeWire.Load() > 0 || p.fecActive.Load()
	if need {
		if p.workFlag.CompareAndSwap(false, true) {
			s.peerActiveCount.Add(1)
		}
	} else {
		if p.workFlag.CompareAndSwap(true, false) {
			s.peerActiveCount.Add(-1)
		}
	}
}

// SetPeerLossRate updates per-client random loss on a server StealthPacketConn.
func (s *StealthPacketConn) SetPeerLossRate(addr net.Addr, loss float64) {
	if s == nil || addr == nil {
		return
	}
	if !s.isServer {
		s.SetLossRate(loss)
		return
	}
	if loss < 0 {
		loss = 0
	}
	if loss > 1 {
		loss = 1
	}
	p := s.lookupPeer(addr)
	if p == nil {
		if loss < TailDupLossThreshold && loss < PktFECActivateLoss {
			return
		}
		p = s.getOrCreatePeer(addr)
	}
	p.lossBits.Store(math.Float64bits(loss))
	if p.fecEn.Load() {
		p.mu.Lock()
		if p.fecEnc == nil && loss >= PktFECActivateLoss {
			peerAddr := p.addr
			p.fecEnc = NewPacketFECEncoder(func(pars [][]byte) {
				for _, par := range pars {
					_ = s.writeEncodedOrFrag(par, peerAddr, false)
				}
			})
			p.fecEnc.SetEnabled(true)
		}
		enc := p.fecEnc
		p.mu.Unlock()
		if enc != nil {
			p.fecActive.Store(enc.UpdateLoss(loss))
		}
	}
	s.updatePeerWorkFlag(p)
}

// SetPeerPacketFEC enables or disables per-client Extreme-Loss Packet FEC on a server.
func (s *StealthPacketConn) SetPeerPacketFEC(addr net.Addr, enabled bool) {
	if s == nil || addr == nil {
		return
	}
	if !s.isServer {
		s.SetPacketFECEnabled(enabled)
		return
	}
	if !enabled {
		if p := s.lookupPeer(addr); p != nil {
			p.fecEn.Store(false)
			p.fecActive.Store(false)
			p.mu.Lock()
			if p.fecEnc != nil {
				p.fecEnc.SetEnabled(false)
			}
			p.mu.Unlock()
			s.updatePeerWorkFlag(p)
		}
		return
	}
	p := s.getOrCreatePeer(addr)
	p.fecEn.Store(true)
	if loss := math.Float64frombits(p.lossBits.Load()); loss >= PktFECActivateLoss {
		s.SetPeerLossRate(addr, loss)
	}
}

// RemovePeer cleans up per-client state when a server QUIC connection closes.
func (s *StealthPacketConn) RemovePeer(addr net.Addr) {
	if s == nil || !s.isServer || addr == nil || !s.hasPeers.Load() {
		return
	}
	key := addr.String()
	s.peersMu.Lock()
	if p, ok := s.peers[key]; ok {
		if p.workFlag.CompareAndSwap(true, false) {
			s.peerActiveCount.Add(-1)
		}
		p.mu.Lock()
		if p.fecEnc != nil {
			p.fecEnc.Close()
		}
		p.mu.Unlock()
		delete(s.peers, key)
		if len(s.peers) == 0 {
			s.hasPeers.Store(false)
		}
	}
	s.peersMu.Unlock()
}

// LossRate returns the current observed channel random loss rate (0..1).
func (s *StealthPacketConn) LossRate() float64 {
	if s == nil {
		return 0
	}
	return math.Float64frombits(s.lossRateBits.Load())
}

// TailDupCount returns the number of adaptive tail-loss duplicate packets sent.
func (s *StealthPacketConn) TailDupCount() uint64 {
	if s == nil {
		return 0
	}
	return s.tailDupSent.Load()
}

// SetStealthLossRate updates the live loss rate on any StealthPacketConn (including OOB wrappers).
func SetStealthLossRate(pc net.PacketConn, loss float64) {
	if s := unwrapStealthCore(pc); s != nil {
		s.SetLossRate(loss)
	}
}

// StealthLossRate returns the observed channel loss rate on any wrapped StealthPacketConn.
func StealthLossRate(pc net.PacketConn) float64 {
	if s := unwrapStealthCore(pc); s != nil {
		return s.LossRate()
	}
	return 0
}

// StealthPacketFECActive reports whether adaptive Packet FEC is active on any wrapped StealthPacketConn.
func StealthPacketFECActive(pc net.PacketConn) bool {
	if s := unwrapStealthCore(pc); s != nil {
		return s.PacketFECActive()
	}
	return false
}

// SetStealthPacketFEC toggles Extreme-Loss QUIC Packet FEC on any client StealthPacketConn.
func SetStealthPacketFEC(pc net.PacketConn, enabled bool) {
	if s := unwrapStealthCore(pc); s != nil {
		s.SetPacketFECEnabled(enabled)
	}
}

// SetStealthMaxSafeWire sets the max safe outer wire ceiling on any StealthPacketConn.
func SetStealthMaxSafeWire(pc net.PacketConn, safeWire int) {
	if s := unwrapStealthCore(pc); s != nil {
		s.SetMaxSafeWireSize(safeWire)
	}
}

// SetStealthPeerLossRate updates per-client loss rate on a server StealthPacketConn.
func SetStealthPeerLossRate(pc net.PacketConn, addr net.Addr, loss float64) {
	if s := unwrapStealthCore(pc); s != nil {
		s.SetPeerLossRate(addr, loss)
	}
}

// SetStealthPeerPacketFEC toggles per-client Extreme-Loss Packet FEC on a server StealthPacketConn.
func SetStealthPeerPacketFEC(pc net.PacketConn, addr net.Addr, enabled bool) {
	if s := unwrapStealthCore(pc); s != nil {
		s.SetPeerPacketFEC(addr, enabled)
	}
}

// RemoveStealthPeer removes per-client state on a server StealthPacketConn.
func RemoveStealthPeer(pc net.PacketConn, addr net.Addr) {
	if s := unwrapStealthCore(pc); s != nil {
		s.RemovePeer(addr)
	}
}

func (s *StealthPacketConn) flushClientFECParities(pars [][]byte) {
	raddrVal := s.clientRAddr.Load()
	raddr, ok := raddrVal.(net.Addr)
	if !ok || raddr == nil {
		return
	}
	for _, par := range pars {
		_ = s.writeEncodedOrFrag(par, raddr, false)
	}
}

func (s *StealthPacketConn) enqueueRecovered(data []byte, addr net.Addr) {
	s.recoveredMu.Lock()
	if len(s.recoveredQ) < maxRecoveredQueue {
		s.recoveredQ = append(s.recoveredQ, recoveredPkt{data: data, addr: addr})
		s.recoveredCount.Store(int32(len(s.recoveredQ)))
	}
	s.recoveredMu.Unlock()
}

func (s *StealthPacketConn) popRecovered() (recoveredPkt, bool) {
	if s.recoveredCount.Load() == 0 {
		return recoveredPkt{}, false
	}
	s.recoveredMu.Lock()
	if len(s.recoveredQ) == 0 {
		s.recoveredCount.Store(0)
		s.recoveredMu.Unlock()
		return recoveredPkt{}, false
	}
	pkt := s.recoveredQ[0]
	copy(s.recoveredQ, s.recoveredQ[1:])
	s.recoveredQ[len(s.recoveredQ)-1] = recoveredPkt{}
	s.recoveredQ = s.recoveredQ[:len(s.recoveredQ)-1]
	s.recoveredCount.Store(int32(len(s.recoveredQ)))
	s.recoveredMu.Unlock()
	return pkt, true
}

func (s *StealthPacketConn) shouldBypassGSO(addr net.Addr) bool {
	if !s.isServer {
		if s.maxSafeWire.Load() > 0 {
			return true
		}
		if math.Float64frombits(s.lossRateBits.Load()) >= TailDupLossThreshold {
			return true
		}
		if s.pktFECEnabled.Load() && s.PacketFECActive() {
			return true
		}
		return false
	}
	if s.peerActiveCount.Load() == 0 || addr == nil {
		return false
	}
	p := s.lookupPeer(addr)
	if p == nil {
		return false
	}
	return p.safeWire.Load() > 0 || p.fecActive.Load() || math.Float64frombits(p.lossBits.Load()) >= TailDupLossThreshold
}

// NewStealthPacketConn wraps base with WhyNet v3 Turbo authenticated QUIC-masking obfuscation.
// On Linux/Android/macOS/FreeBSD, when base is a *net.UDPConn (or OOBCapablePacketConn),
// it returns an OOB+GSO+recvmmsg-capable wrapper so quic-go retains full kernel batching!
func NewStealthPacketConn(base net.PacketConn, token string, isServer bool) net.PacketConn {
	s := newStealthPacketConnCore(base, token, isServer)
	return wrapStealthOOB(s, base)
}

func newStealthPacketConnCore(base net.PacketConn, token string, isServer bool) *StealthPacketConn {
	s := &StealthPacketConn{
		PacketConn:  base,
		key:         blake2b.Sum256([]byte("whynet-v3-udp:" + token)),
		isServer:    isServer,
		sizeProbeCh: make(chan sizeProbeEcho, 16),
	}
	if isServer {
		s.replay = NewReplayCache(10*time.Minute, 65536)
	}
	var seed [16]byte
	_, _ = io.ReadFull(rand.Reader, seed[:])
	s.bootKey0 = binary.BigEndian.Uint64(seed[0:8])
	s.bootKey1 = binary.BigEndian.Uint64(seed[8:16])
	return s
}

func (s *StealthPacketConn) SetReadBuffer(bytes int) error {
	if c, ok := s.PacketConn.(interface{ SetReadBuffer(int) error }); ok {
		return c.SetReadBuffer(bytes)
	}
	return nil
}

func (s *StealthPacketConn) SetWriteBuffer(bytes int) error {
	if c, ok := s.PacketConn.(interface{ SetWriteBuffer(int) error }); ok {
		return c.SetWriteBuffer(bytes)
	}
	return nil
}

// nextSalt produces a unique, full-avalanche 64-bit pseudorandom salt via a keyed
// SplitMix64 bijective permutation (zero static prefix, zero linear counter, ~2ns/pkt,
// guaranteed collision-free for 2^64 packets).
func (s *StealthPacketConn) nextSalt() [8]byte {
	x := s.saltSeq.Add(1) + s.bootKey0
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	x = (x ^ (x >> 31)) ^ s.bootKey1
	var salt [8]byte
	binary.BigEndian.PutUint64(salt[:], x)
	return salt
}

// keystreamBlock derives 32 pseudorandom bytes in ONE single BLAKE2b-256 call:
//   - blockIdx == 0: [0:2]=encLen mask, [2:24]=22B QUIC header mask, [24:32]=8B MAC tag!
//   - blockIdx >= 1: 32B full-payload mask for Long-Header Initial/Handshake packets.
func (s *StealthPacketConn) keystreamBlock(hdrByte byte, salt [8]byte, totalLen int, blockIdx uint32) [32]byte {
	var in [32 + 8 + 1 + 2 + 4]byte
	copy(in[0:32], s.key[:])
	copy(in[32:40], salt[:])
	in[40] = hdrByte
	binary.BigEndian.PutUint16(in[41:43], uint16(totalLen))
	binary.BigEndian.PutUint32(in[43:47], blockIdx)
	return blake2b.Sum256(in[:])
}

// ctrlPayloadTag computes an Encrypt-then-MAC 8-byte keyed BLAKE2b-256 tag over the
// entire masked control/frag/FEC packet, closing bit-flip tampering on 0x00 control frames
// while adding ZERO overhead to normal QUIC 1-RTT bulk traffic.
func (s *StealthPacketConn) ctrlPayloadTag(hdrByte byte, salt [8]byte, totalLen int, encLen uint16, maskedPayload []byte) [8]byte {
	h, _ := blake2b.New256(s.key[:])
	var hdr [14]byte
	hdr[0] = 'C'
	hdr[1] = hdrByte
	copy(hdr[2:10], salt[:])
	binary.BigEndian.PutUint16(hdr[10:12], uint16(totalLen))
	binary.BigEndian.PutUint16(hdr[12:14], encLen)
	_, _ = h.Write(hdr[:])
	_, _ = h.Write(maskedPayload)
	var sum [32]byte
	h.Sum(sum[:0])
	var tag [8]byte
	copy(tag[:], sum[:8])
	return tag
}

// encodePacket writes a WhyNet v4 stealth UDP packet into dst (which must have
// capacity >= StealthUDPHeaderSize + len(p) + 64) and returns the total written length.
func (s *StealthPacketConn) encodePacket(dst, p []byte, allowPad bool) int {
	salt := s.nextSalt()
	isLongHeader := (p[0] & 0x80) != 0
	isCtrl := p[0] == StealthCtrlPrefix

	padLen := 0
	if isLongHeader && allowPad {
		maxPad := MaxStealthUDPPacketSize - StealthUDPHeaderSize - len(p)
		if maxPad > 64 {
			maxPad = 64
		}
		if maxPad >= 16 {
			padLen = 16 + int(salt[1])%(maxPad-15)
		} else if maxPad > 0 {
			padLen = maxPad
		}
	}

	totalLen := StealthUDPHeaderSize + len(p) + padLen
	out := dst[:totalLen]

	// Byte 0: QUIC 1-RTT Short Header lookalike (01xxxxxx, Fixed Bit = 1).
	hdrByte := byte(0x40 | (salt[0] & 0x3F))
	out[0] = hdrByte
	copy(out[1:9], salt[:])

	// Single-pass BLAKE2b-256: derives length mask + 22B header mask + 8B MAC tag!
	ks0 := s.keystreamBlock(hdrByte, salt, totalLen, 0)
	encLen := uint16(len(p)) ^ binary.BigEndian.Uint16(ks0[0:2])
	binary.BigEndian.PutUint16(out[17:19], encLen)

	dstPayload := out[StealthUDPHeaderSize : StealthUDPHeaderSize+len(p)]
	copy(dstPayload, p)

	if isLongHeader || isCtrl {
		n := len(dstPayload)
		first := 22
		if first > n {
			first = n
		}
		for i := 0; i < first; i++ {
			dstPayload[i] ^= ks0[2+i]
		}
		off := first
		var blk uint32 = 1
		for off < n {
			ks := s.keystreamBlock(hdrByte, salt, totalLen, blk)
			blk++
			lim := off + 32
			if lim > n {
				lim = n
			}
			for i := off; i < lim; i++ {
				dstPayload[i] ^= ks[i-off]
			}
			off = lim
		}
		if isLongHeader {
			padDst := out[StealthUDPHeaderSize+len(p):]
			poff := 0
			for poff < len(padDst) {
				ks := s.keystreamBlock(hdrByte, salt, totalLen, blk)
				blk++
				copied := copy(padDst[poff:], ks[:])
				poff += copied
			}
			copy(out[9:17], ks0[24:32])
		} else {
			// Full-payload Encrypt-then-MAC for 0x00 control/frag/FEC frames!
			tag := s.ctrlPayloadTag(hdrByte, salt, totalLen, encLen, dstPayload)
			copy(out[9:17], tag[:])
		}
	} else {
		// 1-RTT bulk packet: mask only first 22 bytes (QUIC header/DCID/PN);
		// payload is already AEAD-encrypted by QUIC TLS 1.3.
		copy(out[9:17], ks0[24:32])
		lim := 22
		if lim > len(dstPayload) {
			lim = len(dstPayload)
		}
		for i := 0; i < lim; i++ {
			dstPayload[i] ^= ks0[2+i]
		}
	}
	return totalLen
}

// decodePacketInPlace verifies and unmasks a received stealth packet in-place inside raw,
// shifting the plaintext QUIC payload to raw[:origLen] with zero allocations.
func (s *StealthPacketConn) decodePacketInPlace(raw []byte) (int, bool) {
	n := len(raw)
	if n < StealthUDPHeaderSize+1 {
		return 0, false
	}
	hdrByte := raw[0]
	var salt [8]byte
	copy(salt[:], raw[1:9])
	gotTag := raw[9:17]
	encLen := binary.BigEndian.Uint16(raw[17:19])

	ks0 := s.keystreamBlock(hdrByte, salt, n, 0)
	origLen := int(encLen ^ binary.BigEndian.Uint16(ks0[0:2]))
	if origLen <= 0 || StealthUDPHeaderSize+origLen > n {
		return 0, false
	}

	firstByte := raw[StealthUDPHeaderSize] ^ ks0[2]
	isCtrl := firstByte == StealthCtrlPrefix
	isLongHeader := (firstByte & 0x80) != 0

	if isCtrl {
		// Verify full-payload Encrypt-then-MAC BEFORE unmasking or accepting any 0x00 control frame!
		expTag := s.ctrlPayloadTag(hdrByte, salt, n, encLen, raw[StealthUDPHeaderSize:StealthUDPHeaderSize+origLen])
		if subtle.ConstantTimeCompare(gotTag, expTag[:]) != 1 {
			return 0, false
		}
	} else {
		if subtle.ConstantTimeCompare(gotTag, ks0[24:32]) != 1 {
			// Unauthenticated UDP probe -> silent drop!
			return 0, false
		}
	}

	if s.isServer {
		needReplayCheck := isLongHeader
		if isCtrl && origLen >= 2 {
			subType := raw[StealthUDPHeaderSize+1] ^ ks0[3]
			switch subType {
			case StealthCtrlECMPReq, StealthCtrlSizeReq, StealthCtrlMTUHint:
				// Defeat Replay Oracle on all server-echoing or state-mutating control frames!
				needReplayCheck = true
			case StealthCtrlFrag:
				if origLen >= stealthFragHeaderSize && (raw[StealthUDPHeaderSize+4]^ks0[6]) == 0 {
					needReplayCheck = true
				}
			}
		}
		if needReplayCheck && !s.replay.CheckAndAdd(salt[:], time.Now().Unix()) {
			return 0, false
		}
	}

	// Shift payload in-place to raw[:origLen] (memmove-safe overlap in Go copy).
	copy(raw[:origLen], raw[StealthUDPHeaderSize:StealthUDPHeaderSize+origLen])
	if isLongHeader || isCtrl {
		first := 22
		if first > origLen {
			first = origLen
		}
		for i := 0; i < first; i++ {
			raw[i] ^= ks0[2+i]
		}
		off := first
		var blk uint32 = 1
		for off < origLen {
			ks := s.keystreamBlock(hdrByte, salt, n, blk)
			blk++
			lim := off + 32
			if lim > origLen {
				lim = origLen
			}
			for i := off; i < lim; i++ {
				raw[i] ^= ks[i-off]
			}
			off = lim
		}
	} else {
		lim := 22
		if lim > origLen {
			lim = origLen
		}
		for i := 0; i < lim; i++ {
			raw[i] ^= ks0[2+i]
		}
	}
	return origLen, true
}

// writeRawStealthNoFrag sends payload with 19B stealth framing without fragmentation or padding
// (used for exact-size StealthCtrlSizeReq/Reply probes and MTU hints).
func (s *StealthPacketConn) writeRawStealthNoFrag(p []byte, addr net.Addr) error {
	need := StealthUDPHeaderSize + len(p)
	var bufPtr *[]byte
	var dst []byte
	if need <= 2048 {
		bufPtr = udpBufPool.Get().(*[]byte)
		dst = *bufPtr
	} else {
		dst = make([]byte, need)
	}
	totalLen := s.encodePacket(dst, p, false)
	_, err := s.PacketConn.WriteTo(dst[:totalLen], addr)
	if bufPtr != nil {
		udpBufPool.Put(bufPtr)
	}
	return err
}

func (s *StealthPacketConn) safeWireFor(addr net.Addr) int {
	if !s.isServer {
		return int(s.maxSafeWire.Load())
	}
	if s.peerActiveCount.Load() == 0 {
		return 0
	}
	if p := s.lookupPeer(addr); p != nil {
		return int(p.safeWire.Load())
	}
	return 0
}

func (s *StealthPacketConn) peerLossAndFEC(addr net.Addr) (float64, *PacketFECEncoder) {
	if !s.isServer {
		loss := math.Float64frombits(s.lossRateBits.Load())
		if !s.pktFECEnabled.Load() || loss < PktFECDeactivateLoss {
			return loss, nil
		}
		s.clientFECMu.Lock()
		enc := s.pktFECEnc
		s.clientFECMu.Unlock()
		if enc != nil && enc.IsActive() {
			return loss, enc
		}
		return loss, nil
	}
	// Clean-link zero-lock, zero-allocation fast path:
	if s.peerActiveCount.Load() == 0 || addr == nil {
		return math.Float64frombits(s.lossRateBits.Load()), nil
	}
	p := s.lookupPeer(addr)
	if p == nil {
		return math.Float64frombits(s.lossRateBits.Load()), nil
	}
	loss := math.Float64frombits(p.lossBits.Load())
	if !p.fecActive.Load() {
		return loss, nil
	}
	p.mu.Lock()
	enc := p.fecEnc
	p.mu.Unlock()
	if enc != nil && enc.IsActive() {
		return loss, enc
	}
	return loss, nil
}

// writeEncodedOrFrag encodes p into dst (or splits into authenticated sub-MTU StealthCtrlFrag
// chunks ONLY when a passive size-blackhole ceiling safeWire > 0 is active and exceeded).
func (s *StealthPacketConn) writeEncodedOrFrag(p []byte, addr net.Addr, allowPad bool) error {
	safeWire := s.safeWireFor(addr)
	if safeWire == 0 || StealthUDPHeaderSize+len(p) <= safeWire {
		need := StealthUDPHeaderSize + len(p) + 64
		var bufPtr *[]byte
		var dst []byte
		if need <= 2048 {
			bufPtr = udpBufPool.Get().(*[]byte)
			dst = *bufPtr
		} else {
			dst = make([]byte, need)
		}
		pad := allowPad && safeWire == 0
		totalLen := s.encodePacket(dst, p, pad)
		_, err := s.PacketConn.WriteTo(dst[:totalLen], addr)
		if bufPtr != nil {
			udpBufPool.Put(bufPtr)
		}
		return err
	}

	// Sub-MTU fragmentation (only on discovered size-blackholed / narrow-MTU paths):
	maxChunk := safeWire - StealthUDPHeaderSize - stealthFragHeaderSize
	if maxChunk < 256 {
		maxChunk = 256
	}
	totalParts := (len(p) + maxChunk - 1) / maxChunk
	if totalParts > fragMaxParts {
		// Safety fallback: send unfragmented if payload somehow exceeds 8 chunks.
		return s.writeRawStealthNoFrag(p, addr)
	}
	fragID := uint16(s.fragSeq.Add(1))
	bufPtr := udpBufPool.Get().(*[]byte)
	defer udpBufPool.Put(bufPtr)
	dst := *bufPtr
	var fragBuf [MaxStealthUDPPacketSize]byte

	var firstErr error
	for idx := 0; idx < totalParts; idx++ {
		start := idx * maxChunk
		end := start + maxChunk
		if end > len(p) {
			end = len(p)
		}
		chunkLen := end - start
		fragBuf[0] = StealthCtrlPrefix
		fragBuf[1] = StealthCtrlFrag
		binary.BigEndian.PutUint16(fragBuf[2:4], fragID)
		fragBuf[4] = byte(idx)
		fragBuf[5] = byte(totalParts)
		copy(fragBuf[stealthFragHeaderSize:stealthFragHeaderSize+chunkLen], p[start:end])
		totalLen := s.encodePacket(dst, fragBuf[:stealthFragHeaderSize+chunkLen], false)
		if _, err := s.PacketConn.WriteTo(dst[:totalLen], addr); err != nil && firstErr == nil {
			firstErr = err
		} else {
			s.fragSent.Add(1)
		}
	}
	return firstErr
}

func (s *StealthPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(p) > 65000 {
		return 0, fmt.Errorf("whynet stealth udp packet too large: %d", len(p))
	}
	if !s.isServer && addr != nil && s.clientRAddr.Load() == nil {
		s.clientRAddr.Store(addr)
	}

	// DPLPMTUD safety guard: cap 1-RTT payloads at MaxInnerQUICPacketSize (1420B) so BOTH
	// raw packets (1439B) AND Packet FEC data/parity packets (1447B) fit strictly inside
	// quic-go's 1452B receive buffer and 1500B IPv4/IPv6 Ethernet MTU!
	if p[0] != StealthCtrlPrefix && len(p) > MaxInnerQUICPacketSize && s.safeWireFor(addr) == 0 {
		return len(p), nil
	}

	loss, fecEnc := s.peerLossAndFEC(addr)
	isQUIC1RTT := (p[0]&0x80) == 0 && p[0] != StealthCtrlPrefix

	// Multi-Tier Adaptive QUIC Packet FEC (active when random loss >= 2%):
	if fecEnc != nil && isQUIC1RTT && len(p) <= pktFECMaxDataSize {
		if dataWire, parities := fecEnc.Encode(p); dataWire != nil {
			err := s.writeEncodedOrFrag(dataWire, addr, false)
			for _, par := range parities {
				_ = s.writeEncodedOrFrag(par, addr, false)
			}
			if err != nil {
				return 0, err
			}
			return len(p), nil
		}
	}

	err := s.writeEncodedOrFrag(p, addr, p[0] != StealthCtrlPrefix)
	if err == nil && len(p) <= TailDupMaxPayload && p[0] != StealthCtrlPrefix && loss >= TailDupLossThreshold {
		// Adaptive QUIC Tail-Loss Guard: rate-limited (>=3ms spacing) so burst tails,
		// handshake & DNS small packets are protected without doubling high-rate ACK streams.
		nowNs := time.Now().UnixNano()
		prevNs := s.lastTailDupNano.Load()
		if nowNs-prevNs >= tailDupMinIntervalNs && s.lastTailDupNano.CompareAndSwap(prevNs, nowNs) {
			_ = s.writeEncodedOrFrag(p, addr, true)
			s.tailDupSent.Add(1)
		}
	}
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *StealthPacketConn) getOrCreateFECDecoder(addr net.Addr) *PacketFECDecoder {
	if !s.isServer {
		s.clientFECMu.Lock()
		if s.pktFECDec == nil {
			s.pktFECDec = NewPacketFECDecoder()
		}
		dec := s.pktFECDec
		s.clientFECMu.Unlock()
		return dec
	}
	p := s.getOrCreatePeer(addr)
	p.mu.Lock()
	if p.fecDec == nil {
		p.fecDec = NewPacketFECDecoder()
	}
	dec := p.fecDec
	p.mu.Unlock()
	return dec
}

// processDecodedPacket handles authenticated 0x00-prefixed control, sub-MTU fragment, and
// Extreme-Loss Packet FEC frames before they reach quic-go.
// Returns (payloadToDeliver, true) when a packet should be handed to the caller, or (nil, false) if consumed.
func (s *StealthPacketConn) processDecodedPacket(payload []byte, addr net.Addr, depth int) ([]byte, bool) {
	if len(payload) == 0 {
		return nil, false
	}
	if payload[0] != StealthCtrlPrefix {
		if !s.isServer && len(payload) <= TailDupMaxPayload {
			s.smallRxCount.Add(1)
		}
		return payload, true
	}
	if len(payload) < 2 {
		return nil, false
	}

	switch payload[1] {
	case StealthCtrlECMPReq:
		if s.isServer && len(payload) >= 14 && len(payload) <= 96 {
			reqBucket := int64(binary.BigEndian.Uint32(payload[10:14]))
			curBucket := CurrentAuthBucket(time.Now())
			skew := reqBucket - curBucket
			if skew < 0 {
				skew = -skew
			}
			if skew > 20 { // Reject stale probes outside ±10 min (anti-replay beyond cache TTL)
				return nil, false
			}
			var reply [10]byte
			reply[0] = StealthCtrlPrefix
			reply[1] = StealthCtrlECMPReply
			copy(reply[2:10], payload[2:10])
			_ = s.writeRawStealthNoFrag(reply[:], addr)
		}
		return nil, false

	case StealthCtrlECMPReply:
		// Consumed by client SelectBestECMPUDP caller.
		return payload, true

	case StealthCtrlSizeReq:
		if s.isServer && len(payload) >= stealthSizeCtrlHeader {
			reqBucket := int64(binary.BigEndian.Uint32(payload[12:16]))
			curBucket := CurrentAuthBucket(time.Now())
			skew := reqBucket - curBucket
			if skew < 0 {
				skew = -skew
			}
			if skew > 20 {
				return nil, false
			}
			nonce := binary.BigEndian.Uint64(payload[2:10])
			targetWire := int(binary.BigEndian.Uint16(payload[10:12]))
			if targetWire >= StealthUDPHeaderSize+stealthSizeCtrlHeader && targetWire <= MaxStealthUDPPacketSize {
				rep := buildSizeCtrlPacket(StealthCtrlSizeReply, nonce, targetWire)
				_ = s.writeRawStealthNoFrag(rep, addr)
			}
		}
		return nil, false

	case StealthCtrlSizeReply:
		if !s.isServer && len(payload) >= stealthSizeCtrlHeader {
			nonce := binary.BigEndian.Uint64(payload[2:10])
			echoedWire := int(binary.BigEndian.Uint16(payload[10:12]))
			select {
			case s.sizeProbeCh <- sizeProbeEcho{nonce: nonce, wireSize: echoedWire}:
			default:
			}
		}
		return nil, false

	case StealthCtrlMTUHint:
		if s.isServer && len(payload) >= stealthMTUHintSize && addr != nil {
			reqBucket := int64(binary.BigEndian.Uint32(payload[4:8]))
			curBucket := CurrentAuthBucket(time.Now())
			skew := reqBucket - curBucket
			if skew < 0 {
				skew = -skew
			}
			if skew > 20 {
				return nil, false
			}
			safeWire := int(binary.BigEndian.Uint16(payload[2:4]))
			if safeWire == 0 {
				if p := s.lookupPeer(addr); p != nil {
					p.safeWire.Store(0)
					s.updatePeerWorkFlag(p)
				}
			} else if safeWire >= MinSafeWireSize && safeWire < MaxStealthUDPPacketSize {
				p := s.getOrCreatePeer(addr)
				p.safeWire.Store(int32(safeWire))
				s.updatePeerWorkFlag(p)
			}
		}
		return nil, false

	case StealthCtrlFrag:
		if depth >= 1 || addr == nil {
			return nil, false
		}
		full, complete := s.getFragReassembler().Feed(addr.String(), payload, time.Now())
		if !complete {
			return nil, false
		}
		return s.processDecodedPacket(full, addr, depth+1)

	case StealthCtrlFECData, StealthCtrlFECParity:
		dec := s.getOrCreateFECDecoder(addr)
		imm, recs := dec.Decode(payload)
		if imm != nil {
			for _, r := range recs {
				s.enqueueRecovered(r, addr)
			}
			return imm, true
		}
		if len(recs) > 0 {
			for i := 1; i < len(recs); i++ {
				s.enqueueRecovered(recs[i], addr)
			}
			return recs[0], true
		}
		return nil, false

	default:
		return nil, false
	}
}

func (s *StealthPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if rec, ok := s.popRecovered(); ok {
		n := copy(p, rec.data)
		return n, rec.addr, nil
	}
	if len(p) >= MaxOuterUDPPacketSize {
		// Zero-pool in-place fast path (matches both quic-go v0.52 1452B & v0.66 1472B buffers)!
		for {
			n, addr, err := s.PacketConn.ReadFrom(p)
			if err != nil {
				return 0, addr, err
			}
			if origLen, ok := s.decodePacketInPlace(p[:n]); ok {
				out, emit := s.processDecodedPacket(p[:origLen], addr, 0)
				if !emit {
					continue
				}
				if len(out) > 0 && &out[0] != &p[0] {
					origLen = copy(p, out)
				} else {
					origLen = len(out)
				}
				return origLen, addr, nil
			}
		}
	}
	bufPtr := udpBufPool.Get().(*[]byte)
	defer udpBufPool.Put(bufPtr)
	raw := *bufPtr
	for {
		n, addr, err := s.PacketConn.ReadFrom(raw)
		if err != nil {
			return 0, addr, err
		}
		if origLen, ok := s.decodePacketInPlace(raw[:n]); ok {
			out, emit := s.processDecodedPacket(raw[:origLen], addr, 0)
			if !emit {
				continue
			}
			copied := copy(p, out)
			return copied, addr, nil
		}
	}
}

// --- Smart Anti-TLS-in-TLS Padding Helpers ---

// RandIntn returns a cryptographically seeded pseudo-random integer in [0, max).
func RandIntn(max int) int {
	if max <= 1 {
		return 0
	}
	var b [2]byte
	_, _ = rand.Read(b[:])
	return int(binary.BigEndian.Uint16(b[:])) % max
}

// RandHex returns n random lowercase hex characters (2*bytes).
func RandHex(numBytes int) string {
	if numBytes <= 0 {
		return ""
	}
	b := make([]byte, numBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// WrapPaddedPayload wraps data with [2B padLen][data][padLen random bytes].
func WrapPaddedPayload(data []byte, padLen int) []byte {
	if padLen <= 0 {
		return data
	}
	if padLen > 4096 {
		padLen = 4096
	}
	out := make([]byte, 2+len(data)+padLen)
	binary.BigEndian.PutUint16(out[0:2], uint16(padLen))
	copy(out[2:2+len(data)], data)
	_, _ = rand.Read(out[2+len(data):])
	return out
}

// UnwrapPaddedPayload strips padding added by WrapPaddedPayload in O(1).
func UnwrapPaddedPayload(b []byte) ([]byte, error) {
	if len(b) < 2 {
		return nil, errors.New("padded payload too short")
	}
	padLen := int(binary.BigEndian.Uint16(b[0:2]))
	if 2+padLen > len(b) {
		return nil, fmt.Errorf("invalid padLen %d for payload len %d", padLen, len(b))
	}
	return b[2 : len(b)-padLen], nil
}
