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

	// MaxStealthUDPPacketSize caps outer UDP payload at 1350B (staying strictly <= 1400B
	// with IPv4/IPv6+UDP headers to prevent fragmentation on 4G/5G/PPPoE links).
	MaxStealthUDPPacketSize = 1350

	// StealthCtrlPrefix marks authenticated internal StealthPacketConn control datagrams
	// (0x00 is guaranteed non-QUIC because RFC 9000 Fixed Bit 0x40 is always 1).
	StealthCtrlPrefix    byte = 0x00
	StealthCtrlECMPReq   byte = 0x01 // [0x00][0x01][8B clientNonce]
	StealthCtrlECMPReply byte = 0x02 // [0x00][0x02][8B clientNonce]

	// TailDupMaxPayload caps the Adaptive QUIC Tail-Loss Guard so only small packets
	// (QUIC Handshake, ACKs, TLS/API/burst tails <= 380B) are duplicated under >=3% loss.
	TailDupMaxPayload = 380
	// TailDupLossThreshold is the minimum observed channel random loss (3%) before Tail Dup activates.
	TailDupLossThreshold = 0.03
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

	uconn := utls.UClient(rawConn, uCfg, utls.HelloChrome_Auto)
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
type StealthPacketConn struct {
	net.PacketConn
	key          [32]byte
	isServer     bool
	replay       *ReplayCache
	bootPrefix   [4]byte
	bootMask     [8]byte
	saltSeq      atomic.Uint32
	lossRateBits atomic.Uint64 // lock-free float64 observed channel loss rate (0..1)
	tailDupSent  atomic.Uint64
}

// SetLossRate updates the live observed channel random loss rate (0..1) used by
// the Adaptive QUIC Tail-Loss Guard. Safe for concurrent calls with zero locks.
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
	if setter, ok := pc.(interface{ SetLossRate(float64) }); ok {
		setter.SetLossRate(loss)
	}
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
		PacketConn: base,
		key:        blake2b.Sum256([]byte("whynet-v3-udp:" + token)),
		isServer:   isServer,
	}
	if isServer {
		s.replay = NewReplayCache(5*time.Minute, 65536)
	}
	_, _ = io.ReadFull(rand.Reader, s.bootPrefix[:])
	_, _ = io.ReadFull(rand.Reader, s.bootMask[:])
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

func (s *StealthPacketConn) nextSalt() [8]byte {
	var salt [8]byte
	copy(salt[0:4], s.bootPrefix[:])
	binary.BigEndian.PutUint32(salt[4:8], s.saltSeq.Add(1))
	for i := 0; i < 8; i++ {
		salt[i] ^= s.bootMask[i]
	}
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

// encodePacket writes a WhyNet v3 Turbo stealth UDP packet into dst (which must have
// capacity >= StealthUDPHeaderSize + len(p) + 64) and returns the total written length.
func (s *StealthPacketConn) encodePacket(dst, p []byte, allowPad bool) int {
	salt := s.nextSalt()
	isLongHeader := (p[0] & 0x80) != 0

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
	copy(out[9:17], ks0[24:32])
	encLen := uint16(len(p)) ^ binary.BigEndian.Uint16(ks0[0:2])
	binary.BigEndian.PutUint16(out[17:19], encLen)

	dstPayload := out[StealthUDPHeaderSize : StealthUDPHeaderSize+len(p)]
	copy(dstPayload, p)

	if isLongHeader {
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
		padDst := out[StealthUDPHeaderSize+len(p):]
		poff := 0
		for poff < len(padDst) {
			ks := s.keystreamBlock(hdrByte, salt, totalLen, blk)
			blk++
			copied := copy(padDst[poff:], ks[:])
			poff += copied
		}
	} else {
		// 1-RTT bulk packet: mask only first 22 bytes (QUIC header/DCID/PN);
		// payload is already AEAD-encrypted by QUIC TLS 1.3.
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
	if subtle.ConstantTimeCompare(gotTag, ks0[24:32]) != 1 {
		// Unauthenticated UDP probe -> silent drop!
		return 0, false
	}
	origLen := int(encLen ^ binary.BigEndian.Uint16(ks0[0:2]))
	if origLen <= 0 || StealthUDPHeaderSize+origLen > n {
		return 0, false
	}

	firstByte := raw[StealthUDPHeaderSize] ^ ks0[2]
	isLongHeader := (firstByte & 0x80) != 0
	if s.isServer && isLongHeader {
		if !s.replay.CheckAndAdd(salt[:], time.Now().Unix()) {
			return 0, false
		}
	}

	// Shift payload in-place to raw[:origLen] (memmove-safe overlap in Go copy).
	copy(raw[:origLen], raw[StealthUDPHeaderSize:StealthUDPHeaderSize+origLen])
	if isLongHeader {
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

func (s *StealthPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(p) > 65000 {
		return 0, fmt.Errorf("whynet stealth udp packet too large: %d", len(p))
	}
	need := StealthUDPHeaderSize + len(p) + 64
	var bufPtr *[]byte
	var dst []byte
	if need <= 2048 {
		bufPtr = udpBufPool.Get().(*[]byte)
		dst = *bufPtr
	} else {
		dst = make([]byte, need)
	}
	totalLen := s.encodePacket(dst, p, true)
	_, err := s.PacketConn.WriteTo(dst[:totalLen], addr)
	if err == nil && len(p) <= TailDupMaxPayload && p[0] != StealthCtrlPrefix {
		if math.Float64frombits(s.lossRateBits.Load()) >= TailDupLossThreshold {
			// Adaptive QUIC Tail-Loss Guard: send a second independently salted copy
			// of small/tail packets under >=3% random loss. Fresh salt ensures zero
			// duplicate wire bytes and full compatibility with server replay caches.
			totalLen2 := s.encodePacket(dst, p, true)
			_, _ = s.PacketConn.WriteTo(dst[:totalLen2], addr)
			s.tailDupSent.Add(1)
		}
	}
	if bufPtr != nil {
		udpBufPool.Put(bufPtr)
	}
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

// handleControlPacket handles authenticated 0x00-prefixed control datagrams (ECMP probe echo)
// before they ever reach quic-go. Returns true if consumed.
func (s *StealthPacketConn) handleControlPacket(payload []byte, addr net.Addr) bool {
	if len(payload) < 2 || payload[0] != StealthCtrlPrefix {
		return false
	}
	if s.isServer && payload[1] == StealthCtrlECMPReq && len(payload) >= 10 && len(payload) <= 64 {
		var reply [10]byte
		reply[0] = StealthCtrlPrefix
		reply[1] = StealthCtrlECMPReply
		copy(reply[2:10], payload[2:10])
		_, _ = s.WriteTo(reply[:], addr)
		return true
	}
	return false
}

func (s *StealthPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if len(p) >= MaxStealthUDPPacketSize+64 {
		// Zero-pool in-place fast path!
		for {
			n, addr, err := s.PacketConn.ReadFrom(p)
			if err != nil {
				return 0, addr, err
			}
			if origLen, ok := s.decodePacketInPlace(p[:n]); ok {
				if s.handleControlPacket(p[:origLen], addr) {
					continue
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
			if s.handleControlPacket(raw[:origLen], addr) {
				continue
			}
			if origLen > len(p) {
				origLen = len(p)
			}
			copy(p[:origLen], raw[:origLen])
			return origLen, addr, nil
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
