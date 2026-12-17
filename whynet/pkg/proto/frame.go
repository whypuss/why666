package proto

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

const (
	Version1 byte = 0x01
	Version2 byte = 0x02

	HeaderSize         = 15
	MaxPayloadSize     = 256 * 1024 // 256 KiB per frame
	SessionIDSize      = 16
	AuthBucketSec      = 30
	AuthMaxSkewBuckets = 2880 // ±24h fallback tolerance only if UTC clock calibration unavailable
)

// Frame types.
const (
	TypeHello    byte = 0x01
	TypeHelloAck byte = 0x02
	TypeOpenTCP  byte = 0x03
	TypeOpenAck  byte = 0x04
	TypeData     byte = 0x05
	TypeFin      byte = 0x06
	TypeRst      byte = 0x07
	TypePing     byte = 0x08
	TypePong     byte = 0x09
	TypeUDPData       byte = 0x0A
	TypePad           byte = 0x0B // Decoy chaff/padding frame (discarded by receiver)
	TypeVisionOpenTCP byte = 0x12 // WhyTLS-Vision 0-RTT direct 1-to-1 stream (6 shaped chunks -> raw splice)
)

// Frame flags.
const (
	FlagDup         byte = 0x01 // Redundant copy sent simultaneously on another lane
	FlagHighPrio    byte = 0x02 // High-priority latency-sensitive frame
	FlagEOF         byte = 0x04 // Stream EOF hint
	FlagPadded      byte = 0x08 // Payload carries [2B padLen][realPayload][padLen random bytes]
	FlagDatagramFEC byte = 0x10 // Negotiated on TypeHello/TypeHelloAck: enables Adaptive GF(256) Datagram FEC
	FlagPacketFEC   byte = 0x20 // Negotiated on TypeHello/TypeHelloAck: enables Extreme-Loss QUIC Packet FEC (>=10% loss)
)

// Address encoding types (SOCKS5 compatible).
const (
	AddrIPv4   byte = 0x01
	AddrDomain byte = 0x03
	AddrIPv6   byte = 0x04
)

// Acceleration modes.
type Mode string

const (
	ModeHybrid Mode = "hybrid"
	ModeBond   Mode = "bond"
	ModeRace   Mode = "race"
	ModeUDP    Mode = "udp"
	ModeTLS    Mode = "tls"
)

func ParseMode(s string) (Mode, error) {
	switch Mode(s) {
	case "", ModeHybrid:
		return ModeHybrid, nil
	case ModeBond:
		return ModeBond, nil
	case ModeRace:
		return ModeRace, nil
	case ModeUDP:
		return ModeUDP, nil
	case ModeTLS:
		return ModeTLS, nil
	default:
		return "", fmt.Errorf("invalid whynet mode %q (expected hybrid|bond|race|udp|tls)", s)
	}
}

func (m Mode) Byte() byte {
	switch m {
	case ModeRace:
		return 2
	case ModeUDP:
		return 3
	case ModeTLS:
		return 4
	default:
		return 1
	}
}

func ModeFromByte(b byte) Mode {
	switch b {
	case 2:
		return ModeRace
	case 3:
		return ModeUDP
	case 4:
		return ModeTLS
	default:
		return ModeHybrid
	}
}

// Frame represents a single WhyNet v1 protocol frame.
type Frame struct {
	Version  byte
	Type     byte
	Flags    byte
	StreamID uint32
	Seq      uint32
	Payload  []byte
}

var frameWritePool = sync.Pool{
	New: func() any {
		b := make([]byte, HeaderSize+64*1024+512)
		return &b
	},
}

// WriteFrame writes a frame in big-endian format to w using a pooled buffer (zero-alloc for <=64KB).
func WriteFrame(w io.Writer, f *Frame) error {
	if len(f.Payload) > MaxPayloadSize {
		return fmt.Errorf("frame payload %d exceeds max %d", len(f.Payload), MaxPayloadSize)
	}
	ver := f.Version
	if ver == 0 {
		ver = Version2
	}
	total := HeaderSize + len(f.Payload)
	var buf []byte
	var poolPtr *[]byte
	if total <= HeaderSize+64*1024+512 {
		poolPtr = frameWritePool.Get().(*[]byte)
		buf = (*poolPtr)[:total]
	} else {
		buf = make([]byte, total)
	}
	buf[0] = ver
	buf[1] = f.Type
	buf[2] = f.Flags
	binary.BigEndian.PutUint32(buf[3:7], f.StreamID)
	binary.BigEndian.PutUint32(buf[7:11], f.Seq)
	binary.BigEndian.PutUint32(buf[11:15], uint32(len(f.Payload)))
	copy(buf[HeaderSize:], f.Payload)

	_, err := w.Write(buf)
	if poolPtr != nil {
		frameWritePool.Put(poolPtr)
	}
	return err
}

// ReadFrame reads a single WhyNet v1 frame from r.
func ReadFrame(r io.Reader) (*Frame, error) {
	var hdr [HeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != Version1 && hdr[0] != Version2 {
		return nil, fmt.Errorf("unsupported whynet version: 0x%02x", hdr[0])
	}
	length := binary.BigEndian.Uint32(hdr[11:15])
	if length > MaxPayloadSize {
		return nil, fmt.Errorf("frame payload length %d exceeds limit %d", length, MaxPayloadSize)
	}
	var payload []byte
	if length > 0 {
		payload = make([]byte, length)
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, err
		}
	}
	flags := hdr[2]
	if flags&FlagPadded != 0 {
		unwrapped, err := UnwrapPaddedPayload(payload)
		if err != nil {
			return nil, err
		}
		payload = unwrapped
		flags &^= FlagPadded
	}
	return &Frame{
		Version:  hdr[0],
		Type:     hdr[1],
		Flags:    flags,
		StreamID: binary.BigEndian.Uint32(hdr[3:7]),
		Seq:      binary.BigEndian.Uint32(hdr[7:11]),
		Payload:  payload,
	}, nil
}

// NewSessionID generates a cryptographically random 16-byte SessionID.
func NewSessionID() ([SessionIDSize]byte, error) {
	var id [SessionIDSize]byte
	_, err := io.ReadFull(rand.Reader, id[:])
	return id, err
}

// AuthDigest computes SHA256(token + ":" + sessionHex + ":" + bucket).
func AuthDigest(token string, sessionID [SessionIDSize]byte, bucket int64) [32]byte {
	h := sha256.New()
	h.Write([]byte(token))
	h.Write([]byte(":"))
	h.Write([]byte(hex.EncodeToString(sessionID[:])))
	h.Write([]byte(":"))
	h.Write([]byte(strconv.FormatInt(bucket, 10)))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// CurrentAuthBucket returns the current 30-second time bucket.
func CurrentAuthBucket(now time.Time) int64 {
	return now.UTC().Unix() / AuthBucketSec
}

// VerifyAuthDigest validates a digest against the current time bucket with clock-skew
// tolerance (±24h) so unprivileged LXC/NAT VPS containers with drifted host clocks
// still authenticate reliably over TLS 1.3 / QUIC 1-RTT.
func VerifyAuthDigest(token string, sessionID [SessionIDSize]byte, digest []byte, now time.Time) bool {
	if len(digest) != 32 {
		return false
	}
	cur := CurrentAuthBucket(now)
	// Fast path: check [-2, +2] (±60s) in constant time.
	var ok int
	for delta := int64(-2); delta <= 2; delta++ {
		expected := AuthDigest(token, sessionID, cur+delta)
		ok |= subtle.ConstantTimeCompare(digest, expected[:])
	}
	if ok == 1 {
		return true
	}
	// Extended clock-skew tolerance for drifted VPS / container clocks.
	for delta := int64(3); delta <= AuthMaxSkewBuckets; delta++ {
		expPos := AuthDigest(token, sessionID, cur+delta)
		if subtle.ConstantTimeCompare(digest, expPos[:]) == 1 {
			return true
		}
		expNeg := AuthDigest(token, sessionID, cur-delta)
		if subtle.ConstantTimeCompare(digest, expNeg[:]) == 1 {
			return true
		}
	}
	return false
}

// HelloPayload carries QUIC lane authentication & session binding metadata.
type HelloPayload struct {
	SessionID  [SessionIDSize]byte
	TimeBucket int64
	AuthDigest [32]byte
	Mode       Mode
	UpMbps     uint32
	DownMbps   uint32
}

const helloPayloadSize = SessionIDSize + 8 + 32 + 1 + 4 + 4

func EncodeHello(h HelloPayload) []byte {
	buf := make([]byte, helloPayloadSize)
	copy(buf[0:16], h.SessionID[:])
	binary.BigEndian.PutUint64(buf[16:24], uint64(h.TimeBucket))
	copy(buf[24:56], h.AuthDigest[:])
	buf[56] = h.Mode.Byte()
	binary.BigEndian.PutUint32(buf[57:61], h.UpMbps)
	binary.BigEndian.PutUint32(buf[61:65], h.DownMbps)
	return buf
}

func DecodeHello(b []byte) (HelloPayload, error) {
	if len(b) < helloPayloadSize {
		return HelloPayload{}, errors.New("hello payload too short")
	}
	var h HelloPayload
	copy(h.SessionID[:], b[0:16])
	h.TimeBucket = int64(binary.BigEndian.Uint64(b[16:24]))
	copy(h.AuthDigest[:], b[24:56])
	h.Mode = ModeFromByte(b[56])
	h.UpMbps = binary.BigEndian.Uint32(b[57:61])
	h.DownMbps = binary.BigEndian.Uint32(b[61:65])
	return h, nil
}

// EncodeAddr encodes "host:port" into compact binary format.
func EncodeAddr(addr string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			buf := make([]byte, 1+4+2)
			buf[0] = AddrIPv4
			copy(buf[1:5], ip4)
			binary.BigEndian.PutUint16(buf[5:7], uint16(port))
			return buf, nil
		}
		ip16 := ip.To16()
		buf := make([]byte, 1+16+2)
		buf[0] = AddrIPv6
		copy(buf[1:17], ip16)
		binary.BigEndian.PutUint16(buf[17:19], uint16(port))
		return buf, nil
	}
	if len(host) == 0 || len(host) > 255 {
		return nil, fmt.Errorf("invalid domain length: %d", len(host))
	}
	buf := make([]byte, 1+1+len(host)+2)
	buf[0] = AddrDomain
	buf[1] = byte(len(host))
	copy(buf[2:2+len(host)], host)
	binary.BigEndian.PutUint16(buf[2+len(host):], uint16(port))
	return buf, nil
}

// DecodeAddr decodes a compact binary address and returns (host:port, bytesConsumed, err).
func DecodeAddr(b []byte) (string, int, error) {
	if len(b) < 2 {
		return "", 0, errors.New("address buffer too short")
	}
	switch b[0] {
	case AddrIPv4:
		if len(b) < 7 {
			return "", 0, errors.New("short ipv4 address")
		}
		ip := net.IP(b[1:5]).String()
		port := binary.BigEndian.Uint16(b[5:7])
		return net.JoinHostPort(ip, strconv.Itoa(int(port))), 7, nil
	case AddrIPv6:
		if len(b) < 19 {
			return "", 0, errors.New("short ipv6 address")
		}
		ip := net.IP(b[1:17]).String()
		port := binary.BigEndian.Uint16(b[17:19])
		return net.JoinHostPort(ip, strconv.Itoa(int(port))), 19, nil
	case AddrDomain:
		dlen := int(b[1])
		need := 2 + dlen + 2
		if len(b) < need {
			return "", 0, errors.New("short domain address")
		}
		domain := string(b[2 : 2+dlen])
		port := binary.BigEndian.Uint16(b[2+dlen : need])
		return net.JoinHostPort(domain, strconv.Itoa(int(port))), need, nil
	default:
		return "", 0, fmt.Errorf("unknown address type: 0x%02x", b[0])
	}
}

// EncodeUDPPacket packs a UDP datagram with a 4-byte association ID and destination address.
func EncodeUDPPacket(assocID uint32, addr string, data []byte) ([]byte, error) {
	ab, err := EncodeAddr(addr)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, 4+len(ab)+len(data))
	binary.BigEndian.PutUint32(buf[0:4], assocID)
	copy(buf[4:4+len(ab)], ab)
	copy(buf[4+len(ab):], data)
	return buf, nil
}

// DecodeUDPPacket unpacks a UDP datagram payload.
func DecodeUDPPacket(b []byte) (assocID uint32, addr string, data []byte, err error) {
	if len(b) < 6 {
		return 0, "", nil, errors.New("udp packet too short")
	}
	assocID = binary.BigEndian.Uint32(b[0:4])
	var n int
	addr, n, err = DecodeAddr(b[4:])
	if err != nil {
		return 0, "", nil, err
	}
	data = b[4+n:]
	return assocID, addr, data, nil
}

// --- WhyUDP Native Multi-Stream Zero-Framing Handshake Helpers ---
// Each TCP proxy connection over WhyUDP opens its own native QUIC stream,
// sends this compact randomly-padded header once, and then relays raw bytes with
// zero per-chunk framing, zero writeMu contention, and zero single-stream HoL blocking!

func WriteNativeOpenTCP(w io.Writer, targetAddr string, padLen int) error {
	enc, err := EncodeAddr(targetAddr)
	if err != nil {
		return err
	}
	if padLen < 0 {
		padLen = 0
	}
	if padLen > 512 {
		padLen = 512
	}
	buf := make([]byte, 6+len(enc)+padLen)
	buf[0] = Version2
	buf[1] = TypeOpenTCP
	binary.BigEndian.PutUint16(buf[2:4], uint16(len(enc)))
	copy(buf[4:4+len(enc)], enc)
	binary.BigEndian.PutUint16(buf[4+len(enc):6+len(enc)], uint16(padLen))
	if padLen > 0 {
		_, _ = rand.Read(buf[6+len(enc):])
	}
	_, err = w.Write(buf)
	return err
}

// WriteNativeOpenTCPWithData coalesces the NativeOpenTCP header and initial application
// payload (e.g. TLS ClientHello or HTTP GET) into ONE single QUIC stream write (0-RTT!).
func WriteNativeOpenTCPWithData(w io.Writer, targetAddr string, padLen int, data []byte) error {
	enc, err := EncodeAddr(targetAddr)
	if err != nil {
		return err
	}
	if padLen < 0 {
		padLen = 0
	}
	if padLen > 512 {
		padLen = 512
	}
	hdrLen := 6 + len(enc) + padLen
	buf := make([]byte, hdrLen+len(data))
	buf[0] = Version2
	buf[1] = TypeOpenTCP
	binary.BigEndian.PutUint16(buf[2:4], uint16(len(enc)))
	copy(buf[4:4+len(enc)], enc)
	binary.BigEndian.PutUint16(buf[4+len(enc):6+len(enc)], uint16(padLen))
	if padLen > 0 {
		_, _ = rand.Read(buf[6+len(enc) : hdrLen])
	}
	copy(buf[hdrLen:], data)
	_, err = w.Write(buf)
	return err
}

func ReadNativeOpenTCP(r io.Reader) (string, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return "", err
	}
	if hdr[0] != Version2 || hdr[1] != TypeOpenTCP {
		return "", fmt.Errorf("invalid native stream header: v=0x%02x t=0x%02x", hdr[0], hdr[1])
	}
	addrLen := int(binary.BigEndian.Uint16(hdr[2:4]))
	if addrLen < 6 || addrLen > 300 {
		return "", fmt.Errorf("invalid native open addr length: %d", addrLen)
	}
	ab := make([]byte, addrLen+2)
	if _, err := io.ReadFull(r, ab); err != nil {
		return "", err
	}
	addr, _, err := DecodeAddr(ab[:addrLen])
	if err != nil {
		return "", err
	}
	padLen := int(binary.BigEndian.Uint16(ab[addrLen : addrLen+2]))
	if padLen > 512 {
		return "", fmt.Errorf("invalid native open pad length: %d", padLen)
	}
	if padLen > 0 {
		var discard [512]byte
		if _, err := io.ReadFull(r, discard[:padLen]); err != nil {
			return "", err
		}
	}
	return addr, nil
}

func WriteNativeOpenAck(w io.Writer, dialErr error, padLen int) error {
	if dialErr != nil {
		msg := dialErr.Error()
		if len(msg) > 256 {
			msg = msg[:256]
		}
		buf := make([]byte, 3+len(msg))
		buf[0] = 1
		binary.BigEndian.PutUint16(buf[1:3], uint16(len(msg)))
		copy(buf[3:], msg)
		_, err := w.Write(buf)
		return err
	}
	if padLen < 0 {
		padLen = 0
	}
	if padLen > 512 {
		padLen = 512
	}
	buf := make([]byte, 3+padLen)
	buf[0] = 0
	binary.BigEndian.PutUint16(buf[1:3], uint16(padLen))
	if padLen > 0 {
		_, _ = rand.Read(buf[3:])
	}
	_, err := w.Write(buf)
	return err
}

// WriteNativeOpenAckWithData coalesces NativeOpenAck(OK) and the first response chunk
// into ONE single QUIC stream write (eliminating standalone small Ack packets).
func WriteNativeOpenAckWithData(w io.Writer, padLen int, data []byte) error {
	if padLen < 0 {
		padLen = 0
	}
	if padLen > 512 {
		padLen = 512
	}
	hdrLen := 3 + padLen
	buf := make([]byte, hdrLen+len(data))
	buf[0] = 0
	binary.BigEndian.PutUint16(buf[1:3], uint16(padLen))
	if padLen > 0 {
		_, _ = rand.Read(buf[3:hdrLen])
	}
	copy(buf[hdrLen:], data)
	_, err := w.Write(buf)
	return err
}

func ReadNativeOpenAck(r io.Reader) error {
	var hdr [3]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := int(binary.BigEndian.Uint16(hdr[1:3]))
	if hdr[0] != 0 {
		if n > 512 {
			return errors.New("remote open failed")
		}
		msg := make([]byte, n)
		if n > 0 {
			_, _ = io.ReadFull(r, msg)
		}
		return errors.New(string(msg))
	}
	if n > 512 {
		return fmt.Errorf("invalid native ack pad length: %d", n)
	}
	if n > 0 {
		var discard [512]byte
		if _, err := io.ReadFull(r, discard[:n]); err != nil {
			return err
		}
	}
	return nil
}
