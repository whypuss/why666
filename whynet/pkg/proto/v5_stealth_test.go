package proto

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestStealthSaltNoStaticPrefix(t *testing.T) {
	raw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	s := newStealthPacketConnCore(raw, "test-token-salt-entropy", false)

	seen := make(map[[8]byte]struct{}, 512)
	prefix4 := make(map[[4]byte]struct{}, 512)
	hdrBytes := make(map[byte]struct{}, 64)
	for i := 0; i < 512; i++ {
		salt := s.nextSalt()
		if _, dup := seen[salt]; dup {
			t.Fatalf("duplicate salt at i=%d", i)
		}
		seen[salt] = struct{}{}
		var p4 [4]byte
		copy(p4[:], salt[0:4])
		prefix4[p4] = struct{}{}
		hdrBytes[byte(0x40|(salt[0]&0x3F))] = struct{}{}
	}
	// Previously prefix4 had size 1 (constant 4-byte prefix) and hdrBytes had size 1!
	if len(prefix4) < 500 {
		t.Fatalf("expected unique 4-byte prefixes across 512 packets, got %d", len(prefix4))
	}
	if len(hdrBytes) < 40 {
		t.Fatalf("expected well-distributed hdrByte values, got %d distinct values", len(hdrBytes))
	}
}

func TestShouldBypassGSOOnTailDup(t *testing.T) {
	raw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	s := newStealthPacketConnCore(raw, "taildup-gso-test", false)
	// Even with PacketFEC disabled, loss >= TailDupLossThreshold (2.5%) must bypass GSO
	// so Android/Linux WriteMsgUDP falls through to WriteTo and emits TailDup copies.
	s.SetLossRate(0.01)
	if s.shouldBypassGSO(nil) {
		t.Fatalf("expected GSO enabled on clean 1%% link")
	}
	s.SetLossRate(0.03)
	if !s.shouldBypassGSO(nil) {
		t.Fatalf("expected GSO bypassed at 3%% loss (>= TailDupLossThreshold 2.5%%)")
	}
}

// parseClientHelloExtensions extracts TLS extension type IDs and TLS 1.3 support from a raw TLS record.
func parseClientHelloExtensions(raw []byte) (exts map[uint16][]byte, err error) {
	if len(raw) < 5+4+2+32+1 {
		return nil, io.ErrUnexpectedEOF
	}
	pos := 5 + 4 + 2 + 32 // skip record hdr(5), handshake hdr(4), legacy_version(2), random(32)
	sidLen := int(raw[pos])
	pos += 1 + sidLen
	if pos+2 > len(raw) {
		return nil, io.ErrUnexpectedEOF
	}
	csLen := int(binary.BigEndian.Uint16(raw[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(raw) {
		return nil, io.ErrUnexpectedEOF
	}
	compLen := int(raw[pos])
	pos += 1 + compLen
	if pos+2 > len(raw) {
		return nil, io.ErrUnexpectedEOF
	}
	extTotal := int(binary.BigEndian.Uint16(raw[pos : pos+2]))
	pos += 2
	end := pos + extTotal
	if end > len(raw) {
		return nil, io.ErrUnexpectedEOF
	}
	exts = make(map[uint16][]byte)
	for pos+4 <= end {
		extID := binary.BigEndian.Uint16(raw[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(raw[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			return nil, io.ErrUnexpectedEOF
		}
		exts[extID] = raw[pos : pos+extLen]
		pos += extLen
	}
	return exts, nil
}

func captureDialWhyTLSClientHello(t *testing.T, sni, token string) ([]byte, [32]byte, bool) {
	t.Helper()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	var raw []byte
	var sid [32]byte
	var hasSID bool
	var readErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		raw, sid, hasSID, readErr = ReadTLSClientHelloRecord(c2)
		_ = c2.Close()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _ = DialWhyTLS(ctx, c1, sni, token, true, "")
	<-done
	if readErr != nil {
		t.Fatalf("capture ClientHello failed: %v", readErr)
	}
	return raw, sid, hasSID
}

func TestDialWhyTLSClientHelloExtensionsClean(t *testing.T) {
	const token = "wire-audit-clienthello-token"

	// 1. Bare-IP Zero-SNI: MUST NOT leak SNI(0x0000), ALPN(0x0010), ALPS(0x4469/0x44cd), or ECH(0xfe0d),
	//    and MUST advertise TLS 1.3 (0x0304 in supported_versions 0x002b) + valid 32B SessionID HMAC!
	rawZero, sidZero, hasSID := captureDialWhyTLSClientHello(t, "", token)
	if !hasSID || !VerifyStealthSessionID(token, sidZero, time.Now(), true, NewReplayCache(time.Minute, 64)) {
		t.Fatalf("Zero-SNI ClientHello missing valid 32B stealth SessionID HMAC")
	}
	extsZero, err := parseClientHelloExtensions(rawZero)
	if err != nil {
		t.Fatalf("parse Zero-SNI ClientHello extensions: %v", err)
	}
	for _, forbidden := range []struct {
		id   uint16
		name string
	}{
		{0x0000, "SNI"},
		{0x0010, "ALPN"},
		{0x4469, "ALPS(old)"},
		{0x44cd, "ALPS(new)"},
		{0xfe0d, "ECH"},
	} {
		if _, present := extsZero[forbidden.id]; present {
			t.Fatalf("Zero-SNI ClientHello MUST NOT contain %s (0x%04x) extension!", forbidden.name, forbidden.id)
		}
	}
	sv, ok := extsZero[0x002b]
	if !ok || !bytes.Contains(sv, []byte{0x03, 0x04}) {
		t.Fatalf("Zero-SNI ClientHello missing TLS 1.3 (0x0304) in supported_versions: %x", sv)
	}

	// 2. Concrete SNI: MUST keep full Chrome uTLS with SNI(0x0000), ALPN(0x0010), and TLS 1.3!
	rawSNI, sidSNI, hasSIDSNI := captureDialWhyTLSClientHello(t, "cdn.example.com", token)
	if !hasSIDSNI || !VerifyStealthSessionID(token, sidSNI, time.Now(), true, NewReplayCache(time.Minute, 64)) {
		t.Fatalf("SNI ClientHello missing valid 32B stealth SessionID HMAC")
	}
	extsSNI, err := parseClientHelloExtensions(rawSNI)
	if err != nil {
		t.Fatalf("parse SNI ClientHello extensions: %v", err)
	}
	if _, ok := extsSNI[0x0000]; !ok {
		t.Fatalf("SNI ClientHello expected SNI(0x0000) extension")
	}
	if _, ok := extsSNI[0x0010]; !ok {
		t.Fatalf("SNI ClientHello expected ALPN(0x0010) extension")
	}
}

type writeCountConn struct {
	net.Conn
	writes atomic.Int32
}

func (w *writeCountConn) Write(p []byte) (int, error) {
	w.writes.Add(1)
	return w.Conn.Write(p)
}

func TestVisionRecordSplittingRoundTrip(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	wc := &writeCountConn{Conn: c1}
	cli := NewClientVisionConn(wc, nil, "example.com:443", nil)
	prof := DefaultWhyTLSPadProfile()
	prof.SplitFirst = true
	prof.ChaffProb = 100
	cli.SetPadProfile(prof)

	// Simulate an inner TLS ClientHello (~517B) followed by bulk data across the raw splice boundary.
	clientHello := bytes.Repeat([]byte("H"), 517)
	bulk := bytes.Repeat([]byte("D"), 32*1024)

	var wg sync.WaitGroup
	wg.Add(1)
	var readErr error
	var gotHello, gotBulk []byte
	go func() {
		defer wg.Done()
		// Server first reads TypeVisionOpenTCP frame header.
		f, err := ReadFrame(c2)
		if err != nil {
			readErr = err
			return
		}
		if f.Type != TypeVisionOpenTCP {
			readErr = io.ErrUnexpectedEOF
			return
		}
		srv := NewServerVisionConn(c2, c2)
		gotHello = make([]byte, len(clientHello))
		if _, err := io.ReadFull(srv, gotHello); err != nil {
			readErr = err
			return
		}
		gotBulk = make([]byte, len(bulk))
		if _, err := io.ReadFull(srv, gotBulk); err != nil {
			readErr = err
			return
		}
	}()

	if _, err := cli.Write(clientHello); err != nil {
		t.Fatalf("client write clientHello: %v", err)
	}
	// Splitting 517B + chaff must produce >= 3 separate underlying TLS writes!
	if got := wc.writes.Load(); got < 3 {
		t.Fatalf("expected SplitFirst+Chaff to emit >=3 separate writes for 517B ClientHello, got %d", got)
	}
	for i := 0; i < 8; i++ {
		if _, err := cli.Write(bulk[i*4096 : (i+1)*4096]); err != nil {
			t.Fatalf("client write bulk chunk %d: %v", i, err)
		}
	}
	wg.Wait()
	if readErr != nil {
		t.Fatalf("server read error: %v", readErr)
	}
	if !bytes.Equal(gotHello, clientHello) {
		t.Fatalf("clientHello mismatch after split+chaff")
	}
	if !bytes.Equal(gotBulk, bulk) {
		t.Fatalf("bulk payload mismatch across raw splice transition")
	}
}
