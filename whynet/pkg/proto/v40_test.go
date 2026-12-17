package proto

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestV40ControlPacketAntiReplayAndTamperProtection(t *testing.T) {
	const token = "whynet-v40-security-token"

	srvRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvRaw.Close()
	srvStealth := NewStealthPacketConn(srvRaw, token, true)
	srvCore := unwrapStealthCore(srvStealth)

	cliRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cliRaw.Close()
	cliCore := newStealthPacketConnCore(cliRaw, token, false)

	// Build a valid ECMP probe with current auth bucket.
	req := make([]byte, 24)
	req[0] = StealthCtrlPrefix
	req[1] = StealthCtrlECMPReq
	binary.BigEndian.PutUint64(req[2:10], 0x1122334455667788)
	binary.BigEndian.PutUint32(req[10:14], uint32(CurrentAuthBucket(time.Now())))
	fillUniformNoise(req[14:], 99)

	wire := make([]byte, 256)
	n := cliCore.encodePacket(wire, req, false)
	encoded := append([]byte(nil), wire[:n]...)

	// 1. Tampering ANY byte inside the payload (including after byte 22!) must fail Encrypt-then-MAC!
	for _, pos := range []int{StealthUDPHeaderSize + 2, StealthUDPHeaderSize + 10, StealthUDPHeaderSize + len(req) - 1} {
		tampered := append([]byte(nil), encoded...)
		tampered[pos] ^= 0x01
		if _, ok := srvCore.decodePacketInPlace(tampered); ok {
			t.Fatalf("tampered control packet at byte %d was falsely accepted!", pos)
		}
	}

	// 2. First valid copy MUST succeed on server.
	first := append([]byte(nil), encoded...)
	origLen, ok := srvCore.decodePacketInPlace(first)
	if !ok || !bytes.Equal(first[:origLen], req) {
		t.Fatalf("valid control packet failed decode: ok=%v len=%d", ok, origLen)
	}

	// 3. Replaying the exact same captured wire packet MUST be silently dropped (Replay Oracle closed)!
	replay := append([]byte(nil), encoded...)
	if _, ok := srvCore.decodePacketInPlace(replay); ok {
		t.Fatalf("replayed ECMP control packet was falsely accepted (Replay Oracle vulnerability)!")
	}

	// 4. Stale auth bucket (> 10 minutes old) must be silently dropped by processDecodedPacket!
	staleReq := make([]byte, 14)
	staleReq[0] = StealthCtrlPrefix
	staleReq[1] = StealthCtrlECMPReq
	binary.BigEndian.PutUint64(staleReq[2:10], 0xAABBCCDDEEFF0011)
	binary.BigEndian.PutUint32(staleReq[10:14], uint32(CurrentAuthBucket(time.Now().Add(-20*time.Minute))))
	nStale := cliCore.encodePacket(wire, staleReq, false)
	staleCopy := append([]byte(nil), wire[:nStale]...)
	sLen, ok := srvCore.decodePacketInPlace(staleCopy)
	if !ok {
		t.Fatalf("expected MAC check to pass before bucket check")
	}
	// processDecodedPacket must NOT send an echo reply for stale bucket.
	_, _ = srvCore.processDecodedPacket(staleCopy[:sLen], cliRaw.LocalAddr(), 0)
	_ = cliRaw.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	var replyBuf [128]byte
	if rn, _, rerr := cliRaw.ReadFrom(replyBuf[:]); rerr == nil && rn > 0 {
		t.Fatalf("server answered stale-bucket ECMP probe (%d bytes)!", rn)
	}
}

func TestV40DPLPMTUDSafeCeilingGuard(t *testing.T) {
	const token = "whynet-v40-mtu-guard"

	srvRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvRaw.Close()
	srvStealth := NewStealthPacketConn(srvRaw, token, true)

	cliRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cliRaw.Close()
	cliStealth := NewStealthPacketConn(cliRaw, token, false)

	// 1. 1432B 1-RTT packet (outer = 1451B <= 1452B) MUST pass cleanly!
	maxOK := make([]byte, MaxInnerQUICPacketSize)
	maxOK[0] = 0x41
	for i := 1; i < len(maxOK); i++ {
		maxOK[i] = byte(i * 17)
	}
	if _, err := cliStealth.WriteTo(maxOK, srvRaw.LocalAddr()); err != nil {
		t.Fatalf("WriteTo 1432B failed: %v", err)
	}
	_ = srvStealth.SetReadDeadline(time.Now().Add(time.Second))
	recvBuf := make([]byte, MaxOuterUDPPacketSize) // exact 1451B buffer (even tighter than quic-go's 1452B)
	rn, _, err := srvStealth.ReadFrom(recvBuf)
	if err != nil || !bytes.Equal(recvBuf[:rn], maxOK) {
		t.Fatalf("1432B packet round-trip failed: rn=%d err=%v", rn, err)
	}

	// 2. Oversized 1452B DPLPMTUD probe MUST be locally dropped without hitting the wire!
	oversized := make([]byte, 1452)
	oversized[0] = 0x41
	wn, err := cliStealth.WriteTo(oversized, srvRaw.LocalAddr())
	if err != nil || wn != len(oversized) {
		t.Fatalf("expected oversized probe to return (%d, nil), got (%d, %v)", len(oversized), wn, err)
	}
	_ = srvStealth.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	if rn, _, rerr := srvStealth.ReadFrom(make([]byte, 2048)); rerr == nil && rn > 0 {
		t.Fatalf("oversized 1452B DPLPMTUD probe leaked onto wire (%d bytes)!", rn)
	}
}

func TestV40StealthPeerTTLReaper(t *testing.T) {
	srvRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvRaw.Close()
	srvStealth := NewStealthPacketConn(srvRaw, "reaper-tok", true)
	core := unwrapStealthCore(srvStealth)

	addr1 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 40001}
	addr2 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 2), Port: 40002}
	SetStealthPeerLossRate(srvStealth, addr1, 0.12)
	SetStealthPeerLossRate(srvStealth, addr2, 0.12)
	if core.peerActiveCount.Load() != 2 {
		t.Fatalf("expected peerActiveCount=2, got %d", core.peerActiveCount.Load())
	}

	// Age addr1 beyond TTL while keeping addr2 fresh.
	core.lookupPeer(addr1).lastSeenNano.Store(time.Now().Add(-5 * time.Minute).UnixNano())
	reaped := ReapStealthPeers(srvStealth, 2*time.Minute)
	if reaped != 1 {
		t.Fatalf("expected 1 stale peer reaped, got %d", reaped)
	}
	if core.peerActiveCount.Load() != 1 {
		t.Fatalf("expected peerActiveCount=1 after reap, got %d", core.peerActiveCount.Load())
	}
	if core.lookupPeer(addr1) != nil || core.lookupPeer(addr2) == nil {
		t.Fatalf("unexpected peer map state after reap")
	}
}
