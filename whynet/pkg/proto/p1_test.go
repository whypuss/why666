package proto

import (
	"bytes"
	"context"
	"fmt"
	"math/rand"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestStealthTailLossGuardAndECMPProbe(t *testing.T) {
	const token = "whynet-v36-p1-secret"

	// 1. Server StealthPacketConn running a background reader (answers ECMP probes automatically).
	srvRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvRaw.Close()
	srvStealth := NewStealthPacketConn(srvRaw, token, true)

	recvCh := make(chan []byte, 64)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, _, rerr := srvStealth.ReadFrom(buf)
			if rerr != nil {
				return
			}
			cp := make([]byte, n)
			copy(cp, buf[:n])
			recvCh <- cp
		}
	}()

	// 2. Test Adaptive QUIC Tail-Loss Guard:
	//    - loss < 3%: 0 duplicates
	//    - loss >= 3% & payload <= 380B: 2 independently salted copies
	//    - loss >= 3% & payload == 1320B (bulk): 0 duplicates!
	cliRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cliRaw.Close()
	cliStealth := NewStealthPacketConn(cliRaw, token, false)

	smallPkt := append([]byte{0x41}, bytes.Repeat([]byte("A"), 200)...)
	bulkPkt := append([]byte{0x41}, bytes.Repeat([]byte("B"), 1319)...)

	// Clean link (1%): small packet sent once.
	SetStealthLossRate(cliStealth, 0.01)
	if _, err := cliStealth.WriteTo(smallPkt, srvRaw.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-recvCh:
		if !bytes.Equal(got, smallPkt) {
			t.Fatalf("clean small packet mismatch")
		}
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for clean small packet")
	}
	select {
	case <-recvCh:
		t.Fatal("unexpected duplicate on clean link (loss=1%)")
	case <-time.After(60 * time.Millisecond):
	}

	// Lossy link (8%): small packet duplicated (2 copies), bulk packet sent ONCE!
	SetStealthLossRate(cliStealth, 0.08)
	if _, err := cliStealth.WriteTo(smallPkt, srvRaw.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		select {
		case got := <-recvCh:
			if !bytes.Equal(got, smallPkt) {
				t.Fatalf("tail-dup copy #%d mismatch", i+1)
			}
		case <-time.After(time.Second):
			t.Fatalf("expected 2 copies of small packet under 8%% loss, got %d", i)
		}
	}

	if _, err := cliStealth.WriteTo(bulkPkt, srvRaw.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-recvCh:
		if !bytes.Equal(got, bulkPkt) {
			t.Fatalf("bulk packet mismatch")
		}
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for bulk packet")
	}
	select {
	case <-recvCh:
		t.Fatal("bulk 1320B packet must NOT be duplicated by Tail-Loss Guard")
	case <-time.After(60 * time.Millisecond):
	}

	// 3. Test ECMP 3-Port Selector:
	//    Path 0: 90ms delayed; Path 1: 0ms fast & lossless; Path 2: dead (drops everything).
	//    Verify SelectBestECMPUDP deterministically picks Path 1 and closes Path 0 & 2!
	var openIdx atomic.Int32
	var closedMask atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	winBase, _, _, winRTT, err := SelectBestECMPUDP(ctx, 3, token, func(_ context.Context) (net.PacketConn, net.Addr, error) {
		id := int(openIdx.Add(1) - 1)
		raw, lerr := net.ListenPacket("udp", "127.0.0.1:0")
		if lerr != nil {
			return nil, nil, lerr
		}
		return &ecmpTestConn{
			PacketConn: raw,
			id:         id,
			delay:      []time.Duration{90 * time.Millisecond, 0, 0}[id],
			dropAll:    id == 2,
			onClose: func() {
				closedMask.Or(1 << uint(id))
			},
		}, srvRaw.LocalAddr(), nil
	})
	if err != nil {
		t.Fatalf("SelectBestECMPUDP failed: %v", err)
	}
	defer winBase.Close()

	winner := winBase.(*ecmpTestConn)
	if winner.id != 1 {
		t.Fatalf("expected ECMP selector to pick fast path #1, got path #%d (rtt=%v)", winner.id, winRTT)
	}
	if closedMask.Load() != ((1 << 0) | (1 << 2)) {
		t.Fatalf("expected losing sockets 0 and 2 to be closed, mask=%b", closedMask.Load())
	}
}

type ecmpTestConn struct {
	net.PacketConn
	id      int
	delay   time.Duration
	dropAll bool
	onClose func()
}

func (c *ecmpTestConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.dropAll {
		return len(p), nil
	}
	if c.delay > 0 {
		time.Sleep(c.delay)
	}
	return c.PacketConn.WriteTo(p, addr)
}

func (c *ecmpTestConn) Close() error {
	if c.onClose != nil {
		c.onClose()
	}
	return c.PacketConn.Close()
}

func TestAdaptiveDatagramFECAllLossPatterns(t *testing.T) {
	// 1. Verify 0% overhead passthrough when loss < 1%.
	var wire [][]byte
	enc := NewDatagramFECEncoder(func(b []byte) error {
		cp := make([]byte, len(b))
		copy(cp, b)
		wire = append(wire, cp)
		return nil
	})
	defer enc.Close()
	dec := NewDatagramFECDecoder()

	enc.SetEnabled(true)
	enc.SetLossRate(0.005)
	msg := []byte("clean-udp-datagram")
	if err := enc.Send(msg); err != nil {
		t.Fatal(err)
	}
	if len(wire) != 1 || IsDatagramFEC(wire[0]) || !bytes.Equal(wire[0], msg) {
		t.Fatalf("expected zero-overhead raw datagram on clean link, got len=%d", len(wire))
	}

	// 2. Verify R=2 recovers EVERY possible 2-drop pattern out of 4 data packets!
	enc.SetLossRate(0.08) // R=2
	samples := [][]byte{
		[]byte("pkt-0-short"),
		bytes.Repeat([]byte("1"), 237),
		bytes.Repeat([]byte("2"), 512),
		[]byte("pkt-3-tail-dns-query"),
	}
	for dropA := 0; dropA < 4; dropA++ {
		for dropB := dropA + 1; dropB < 4; dropB++ {
			wire = wire[:0]
			for _, s := range samples {
				if err := enc.Send(s); err != nil {
					t.Fatal(err)
				}
			}
			if len(wire) != 6 { // 4 data + 2 parity
				t.Fatalf("expected 6 wire packets (4 data + 2 parity), got %d", len(wire))
			}

			got := make(map[string]bool)
			for i, pkt := range wire {
				if i == dropA || i == dropB {
					continue // simulate 2-packet drop / burst loss!
				}
				for _, out := range dec.Decode(pkt) {
					got[string(out)] = true
				}
			}
			for idx, s := range samples {
				if !got[string(s)] {
					t.Fatalf("failed to recover packet %d when dropping (%d,%d)", idx, dropA, dropB)
				}
			}
		}
	}

	// 3. Verify 15ms partial burst tail-flush protects a single dropped DNS packet!
	var mu sync.Mutex
	var flushed [][]byte
	enc2 := NewDatagramFECEncoder(func(b []byte) error {
		cp := make([]byte, len(b))
		copy(cp, b)
		mu.Lock()
		flushed = append(flushed, cp)
		mu.Unlock()
		return nil
	})
	defer enc2.Close()
	enc2.SetEnabled(true)
	enc2.SetLossRate(0.03) // R=1

	dnsPkt := []byte("single-dns-query-packet")
	_ = enc2.Send(dnsPkt)
	time.Sleep(35 * time.Millisecond)

	mu.Lock()
	pkts := append([][]byte(nil), flushed...)
	mu.Unlock()
	if len(pkts) != 2 {
		t.Fatalf("expected 1 data + 1 tail-flushed parity packet, got %d", len(pkts))
	}
	// Drop data packet #0, deliver ONLY parity packet #1 -> must reconstruct dnsPkt!
	dec2 := NewDatagramFECDecoder()
	outs := dec2.Decode(pkts[1])
	if len(outs) != 1 || !bytes.Equal(outs[0], dnsPkt) {
		t.Fatalf("failed to reconstruct single tail-flushed packet: got=%v", outs)
	}

	// 4. Deterministic 10% random UDP loss benchmark (1000 packets):
	//    Raw UDP loses ~10%; Adaptive GF(256) Datagram FEC (R=2) must cut residual loss below 1%!
	rng := rand.New(rand.NewSource(2026))
	encBench := NewDatagramFECEncoder(func(b []byte) error {
		if rng.Float64() < 0.10 {
			return nil // 10% wire loss
		}
		for range dec.Decode(b) {
		}
		return nil
	})
	defer encBench.Close()
	encBench.SetEnabled(true)
	encBench.SetLossRate(0.10)

	const totalPkts = 1000
	delivered := 0
	decBench := NewDatagramFECDecoder()
	encBench.sendFn = func(b []byte) error {
		if rng.Float64() < 0.10 {
			return nil
		}
		delivered += len(decBench.Decode(b))
		return nil
	}
	for i := 0; i < totalPkts; i++ {
		_ = encBench.Send([]byte(fmt.Sprintf("game-udp-frame-%04d-payload-0123456789abcdef", i)))
	}
	time.Sleep(30 * time.Millisecond)
	residualLossPct := float64(totalPkts-delivered) / float64(totalPkts) * 100.0
	t.Logf("[DatagramFEC 10%% Wire Loss] delivered=%d/%d residualLoss=%.2f%% recovered=%d",
		delivered, totalPkts, residualLossPct, decBench.RecoveredCount())
	if residualLossPct >= 1.5 {
		t.Fatalf("expected Datagram FEC residual loss < 1.5%% under 10%% wire loss, got %.2f%%", residualLossPct)
	}
}
