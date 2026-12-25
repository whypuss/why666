package proto

import (
	"bytes"
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// dropWindowPacketConn wraps a net.PacketConn and silently drops any outgoing/incoming
// UDP datagram whose outer wire length falls in [dropMin, dropMax], simulating an ISP
// size-blackhole / narrow PPPoE MTU middlebox.
type dropWindowPacketConn struct {
	net.PacketConn
	dropMin   int
	dropMax   int
	maxSeenTx atomic.Int32
	droppedTx atomic.Uint64
}

func (d *dropWindowPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if int32(len(p)) > d.maxSeenTx.Load() {
		d.maxSeenTx.Store(int32(len(p)))
	}
	if len(p) >= d.dropMin && len(p) <= d.dropMax {
		d.droppedTx.Add(1)
		return len(p), nil
	}
	return d.PacketConn.WriteTo(p, addr)
}

func (d *dropWindowPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := d.PacketConn.ReadFrom(p)
		if err != nil {
			return n, addr, err
		}
		if n >= d.dropMin && n <= d.dropMax {
			continue
		}
		return n, addr, nil
	}
}

func TestExtremeLossPacketFEC(t *testing.T) {
	// 1. Clean links (<2%): MUST stay dormant with 0 overhead!
	enc := NewPacketFECEncoder(nil)
	enc.SetEnabled(true)
	defer enc.Close()

	sample1RTT := make([]byte, 1252)
	sample1RTT[0] = 0x41 // QUIC 1-RTT Short Header
	for i := 1; i < len(sample1RTT); i++ {
		sample1RTT[i] = byte(i * 31)
	}

	if enc.UpdateLoss(0.00) || enc.IsActive() {
		t.Fatalf("expected PacketFEC dormant at 0%% loss")
	}
	if enc.UpdateLoss(0.015) || enc.IsActive() {
		t.Fatalf("expected PacketFEC dormant at 1.5%% loss")
	}
	if dw, pars := enc.Encode(sample1RTT); dw != nil || len(pars) != 0 {
		t.Fatalf("expected nil wrap when dormant (<2%% loss)")
	}

	// 2a. Light NAT loss tier: 2%..5% (K=10, R=1 XOR, +10% overhead)
	if !enc.UpdateLoss(0.03) || !enc.IsActive() {
		t.Fatalf("expected PacketFEC active at 3%% loss")
	}
	decLight := NewPacketFECDecoder()
	var group10 [10][]byte
	var dataWires10 [10][]byte
	var pars10 [][]byte
	for i := 0; i < 10; i++ {
		pkt := make([]byte, 1252)
		pkt[0] = 0x41
		pkt[1] = byte(i + 1)
		for j := 2; j < len(pkt); j++ {
			pkt[j] = byte((i*83 + j*17) & 0xFF)
		}
		group10[i] = pkt
		dw, p := enc.Encode(pkt)
		if dw == nil {
			t.Fatalf("expected FEC data wrap at 3%% loss")
		}
		if StealthUDPHeaderSize+len(dw) > MaxStealthUDPPacketSize {
			t.Fatalf("FEC data wire size %d exceeds MaxStealthUDPPacketSize (%d)", StealthUDPHeaderSize+len(dw), MaxStealthUDPPacketSize)
		}
		dataWires10[i] = dw
		if i == 9 {
			pars10 = p
		}
	}
	if len(pars10) != 1 {
		t.Fatalf("expected 1 XOR parity at 3%% loss (K=10), got %d", len(pars10))
	}
	for i := 0; i < 10; i++ {
		if i == 7 {
			continue
		}
		imm, recs := decLight.Decode(dataWires10[i])
		if !bytes.Equal(imm, group10[i]) || len(recs) != 0 {
			t.Fatalf("unexpected immediate decode at i=%d", i)
		}
	}
	if imm, recs := decLight.Decode(pars10[0]); imm != nil || len(recs) != 1 || !bytes.Equal(recs[0], group10[7]) {
		t.Fatalf("failed to recover dropped 1252B packet #7 in K=10 XOR tier")
	}

	// 2b. Medium NAT loss tier: 5%..10% (K=6, R=1 XOR) and verify outer wire fits strictly <= 1350B!
	if !enc.UpdateLoss(0.07) || !enc.IsActive() {
		t.Fatalf("expected PacketFEC active at 7%% loss")
	}
	dec := NewPacketFECDecoder()
	var group [6][]byte
	var dataWires [6][]byte
	var pars [][]byte
	for i := 0; i < 6; i++ {
		pkt := make([]byte, 1320)
		pkt[0] = 0x41
		pkt[1] = byte(i + 1)
		for j := 2; j < len(pkt); j++ {
			pkt[j] = byte((i*97 + j*13) & 0xFF)
		}
		group[i] = pkt
		dw, p := enc.Encode(pkt)
		if dw == nil {
			t.Fatalf("expected FEC data wrap at 7%% loss")
		}
		if StealthUDPHeaderSize+len(dw) > MaxStealthUDPPacketSize {
			t.Fatalf("FEC data wire size %d exceeds MaxStealthUDPPacketSize (%d)", StealthUDPHeaderSize+len(dw), MaxStealthUDPPacketSize)
		}
		dataWires[i] = dw
		if i < 5 && len(p) != 0 {
			t.Fatalf("unexpected early parity at i=%d", i)
		}
		if i == 5 {
			pars = p
		}
	}
	if len(pars) != 1 {
		t.Fatalf("expected 1 XOR parity at 7%% loss, got %d", len(pars))
	}
	if StealthUDPHeaderSize+len(pars[0]) > MaxStealthUDPPacketSize {
		t.Fatalf("FEC parity wire size %d exceeds MaxStealthUDPPacketSize (%d)", StealthUDPHeaderSize+len(pars[0]), MaxStealthUDPPacketSize)
	}
	// Drop packet #2 out of 6 -> verify instant XOR reconstruction!
	for i := 0; i < 6; i++ {
		if i == 2 {
			continue
		}
		imm, recs := dec.Decode(dataWires[i])
		if !bytes.Equal(imm, group[i]) || len(recs) != 0 {
			t.Fatalf("unexpected immediate decode at i=%d", i)
		}
	}
	imm, recs := dec.Decode(pars[0])
	if imm != nil || len(recs) != 1 || !bytes.Equal(recs[0], group[2]) {
		t.Fatalf("failed to recover dropped 1320B QUIC packet #2 via XOR parity")
	}

	// 3. Severe loss >=10% (K=4, R=2 GF(256)): verify ALL 6 double-drop patterns out of 4!
	enc.UpdateLoss(0.12)
	for dropA := 0; dropA < 4; dropA++ {
		for dropB := dropA + 1; dropB < 4; dropB++ {
			d := NewPacketFECDecoder()
			var orig [4][]byte
			var wire [4][]byte
			var par2 [][]byte
			for i := 0; i < 4; i++ {
				pkt := make([]byte, 1200+i*30)
				pkt[0] = 0x43
				for j := 1; j < len(pkt); j++ {
					pkt[j] = byte((dropA*53 + dropB*19 + i*71 + j*7) & 0xFF)
				}
				orig[i] = pkt
				w, p := enc.Encode(pkt)
				wire[i] = w
				if i == 3 {
					par2 = p
				}
			}
			if len(par2) != 2 {
				t.Fatalf("expected 2 parities at 20%% loss, got %d", len(par2))
			}
			got := make([][]byte, 0, 4)
			for i := 0; i < 4; i++ {
				if i == dropA || i == dropB {
					continue
				}
				imm, recs := d.Decode(wire[i])
				if imm != nil {
					got = append(got, imm)
				}
				got = append(got, recs...)
			}
			for _, p := range par2 {
				_, recs := d.Decode(p)
				got = append(got, recs...)
			}
			if len(got) != 4 {
				t.Fatalf("drop (%d,%d): recovered %d/4 packets", dropA, dropB, len(got))
			}
			for _, idx := range []int{dropA, dropB} {
				found := false
				for _, g := range got {
					if bytes.Equal(g, orig[idx]) {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("drop (%d,%d): missing exact payload for packet %d", dropA, dropB, idx)
				}
			}
		}
	}

	// 4. 20% deterministic wire-loss stress test over 1,000 full 1320B QUIC packets!
	stressDec := NewPacketFECDecoder()
	const totalPkts = 1000
	wireSeq := 0
	delivered := 0
	// Deterministic 20% loss (pseudo-random LCG so drops spread realistically across generations).
	rng := uint64(0x123456789ABCDEF)
	drop20 := func() bool {
		wireSeq++
		rng = rng*6364136223846793005 + 1442695040888963407
		return (rng>>32)%100 < 20
	}
	for i := 0; i < totalPkts; i++ {
		pkt := make([]byte, 1320)
		pkt[0] = 0x41
		pkt[1] = byte(i >> 8)
		pkt[2] = byte(i)
		dw, ps := enc.Encode(pkt)
		if !drop20() {
			imm, recs := stressDec.Decode(dw)
			if imm != nil {
				delivered++
			}
			delivered += len(recs)
		}
		for _, p := range ps {
			if !drop20() {
				_, recs := stressDec.Decode(p)
				delivered += len(recs)
			}
		}
	}
	residualLoss := float64(totalPkts-delivered) / float64(totalPkts)
	t.Logf("20%% wire loss QUIC Packet FEC (K=4,R=2): delivered=%d/%d residualLoss=%.2f%% recovered=%d",
		delivered, totalPkts, residualLoss*100, stressDec.RecoveredCount())
	// Theoretical RS(6,4) residual data loss at 20% iid wire loss is ~4.9%.
	if residualLoss > 0.065 {
		t.Fatalf("expected residual loss <= 6.5%% under 20%% wire loss, got %.2f%%", residualLoss*100)
	}

	// 5. Hysteresis check: 1.5% stays active; 0.5% (<1%) cleanly sleeps!
	if !enc.UpdateLoss(0.015) || !enc.IsActive() {
		t.Fatalf("expected hysteresis to keep PacketFEC active at 1.5%% loss")
	}
	if enc.UpdateLoss(0.005) || enc.IsActive() {
		t.Fatalf("expected PacketFEC to sleep cleanly at 0.5%% loss (<1%%)")
	}

	// 6. Burst-tail 8ms flush timer recovers a lone dropped 1-RTT packet!
	var flushedMu sync.Mutex
	var flushed [][]byte
	flushCh := make(chan struct{}, 1)
	tailEnc := NewPacketFECEncoder(func(ps [][]byte) {
		flushedMu.Lock()
		flushed = append(flushed, ps...)
		flushedMu.Unlock()
		select {
		case flushCh <- struct{}{}:
		default:
		}
	})
	defer tailEnc.Close()
	tailEnc.SetEnabled(true)
	tailEnc.UpdateLoss(0.18)

	lone := []byte{0x41, 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03}
	dw, ps := tailEnc.Encode(lone)
	if dw == nil || len(ps) != 0 {
		t.Fatalf("expected single packet to wait for burst-tail timer")
	}
	select {
	case <-flushCh:
	case <-time.After(250 * time.Millisecond):
		t.Fatalf("timed out waiting for 8ms burst-tail FEC flush")
	}
	tailDec := NewPacketFECDecoder()
	flushedMu.Lock()
	gotFlushed := append([][]byte(nil), flushed...)
	flushedMu.Unlock()
	if len(gotFlushed) == 0 {
		t.Fatalf("expected parity packet on burst-tail flush")
	}
	_, recs = tailDec.Decode(gotFlushed[0])
	if len(recs) != 1 || !bytes.Equal(recs[0], lone) {
		t.Fatalf("expected burst-tail parity to reconstruct lone dropped packet")
	}
}

func TestPassiveSizeBlackholeSelfHealing(t *testing.T) {
	const token = "v37-blackhole-test-token"

	// Server listening on localhost UDP behind a simulated >1050B size-blackhole middlebox.
	srvRaw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen server udp: %v", err)
	}
	srvDrop := &dropWindowPacketConn{PacketConn: srvRaw, dropMin: 1051, dropMax: 1500}
	srvStealth := newStealthPacketConnCore(srvDrop, token, true)
	defer srvStealth.Close()

	// Run server echo loop (handles StealthCtrlSizeReq, StealthCtrlMTUHint, StealthCtrlFrag automatically,
	// and echoes any received QUIC-like payload right back to client).
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		buf := make([]byte, 2048)
		for {
			n, addr, rerr := srvStealth.ReadFrom(buf)
			if rerr != nil {
				return
			}
			_, _ = srvStealth.WriteTo(buf[:n], addr)
		}
	}()

	cliRaw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen client udp: %v", err)
	}
	cliDrop := &dropWindowPacketConn{PacketConn: cliRaw, dropMin: 1051, dropMax: 1500}
	cliStealth := newStealthPacketConnCore(cliDrop, token, false)
	defer cliStealth.Close()

	raddr := srvRaw.LocalAddr()

	// Step 1: Verify 1320B packet is blackholed before self-healing (dropped by >1050B window).
	bigInitial := make([]byte, 1320)
	bigInitial[0] = 0xC3 // QUIC Long Header Initial
	for i := 1; i < len(bigInitial); i++ {
		bigInitial[i] = byte((i * 17) ^ 0x5A)
	}
	if _, err := cliStealth.WriteTo(bigInitial, raddr); err != nil {
		t.Fatalf("write bigInitial: %v", err)
	}
	if cliDrop.droppedTx.Load() == 0 {
		t.Fatalf("expected 1320B packet to hit simulated >1050B drop window")
	}

	// Step 2: Run passive-triggered stepped size probe (DialBlackholeSizeSteps: 1220, 1020, 720).
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	safeWire, ok := ProbeSafeWireSize(ctx, cliStealth, raddr, DialBlackholeSizeSteps, 20*time.Millisecond, true)
	if !ok || safeWire != 1020 {
		t.Fatalf("expected ProbeSafeWireSize to discover 1020B safe ceiling, got safeWire=%d ok=%v", safeWire, ok)
	}

	// Step 3: Apply discovered safe ceiling on client & send StealthCtrlMTUHint to server!
	cliStealth.SetMaxSafeWireSize(safeWire)
	SendMTUHint(cliStealth, raddr, safeWire)
	time.Sleep(25 * time.Millisecond)

	// Reset drop counters and verify FULL 1320B QUIC Initial + 1-RTT round-trip succeeds
	// with ZERO dropped packets and every wire packet strictly <= 1020B!
	cliDrop.droppedTx.Store(0)
	cliDrop.maxSeenTx.Store(0)
	srvDrop.droppedTx.Store(0)
	srvDrop.maxSeenTx.Store(0)

	if _, err := cliStealth.WriteTo(bigInitial, raddr); err != nil {
		t.Fatalf("write fragmented bigInitial: %v", err)
	}
	_ = cliStealth.SetReadDeadline(time.Now().Add(1 * time.Second))
	rxBuf := make([]byte, 2048)
	n, _, err := cliStealth.ReadFrom(rxBuf)
	if err != nil {
		t.Fatalf("expected 1320B QUIC Initial echo through >1050B blackhole, got err=%v", err)
	}
	if !bytes.Equal(rxBuf[:n], bigInitial) {
		t.Fatalf("reassembled 1320B QUIC Initial mismatch (got %d bytes)", n)
	}
	if cliDrop.droppedTx.Load() != 0 || srvDrop.droppedTx.Load() != 0 {
		t.Fatalf("expected 0 wire drops after self-heal, got cli=%d srv=%d", cliDrop.droppedTx.Load(), srvDrop.droppedTx.Load())
	}
	if cliDrop.maxSeenTx.Load() > 1020 || srvDrop.maxSeenTx.Load() > 1020 {
		t.Fatalf("wire packet exceeded 1020B ceiling: cliMax=%d srvMax=%d", cliDrop.maxSeenTx.Load(), srvDrop.maxSeenTx.Load())
	}
	if cliStealth.FragSentCount() < 2 {
		t.Fatalf("expected fragmented packets emitted, got %d", cliStealth.FragSentCount())
	}
	t.Logf("Size-Blackhole (>1050B) self-healed to safeWire=%dB: 1320B QUIC Initial round-trip OK (cliMax=%dB srvMax=%dB frags=%d)",
		safeWire, cliDrop.maxSeenTx.Load(), srvDrop.maxSeenTx.Load(), cliStealth.FragSentCount())
}
