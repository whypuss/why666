package transport

import (
	"net"
	"testing"
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
	bbr2 "github.com/sagernet/sing-quic/congestion_meta2"
	"github.com/whypuss/why666/whynet/pkg/proto"
)

type mockRTTStats struct{ rtt time.Duration }

func (m mockRTTStats) MinRTT() time.Duration                  { return m.rtt }
func (m mockRTTStats) LatestRTT() time.Duration               { return m.rtt }
func (m mockRTTStats) SmoothedRTT() time.Duration             { return m.rtt }
func (m mockRTTStats) MeanDeviation() time.Duration           { return 2 * time.Millisecond }
func (m mockRTTStats) MaxAckDelay() time.Duration             { return 25 * time.Millisecond }
func (m mockRTTStats) PTO(bool) time.Duration                 { return 2 * m.rtt }
func (m mockRTTStats) UpdateRTT(time.Duration, time.Duration) {}
func (m mockRTTStats) SetMaxAckDelay(time.Duration)           {}
func (m mockRTTStats) SetInitialRTT(time.Duration)            {}

func TestBBR2LossObserverDrivesPacketFECAndTailDup(t *testing.T) {
	raw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()

	stealthPC := proto.NewStealthPacketConn(raw, "bbr2-loss-observer-secret", false)
	defer stealthPC.Close()
	proto.SetStealthPacketFEC(stealthPC, true)

	lane := NewLane(LaneUDP, nil, nil)
	lane.SetStealthPacketConn(stealthPC)

	base := bbr2.NewBbrSenderWithProfile(congestion.ByteCount(1252), bbr2.ProfileStandard)
	ex, ok := any(base).(congestion.CongestionControlEx)
	if !ok {
		t.Fatalf("expected bbr2 sender to implement CongestionControlEx")
	}
	obs := newLossObservingCCEx(ex, lane.SetLossRate)
	obs.SetRTTStatsProvider(mockRTTStats{rtt: 150 * time.Millisecond})

	now := monotime.Now()
	var pktNum congestion.PacketNumber
	driveBatch := func(rounds, ackPerRound, lostPerRound int) {
		for r := 0; r < rounds; r++ {
			now = now.Add(100 * time.Millisecond)
			acked := make([]congestion.AckedPacketInfo, ackPerRound)
			for i := range acked {
				pktNum++
				acked[i] = congestion.AckedPacketInfo{PacketNumber: pktNum, BytesAcked: 1252, ReceivedTime: now}
			}
			lost := make([]congestion.LostPacketInfo, lostPerRound)
			for i := range lost {
				pktNum++
				lost[i] = congestion.LostPacketInfo{PacketNumber: pktNum, BytesLost: 1252}
			}
			obs.OnCongestionEventEx(congestion.ByteCount(20*1252), now, acked, lost)
		}
	}

	// 1. During BBR Startup (InSlowStart() == true), even 10% queue-overflow loss MUST NOT trigger PacketFEC!
	if !obs.InSlowStart() {
		t.Fatalf("expected fresh bbr2 to start in SlowStart")
	}
	driveBatch(2, 18, 2)
	if proto.StealthPacketFECActive(stealthPC) {
		t.Fatalf("PacketFEC must NOT wake during BBR Startup SlowStart")
	}

	// 2. Exit SlowStart cleanly (normal ProbeBW cruising) -> 0% loss keeps PacketFEC dormant!
	obs.MaybeExitSlowStart()
	// Drive tracker directly after exiting SlowStart via clean & sustained 8% loss batches.
	var tr lossTracker
	tr.onLoss = lane.SetLossRate
	for i := 0; i < 4; i++ {
		now = now.Add(200 * time.Millisecond)
		tr.record(40, 0, false, now)
	}
	if proto.StealthPacketFECActive(stealthPC) {
		t.Fatalf("expected PacketFEC dormant at 0%% post-Startup loss")
	}

	// 3. Sustained 8% post-Startup random loss -> wakes PacketFEC (>=5%) & TailDup (>=4%)!
	for i := 0; i < 6; i++ {
		now = now.Add(200 * time.Millisecond)
		tr.record(37, 3, false, now)
	}
	if !proto.StealthPacketFECActive(stealthPC) {
		t.Fatalf("expected PacketFEC active at sustained 8%% post-Startup loss (observed=%.4f)", proto.StealthLossRate(stealthPC))
	}
	if got := proto.StealthLossRate(stealthPC); got < proto.TailDupLossThreshold {
		t.Fatalf("expected observed loss >= TailDupLossThreshold (%.3f), got %.4f", proto.TailDupLossThreshold, got)
	}

	// 4. Recovery to 0% -> decays below 2.5% and puts PacketFEC back to sleep!
	for i := 0; i < 15; i++ {
		now = now.Add(200 * time.Millisecond)
		tr.record(40, 0, false, now)
	}
	if proto.StealthPacketFECActive(stealthPC) {
		t.Fatalf("expected PacketFEC to sleep cleanly after recovery (observed=%.4f)", proto.StealthLossRate(stealthPC))
	}
}
