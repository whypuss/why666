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
			now = now.Add(50 * time.Millisecond)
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

	// 1. Clean 0% loss -> PacketFEC stays dormant!
	driveBatch(5, 25, 0)
	if got := proto.StealthLossRate(stealthPC); got != 0 {
		t.Fatalf("expected 0 loss on clean link, got %.4f", got)
	}
	if proto.StealthPacketFECActive(stealthPC) {
		t.Fatalf("expected PacketFEC dormant on clean 0%% link")
	}

	// 2. Typical small-NAT 4% loss (1 lost out of 25) -> wakes PacketFEC (>=2%) & TailDup (>=2.5%)!
	driveBatch(6, 24, 1)
	if !proto.StealthPacketFECActive(stealthPC) {
		t.Fatalf("expected default bbr2 lossObserver to wake PacketFEC at ~4%% loss (observed=%.4f)", proto.StealthLossRate(stealthPC))
	}
	if got := proto.StealthLossRate(stealthPC); got < proto.TailDupLossThreshold {
		t.Fatalf("expected observed loss >= TailDupLossThreshold (%.3f), got %.4f", proto.TailDupLossThreshold, got)
	}

	// 3. Recovery to 0% loss -> decays smoothly below 1% and puts PacketFEC back to sleep!
	driveBatch(20, 25, 0)
	if proto.StealthPacketFECActive(stealthPC) {
		t.Fatalf("expected PacketFEC to sleep cleanly after recovery (observed=%.4f)", proto.StealthLossRate(stealthPC))
	}
}
