package transport

import (
	"testing"
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
	"github.com/whypuss/why666/whynet/pkg/transport/whybbr"
)

func TestWhyBBRv3ProfileWhyNet(t *testing.T) {
	const mss = congestion.ByteCount(1320)
	cc := whybbr.NewBbrSenderWithProfile(mss, whybbr.ProfileWhyNet)
	now := monotime.Now()
	const rtt = 140 * time.Millisecond

	var pn congestion.PacketNumber
	for round := 0; round < 10; round++ {
		var acked []congestion.AckedPacketInfo
		const batch = 200
		startTime := now
		var inflight congestion.ByteCount
		for i := 0; i < batch; i++ {
			sendT := startTime.Add(time.Duration(i) * 500 * time.Microsecond)
			cc.OnPacketSent(sendT, inflight, pn, mss, true)
			inflight += mss
			acked = append(acked, congestion.AckedPacketInfo{
				PacketNumber: pn,
				BytesAcked:   mss,
				SentTime:     sendT,
				ReceivedTime: sendT.Add(rtt),
			})
			pn++
		}
		ackT := startTime.Add(rtt + time.Duration(batch)*500*time.Microsecond)
		cc.OnCongestionEventEx(inflight, ackT, acked, nil)
		now = ackT
	}

	if cc.InSlowStart() {
		t.Fatalf("expected WhyBBRv3 to exit Startup after plateau rounds")
	}
	cwnd := cc.GetCongestionWindow()
	if cwnd < 50*mss {
		t.Fatalf("cwnd unexpectedly low: %d", cwnd)
	}

	// Verify isolated 1-packet wireless micro-drop does NOT trigger loss recovery!
	microStart := now
	cc.OnPacketSent(microStart, 0, pn, mss, true)
	lostPN := pn
	pn++
	var acked []congestion.AckedPacketInfo
	inflight := mss
	for i := 0; i < 150; i++ {
		st := microStart.Add(time.Duration(i) * 500 * time.Microsecond)
		cc.OnPacketSent(st, inflight, pn, mss, true)
		inflight += mss
		acked = append(acked, congestion.AckedPacketInfo{
			PacketNumber: pn,
			BytesAcked:   mss,
			SentTime:     st,
			ReceivedTime: st.Add(rtt),
		})
		pn++
	}
	cc.OnCongestionEventEx(inflight, microStart.Add(rtt+80*time.Millisecond), acked, []congestion.LostPacketInfo{
		{PacketNumber: lostPN, BytesLost: mss},
	})
	if cc.InRecovery() {
		t.Fatalf("isolated 1-packet 5G wireless micro-drop should NOT trigger recovery")
	}
}
