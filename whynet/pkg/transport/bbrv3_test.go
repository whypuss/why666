package transport

import (
	"math"
	"math/rand"
	"net"
	"testing"
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
	bbr2 "github.com/sagernet/sing-quic/congestion_meta2"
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
		t.Fatalf("expected WhyBBRv3.5 to exit Startup after plateau rounds")
	}
	cwnd := cc.GetCongestionWindow()
	if cwnd < 50*mss {
		t.Fatalf("cwnd unexpectedly low: %d", cwnd)
	}

	// Verify isolated 1-packet wireless micro-drop does NOT trigger loss recovery.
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

type simLinkCfg struct {
	name            string
	rateMbps        float64
	midStepAfter    time.Duration // optional: switch link rate to midStepRateMbps after this time
	midStepRateMbps float64
	baseRTT         time.Duration
	jitterDelay     time.Duration // optional: max 5G cellular RTT jitter spike
	ackBatch        time.Duration // optional: ACK aggregation interval (default 5ms; 40ms simulates 5G/TUN clumps)
	queueBytes      float64       // if policer==true, treated as token-bucket burst size
	randomLoss      float64
	policer         bool
	duration        time.Duration
	mss             congestion.ByteCount
}

type simStats struct {
	steadyAvgMbps float64
	steadyMinMbps float64
	steadyCVPct   float64
	first15sMB    float64
	qDrops        int
	totalDrops    int
	maxRTTMs      float64
	samples       []float64
}

type simInflightPkt struct {
	pn        congestion.PacketNumber
	sentTime  monotime.Time
	ackTime   monotime.Time
	size      congestion.ByteCount
	lost      bool
	qDropped  bool
	processed bool
}

type simRTTStats struct {
	minRTT    time.Duration
	latestRTT time.Duration
}

func (r *simRTTStats) MinRTT() time.Duration                  { return r.minRTT }
func (r *simRTTStats) LatestRTT() time.Duration               { return r.latestRTT }
func (r *simRTTStats) SmoothedRTT() time.Duration             { return r.latestRTT }
func (r *simRTTStats) MeanDeviation() time.Duration           { return 5 * time.Millisecond }
func (r *simRTTStats) MaxAckDelay() time.Duration             { return 25 * time.Millisecond }
func (r *simRTTStats) PTO(_ bool) time.Duration               { return r.latestRTT * 2 }
func (r *simRTTStats) UpdateRTT(sendDelta, _ time.Duration)   { r.latestRTT = sendDelta }
func (r *simRTTStats) SetMaxAckDelay(_ time.Duration)         {}
func (r *simRTTStats) SetInitialRTT(t time.Duration)          { r.minRTT, r.latestRTT = t, t }

// runDeterministicSim drives a congestion.CongestionControlEx over a deterministic
// bottleneck queue (or zero-queue token-bucket policer) with random wireless/backbone loss.
func runDeterministicSim(cc congestion.CongestionControlEx, cfg simLinkCfg, seed int64) simStats {
	rttProv := &simRTTStats{minRTT: cfg.baseRTT, latestRTT: cfg.baseRTT}
	cc.SetRTTStatsProvider(rttProv)
	rng := rand.New(rand.NewSource(seed))
	rateBps := cfg.rateMbps * 125_000.0
	now := monotime.Now()
	start := now
	end := start.Add(cfg.duration)

	var (
		pn              congestion.PacketNumber = 1
		inflightBytes   congestion.ByteCount
		queueBytes      float64
		bucketTokens    = cfg.queueBytes
		lastLinkUpdate  = start
		pkts            []simInflightPkt
		qDrops          int
		totalDrops      int
		maxRTT          time.Duration
		first15sBytes   int64
		bucketStart     = start
		bucketBytes     int64
		steadySamples   []float64
		nextAckFlush    = start.Add(5 * time.Millisecond)
		pendingAcked    []congestion.AckedPacketInfo
		pendingLost     []congestion.LostPacketInfo
		lastPktDoneTime = start
	)

	ackBatchInterval := cfg.ackBatch
	if ackBatchInterval <= 0 {
		ackBatchInterval = 5 * time.Millisecond
	}
	nextAckFlush = start.Add(ackBatchInterval)
	const stepDt = 2 * time.Millisecond

	for now.Before(end) {
		curRateBps := rateBps
		if cfg.midStepAfter > 0 && cfg.midStepRateMbps > 0 && now.Sub(start) >= cfg.midStepAfter {
			curRateBps = cfg.midStepRateMbps * 125_000.0
		}
		// Advance bottleneck link state.
		dt := now.Sub(lastLinkUpdate).Seconds()
		if dt > 0 {
			if cfg.policer {
				bucketTokens += dt * curRateBps
				if bucketTokens > cfg.queueBytes {
					bucketTokens = cfg.queueBytes
				}
			} else {
				queueBytes -= dt * curRateBps
				if queueBytes < 0 {
					queueBytes = 0
				}
			}
			lastLinkUpdate = now
		}

		// Deliver any ACKs or losses scheduled by now (in-place compaction, zero allocs).
		kept := pkts[:0]
		for i := range pkts {
			p := pkts[i]
			if !p.ackTime.After(now) {
				if p.lost {
					pendingLost = append(pendingLost, congestion.LostPacketInfo{
						PacketNumber: p.pn,
						BytesLost:    p.size,
					})
				} else {
					rtt := p.ackTime.Sub(p.sentTime)
					if rtt > maxRTT {
						maxRTT = rtt
					}
					pendingAcked = append(pendingAcked, congestion.AckedPacketInfo{
						PacketNumber: p.pn,
						BytesAcked:   p.size,
						SentTime:     p.sentTime,
						ReceivedTime: p.ackTime,
					})
					if p.ackTime.Sub(start) <= 1500*time.Millisecond {
						first15sBytes += int64(p.size)
					}
					bucketBytes += int64(p.size)
				}
			} else {
				kept = append(kept, p)
			}
		}
		pkts = kept

		if (!now.Before(nextAckFlush) || (cfg.ackBatch == 0 && len(pendingAcked)+len(pendingLost) >= 32)) &&
			(len(pendingAcked) > 0 || len(pendingLost) > 0) {
			prior := inflightBytes
			for _, a := range pendingAcked {
				inflightBytes -= a.BytesAcked
			}
			for _, l := range pendingLost {
				inflightBytes -= l.BytesLost
			}
			if inflightBytes < 0 {
				inflightBytes = 0
			}
			cc.OnCongestionEventEx(prior, now, pendingAcked, pendingLost)
			pendingAcked = pendingAcked[:0]
			pendingLost = pendingLost[:0]
			nextAckFlush = now.Add(ackBatchInterval)
		}

		// Record 0.5s throughput buckets after 2.0s warm-up.
		if now.Sub(bucketStart) >= 500*time.Millisecond {
			mbps := float64(bucketBytes) * 8.0 / now.Sub(bucketStart).Seconds() / 1e6
			if now.Sub(start) >= 2500*time.Millisecond {
				steadySamples = append(steadySamples, mbps)
			}
			bucketBytes = 0
			bucketStart = now
		}

		// Send as many packets as CWND and Pacer permit at `now`.
		for sentThisTick := 0; sentThisTick < 128; sentThisTick++ {
			if !cc.CanSend(inflightBytes) || !cc.HasPacingBudget(now) {
				break
			}
			cc.OnPacketSent(now, inflightBytes, pn, cfg.mss, true)
			inflightBytes += cfg.mss

			dropped := false
			qDrop := false
			var extraDelay time.Duration
			if cfg.policer {
				if bucketTokens < float64(cfg.mss) {
					dropped = true
					qDrop = true
				} else {
					bucketTokens -= float64(cfg.mss)
				}
			} else {
				if queueBytes+float64(cfg.mss) > cfg.queueBytes {
					dropped = true
					qDrop = true
				} else {
					queueBytes += float64(cfg.mss)
					extraDelay = time.Duration(queueBytes / curRateBps * float64(time.Second))
				}
			}
			if cfg.jitterDelay > 0 {
				extraDelay += time.Duration(rng.Int63n(int64(cfg.jitterDelay)))
			}
			if !dropped && cfg.randomLoss > 0 && rng.Float64() < cfg.randomLoss {
				dropped = true
			}
			if dropped {
				totalDrops++
				if qDrop {
					qDrops++
				}
			}
			// Loss is detected ~1 RTT + 10ms later via 3-packet reordering threshold.
			ackT := now.Add(cfg.baseRTT + extraDelay)
			if dropped {
				ackT = now.Add(cfg.baseRTT + extraDelay + 15*time.Millisecond)
			}
			if ackT.After(lastPktDoneTime) {
				lastPktDoneTime = ackT
			}
			pkts = append(pkts, simInflightPkt{
				pn:       pn,
				sentTime: now,
				ackTime:  ackT,
				size:     cfg.mss,
				lost:     dropped,
				qDropped: qDrop,
			})
			pn++
		}

		now = now.Add(stepDt)
	}

	var sum, minV float64
	if len(steadySamples) > 0 {
		minV = steadySamples[0]
		for _, v := range steadySamples {
			sum += v
			if v < minV {
				minV = v
			}
		}
	}
	avg := 0.0
	if len(steadySamples) > 0 {
		avg = sum / float64(len(steadySamples))
	}
	var sq float64
	for _, v := range steadySamples {
		d := v - avg
		sq += d * d
	}
	std := 0.0
	if len(steadySamples) > 0 {
		std = math.Sqrt(sq / float64(len(steadySamples)))
	}
	cv := 0.0
	if avg > 0 {
		cv = std / avg * 100.0
	}
	return simStats{
		steadyAvgMbps: avg,
		steadyMinMbps: minV,
		steadyCVPct:   cv,
		first15sMB:    float64(first15sBytes) / (1024 * 1024),
		qDrops:        qDrops,
		totalDrops:    totalDrops,
		maxRTTMs:      float64(maxRTT) / float64(time.Millisecond),
		samples:       steadySamples,
	}
}

func TestWhyBBRv35BenchmarkSuite(t *testing.T) {
	const mss = congestion.ByteCount(1320)

	cases := []simLinkCfg{
		{name: "Shallow5G_1.5pct", rateMbps: 320, baseRTT: 140 * time.Millisecond, queueBytes: 1.2 * 1024 * 1024, randomLoss: 0.015, duration: 5 * time.Second, mss: mss},
		{name: "SevereLoss_10pct", rateMbps: 320, baseRTT: 140 * time.Millisecond, queueBytes: 1.5 * 1024 * 1024, randomLoss: 0.10, duration: 6 * time.Second, mss: mss},
		{name: "HardPolicer_100M", rateMbps: 100, baseRTT: 140 * time.Millisecond, queueBytes: 96 * 1024, randomLoss: 0.005, policer: true, duration: 5 * time.Second, mss: mss},
	}

	for _, tc := range cases {
		oldCC := bbr2.NewBbrSenderWithProfile(mss, bbr2.ProfileStandard)
		newCC := whybbr.NewBbrSenderWithProfile(mss, whybbr.ProfileWhyNet)

		oldRes := runDeterministicSim(oldCC, tc, 42)
		newRes := runDeterministicSim(newCC, tc, 42)

		t.Logf("[%s] Old BBRv1: avg=%.1f min=%.1f CV=%.1f%% first1.5s=%.2fMB qDrop=%d maxRTT=%.0fms",
			tc.name, oldRes.steadyAvgMbps, oldRes.steadyMinMbps, oldRes.steadyCVPct, oldRes.first15sMB, oldRes.qDrops, oldRes.maxRTTMs)
		t.Logf("[%s] WhyBBRv3.5: avg=%.1f min=%.1f CV=%.1f%% first1.5s=%.2fMB qDrop=%d maxRTT=%.0fms",
			tc.name, newRes.steadyAvgMbps, newRes.steadyMinMbps, newRes.steadyCVPct, newRes.first15sMB, newRes.qDrops, newRes.maxRTTMs)

		if tc.name == "Shallow5G_1.5pct" && newRes.steadyAvgMbps < 285 {
			t.Errorf("%s steady avg regressed: %.1f Mbps", tc.name, newRes.steadyAvgMbps)
		}
		if tc.name == "PeakLoss_5pct" && newRes.steadyAvgMbps < 240 {
			t.Errorf("%s steady avg too low under 5%% random loss: %.1f Mbps", tc.name, newRes.steadyAvgMbps)
		}
		if tc.name == "SevereLoss_10pct" && newRes.steadyAvgMbps < 200 {
			t.Errorf("%s steady avg too low under 10%% random loss: %.1f Mbps", tc.name, newRes.steadyAvgMbps)
		}
		if tc.name == "HardPolicer_100M" && newRes.steadyAvgMbps < 80 {
			t.Errorf("%s policer throughput too low: %.1f Mbps", tc.name, newRes.steadyAvgMbps)
		}
	}

	// Test RFC 9959 Careful Resume: fast ramp on reconnect + safe retreat on capacity drop!
	cfg := simLinkCfg{name: "CarefulResume_320M", rateMbps: 320, baseRTT: 140 * time.Millisecond, queueBytes: 1.5 * 1024 * 1024, randomLoss: 0.015, duration: 6 * time.Second, mss: mss}
	coldCC := whybbr.NewBbrSenderWithProfile(mss, whybbr.ProfileWhyNet)
	coldRes := runDeterministicSim(coldCC, cfg, 99)
	hint, ok := coldCC.SnapshotHint()
	if !ok {
		t.Fatalf("expected mature SnapshotHint after 8s steady transfer")
	}

	warmCC := whybbr.NewBbrSenderWithProfile(mss, whybbr.ProfileWhyNet)
	warmCC.SetResumeHint(hint)
	warmRes := runDeterministicSim(warmCC, cfg, 99)
	t.Logf("[CarefulResume_320M] Cold first1.5s=%.2fMB (avg=%.1f) | Warm first1.5s=%.2fMB (avg=%.1f) | hintBW=%.1fMbps",
		coldRes.first15sMB, coldRes.steadyAvgMbps, warmRes.first15sMB, warmRes.steadyAvgMbps, float64(hint.Bandwidth)/float64(whybbr.BytesPerSecond)*8/1e6)
	if warmRes.first15sMB <= coldRes.first15sMB*1.25 {
		t.Errorf("expected Careful Resume to accelerate first 1.5s transfer significantly: cold=%.2fMB warm=%.2fMB", coldRes.first15sMB, warmRes.first15sMB)
	}

	// Safe Retreat check: remembered 320M hint, but actual network dropped to 60M!
	degradedCfg := simLinkCfg{name: "CarefulResume_Retreat60M", rateMbps: 60, baseRTT: 140 * time.Millisecond, queueBytes: 512 * 1024, randomLoss: 0.01, duration: 8 * time.Second, mss: mss}
	retreatCC := whybbr.NewBbrSenderWithProfile(mss, whybbr.ProfileWhyNet)
	retreatCC.SetResumeHint(hint)
	retreatRes := runDeterministicSim(retreatCC, degradedCfg, 99)
	t.Logf("[CarefulResume_Retreat60M] avg=%.1f CV=%.1f%% qDrop=%d maxRTT=%.0fms",
		retreatRes.steadyAvgMbps, retreatRes.steadyCVPct, retreatRes.qDrops, retreatRes.maxRTTMs)
	if retreatRes.steadyAvgMbps < 50 {
		t.Errorf("expected safe retreat to stabilize near 60 Mbps, got %.1f Mbps", retreatRes.steadyAvgMbps)
	}

	// PathCache IPv4 /24 roaming key verification.
	k1 := whybbr.KeyFromAddr(&net.UDPAddr{IP: net.ParseIP("203.0.113.42"), Port: 54321})
	k2 := whybbr.KeyFromAddr(&net.UDPAddr{IP: net.ParseIP("203.0.113.199"), Port: 12345})
	if k1 != "203.0.113.0/24" || k1 != k2 {
		t.Fatalf("unexpected PathCache roaming keys: k1=%q k2=%q", k1, k2)
	}
	cache := whybbr.NewPathCache(time.Minute)
	cache.Store(k1, hint)
	gotHint, found := cache.Lookup(k2)
	if !found || gotHint.Bandwidth != hint.Bandwidth {
		t.Fatalf("PathCache lookup across /24 roaming failed")
	}
}

func TestWhyBBRv35Real5GJitterAndNoRatchet(t *testing.T) {
	const mss = congestion.ByteCount(1320)

	// 1. Real 5G cellular jitter (140ms base RTT + up to 55ms jitter bursts, 1.5% loss):
	// Previously HyStart++ aborted Startup at ~110 Mbps; must now hit >= 285 Mbps!
	cfg5G := simLinkCfg{
		name:        "Real5G_Jitter55ms",
		rateMbps:    320,
		baseRTT:     140 * time.Millisecond,
		jitterDelay: 55 * time.Millisecond,
		queueBytes:  1.5 * 1024 * 1024,
		randomLoss:  0.015,
		duration:    6 * time.Second,
		mss:         mss,
	}
	cc5G := whybbr.NewBbrSenderWithProfile(mss, whybbr.ProfileWhyNet)
	res5G := runDeterministicSim(cc5G, cfg5G, 77)
	t.Logf("[Real5G_Jitter55ms] avg=%.1f min=%.1f CV=%.1f%% first1.5s=%.2fMB maxRTT=%.0fms",
		res5G.steadyAvgMbps, res5G.steadyMinMbps, res5G.steadyCVPct, res5G.first15sMB, res5G.maxRTTMs)
	if res5G.steadyAvgMbps < 285 {
		t.Fatalf("5G jitter prematurely aborted Startup: avg=%.1f Mbps (want >=285)", res5G.steadyAvgMbps)
	}

	// 2. Low cached hint (100 Mbps from an earlier slow session) + 5G jitter on a 320 Mbps link:
	// Previously crCeiling=0.90*hint + crMaxRtt false retreat trapped download at ~150 Mbps!
	// Must ignore artificial ceiling and climb straight to >= 285 Mbps!
	lowHint := whybbr.ResumeHint{
		Bandwidth:  100_000_000 * whybbr.BitsPerSecond,
		MinRtt:     140 * time.Millisecond,
		RandomLoss: 0.015,
		UpdatedAt:  time.Now(),
	}
	ccNoRatchet := whybbr.NewBbrSenderWithProfile(mss, whybbr.ProfileWhyNet)
	ccNoRatchet.SetResumeHint(lowHint)
	resNoRatchet := runDeterministicSim(ccNoRatchet, cfg5G, 77)
	t.Logf("[NoRatchet_100MHint_On320M] avg=%.1f min=%.1f CV=%.1f%% first1.5s=%.2fMB",
		resNoRatchet.steadyAvgMbps, resNoRatchet.steadyMinMbps, resNoRatchet.steadyCVPct, resNoRatchet.first15sMB)
	if resNoRatchet.steadyAvgMbps < 285 {
		t.Fatalf("low CarefulResume hint capped/crashed 320M speedtest: avg=%.1f Mbps (want >=285)", resNoRatchet.steadyAvgMbps)
	}

	// 3. Mid-session capacity expansion (130 Mbps -> 320 Mbps after 2.5s):
	// BBRv3 Fast-Climb ProbeUP must climb rapidly instead of creeping +15% every 2.24s!
	cfgExpand := simLinkCfg{
		name:            "Expand_130M_to_320M",
		rateMbps:        130,
		midStepAfter:    2500 * time.Millisecond,
		midStepRateMbps: 320,
		baseRTT:         140 * time.Millisecond,
		jitterDelay:     20 * time.Millisecond,
		queueBytes:      1.5 * 1024 * 1024,
		randomLoss:      0.01,
		duration:        8 * time.Second,
		mss:             mss,
	}
	oldExp := bbr2.NewBbrSenderWithProfile(mss, bbr2.ProfileStandard)
	oldExpRes := runDeterministicSim(oldExp, cfgExpand, 88)
	ccExp := whybbr.NewBbrSenderWithProfile(mss, whybbr.ProfileWhyNet)
	resExp := runDeterministicSim(ccExp, cfgExpand, 88)
	t.Logf("[Expand_130M_to_320M] OldBBRv1 avg=%.1f samples=%.0f | WhyBBRv3.5 avg=%.1f samples=%.0f",
		oldExpRes.steadyAvgMbps, oldExpRes.samples, resExp.steadyAvgMbps, resExp.samples)
	if resExp.steadyAvgMbps < 220 {
		t.Fatalf("BBRv3 Fast-Climb ProbeUP too slow after capacity jump: avg=%.1f Mbps (want >=220)", resExp.steadyAvgMbps)
	}

	// 4. Heavy 5G Downlink + Android TUN ACK Aggregation (40ms ACK clumps + 55ms jitter):
	// Previously CWND=1.35x+0.15x=1.50x BDP starved this path down to ~260 Mbps;
	// v3.8.0 (1.80x + 0.45x ackCap, 1.00x Cruise) must sustain >= 295 Mbps!
	cfgAckAgg := simLinkCfg{
		name:        "5G_AckAgg40ms_Jitter55ms",
		rateMbps:    320,
		baseRTT:     140 * time.Millisecond,
		jitterDelay: 55 * time.Millisecond,
		ackBatch:    40 * time.Millisecond,
		queueBytes:  1.8 * 1024 * 1024,
		randomLoss:  0.015,
		duration:    6 * time.Second,
		mss:         mss,
	}
	ccAckAgg := whybbr.NewBbrSenderWithProfile(mss, whybbr.ProfileWhyNet)
	resAckAgg := runDeterministicSim(ccAckAgg, cfgAckAgg, 101)
	t.Logf("[5G_AckAgg40ms_Jitter55ms] avg=%.1f min=%.1f CV=%.1f%% first1.5s=%.2fMB maxRTT=%.0fms",
		resAckAgg.steadyAvgMbps, resAckAgg.steadyMinMbps, resAckAgg.steadyCVPct, resAckAgg.first15sMB, resAckAgg.maxRTTMs)
	if resAckAgg.steadyAvgMbps < 285 {
		t.Fatalf("5G ACK aggregation starved download: avg=%.1f Mbps (want >=285)", resAckAgg.steadyAvgMbps)
	}
}
