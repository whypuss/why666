package transport

import (
	"context"
	"sync"
	"time"
)

// Pacer implements a smooth token-bucket byte pacer inspired by Hysteria's
// bandwidth hints (up_mbps / down_mbps), preventing bursty bufferbloat.
//
// The bucket refills continuously and its burst allowance is capped by
// PacerBurstBytes so a large bandwidth hint (e.g. 1000 Mbps) cannot emit a
// multi-megabyte microburst that overflows a small NAT box's conntrack table.
type Pacer struct {
	mu          sync.Mutex
	bytesPerSec float64
	burstBytes  float64
	tokens      float64
	lastRefill  time.Time
}

// NewPacer returns nil if mbps == 0 (unthrottled).
func NewPacer(mbps uint32) *Pacer {
	if mbps == 0 {
		return nil
	}
	bps := float64(mbps) * 1_000_000.0 / 8.0
	return &Pacer{
		bytesPerSec: bps,
		burstBytes:  PacerBurstBytes(bps),
		tokens:      PacerBurstBytes(bps),
		lastRefill:  time.Now(),
	}
}

// Wait blocks until n bytes are permitted or ctx is cancelled.
func (p *Pacer) Wait(ctx context.Context, n int) error {
	if p == nil || n <= 0 {
		return nil
	}
	// A single frame larger than the burst allowance can never be admitted by
	// the token bucket; split the wait into burst-sized slices instead of
	// spinning forever.
	if float64(n) > p.burstBytes {
		remaining := n
		for remaining > 0 {
			step := int(p.burstBytes)
			if step > remaining {
				step = remaining
			}
			if err := p.waitOne(ctx, step); err != nil {
				return err
			}
			remaining -= step
		}
		return nil
	}
	return p.waitOne(ctx, n)
}

func (p *Pacer) waitOne(ctx context.Context, n int) error {
	for {
		p.mu.Lock()
		now := time.Now()
		elapsed := now.Sub(p.lastRefill).Seconds()
		if elapsed > 0 {
			p.tokens += elapsed * p.bytesPerSec
			if p.tokens > p.burstBytes {
				p.tokens = p.burstBytes
			}
			p.lastRefill = now
		}
		need := float64(n)
		if p.tokens >= need {
			p.tokens -= need
			p.mu.Unlock()
			return nil
		}
		deficit := need - p.tokens
		waitDur := time.Duration(deficit / p.bytesPerSec * float64(time.Second))
		if waitDur < time.Millisecond {
			waitDur = time.Millisecond
		}
		p.mu.Unlock()

		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
