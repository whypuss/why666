package transport

import (
	"context"
	"sync"
	"time"
)

// Pacer implements a smooth token-bucket byte pacer inspired by Hysteria's
// bandwidth hints (up_mbps / down_mbps), preventing bursty bufferbloat.
type Pacer struct {
	mu           sync.Mutex
	bytesPerSec  float64
	burstBytes   float64
	tokens       float64
	lastRefill   time.Time
}

// NewPacer returns nil if mbps == 0 (unthrottled).
func NewPacer(mbps uint32) *Pacer {
	if mbps == 0 {
		return nil
	}
	bps := float64(mbps) * 1_000_000.0 / 8.0
	burst := bps * 0.1 // 100ms burst window
	if burst < 64*1024 {
		burst = 64 * 1024
	}
	return &Pacer{
		bytesPerSec: bps,
		burstBytes:  burst,
		tokens:      burst,
		lastRefill:  time.Now(),
	}
}

// Wait blocks until n bytes are permitted or ctx is cancelled.
func (p *Pacer) Wait(ctx context.Context, n int) error {
	if p == nil || n <= 0 {
		return nil
	}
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
