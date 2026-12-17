package transport

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

// Low-memory profile detection.
//
// WhyNet runs on everything from a 96MB OpenWrt router to a 64GB workstation.
// The original defaults (64MiB QUIC connection windows, 32MiB reorder windows,
// 7MiB socket buffers, 12MiB pacer bursts) are fine on a desktop but will OOM
// or livelock a small NAT VPS under a speed test.
//
// Everything below is derived once at startup from total RAM, and can be
// overridden with environment variables for fine tuning:
//
//	WHYNET_LOW_MEM=1|0        force the low-memory profile on/off
//	WHYNET_SOCKBUF_KB=2048    kernel UDP send/recv buffer per socket
//	WHYNET_QUIC_STREAM_MB=2   initial QUIC stream receive window
//	WHYNET_QUIC_CONN_MB=4     initial QUIC connection receive window
//	WHYNET_REORDER_KB=512     per-stream out-of-order reassembly budget
var (
	lowMemoryOnce sync.Once
	lowMemory     bool
)

func envInt(name string, def int) int {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

// totalMemoryBytes returns the machine's RAM, or 0 when unknown.
func totalMemoryBytes() uint64 {
	switch runtime.GOOS {
	case "linux":
		if b, err := os.ReadFile("/proc/meminfo"); err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				if !strings.HasPrefix(line, "MemTotal:") {
					continue
				}
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					if kb, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
						return kb * 1024
					}
				}
			}
		}
	case "darwin", "windows", "freebsd", "openbsd", "netbsd":
		// Conservative assumption: these hosts are desktops/laptops.
		return 8 << 30
	}
	return 0
}

// LowMemory reports whether the process should run the memory-frugal profile.
func LowMemory() bool {
	lowMemoryOnce.Do(func() {
		if v := strings.TrimSpace(os.Getenv("WHYNET_LOW_MEM")); v != "" {
			lowMemory = v == "1" || strings.EqualFold(v, "true")
			return
		}
		total := totalMemoryBytes()
		lowMemory = total > 0 && total < 640<<20 // <= 512 MiB NAT VPS / OpenWrt (1GB VPS reports ~940MiB)
	})
	return lowMemory
}

// SockBufBytes is the per-socket kernel UDP buffer size (only 1 socket per server/client).
// 16 MiB on normal hosts (>=640MiB) eliminates kernel UdpRcvbufErrors bursts at 300+ Mbps;
// 2 MiB on <640MiB NAT VPS/OpenWrt prevents ENOBUFS jitter while using only 4 MiB total RAM.
func SockBufBytes() int {
	def := 16 << 20
	if LowMemory() {
		def = 2 << 20
	}
	return envInt("WHYNET_SOCKBUF_KB", def>>10) << 10
}

// QUICStreamWindow is the initial per-stream QUIC receive window.
// 8 MiB (max 32 MiB) on normal hosts covers >400 Mbps @ 160ms RTT from packet #1;
// 2 MiB (max 8 MiB) on <1GB NAT VPS avoids OOM while still sustaining ~100-400 Mbps.
func QUICStreamWindow() int {
	def := 8 << 20
	if LowMemory() {
		def = 2 << 20
	}
	return envInt("WHYNET_QUIC_STREAM_MB", def>>20) << 20
}

// QUICConnWindow is the initial per-connection QUIC receive window.
func QUICConnWindow() int {
	def := 16 << 20
	if LowMemory() {
		def = 4 << 20
	}
	return envInt("WHYNET_QUIC_CONN_MB", def>>20) << 20
}

// ReorderBudgetBytes is the per-stream out-of-order reassembly budget.
func ReorderBudgetBytes() int {
	def := 1 << 20
	if LowMemory() {
		def = 256 << 10
	}
	return envInt("WHYNET_REORDER_KB", def>>10) << 10
}

// ReorderChunks is the per-stream out-of-order chunk count limit.
func ReorderChunks() int {
	if LowMemory() {
		return 64
	}
	return 256
}

// PacerBurstBytes caps the token bucket burst so a 1000Mbps hint cannot dump
// a 12MiB microburst into a NAT conntrack table in a single millisecond.
func PacerBurstBytes(bytesPerSec float64) float64 {
	burst := bytesPerSec * 0.02 // 20ms worth
	maxBurst := float64(1 << 20)
	if LowMemory() {
		maxBurst = float64(256 << 10)
	}
	if burst > maxBurst {
		burst = maxBurst
	}
	if burst < 32*1024 {
		burst = 32 * 1024
	}
	return burst
}

// RecommendedMemoryLimit returns a soft Go heap limit (for debug.SetMemoryLimit)
// on Linux hosts with <= 2 GiB RAM so sustained speed tests never push a 1GB VPS
// into swap or OOM-kill a 256-512MB NAT box. Returns 0 on large hosts (>=2 GiB).
func RecommendedMemoryLimit() int64 {
	total := totalMemoryBytes()
	if total == 0 || total >= 2<<30 {
		return 0
	}
	// Reserve ~70% of host RAM for OS + kernel buffers + other daemons.
	limit := int64(total * 30 / 100)
	if limit < 64<<20 {
		limit = 64 << 20
	}
	if limit > 256<<20 {
		limit = 256 << 20
	}
	return limit
}
