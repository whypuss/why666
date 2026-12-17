//go:build linux

package proto

import (
	"net"
	"os"
	"sync"
	"syscall"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

const stealthReadBatchSize = 32

type batchUDPConn interface {
	net.PacketConn
	SyscallConn() (syscall.RawConn, error)
}

// batchStealthPacketConn accelerates Linux StealthPacketConn reads with internal
// recvmmsg batching (up to 32 packets per syscall on BOTH IPv4 and dual-stack [::]:port)
// and configures DF (IP_PMTUDISC_DO / IPV6_PMTUDISC_DO) for RFC 8899 DPLPMTUD.
//
// Crucially, it intentionally does NOT implement syscall.Conn (SyscallConn) on its
// outer type: quic-go v0.66+ uses SyscallConn() to send raw unmasked packets straight
// via unix.SendmsgN, which would bypass StealthPacketConn encryption! By keeping
// recvmmsg internal to ReadFrom, we get 32x fewer recv syscalls AND 100% stealth integrity.
type batchStealthPacketConn struct {
	*StealthPacketConn
	bc *ipv4.PacketConn

	readMu  sync.Mutex
	msgs    []ipv4.Message
	bufs    [stealthReadBatchSize][MaxOuterUDPPacketSize + 64]byte
	readPos int
	readCnt int
}

func wrapStealthOOB(s *StealthPacketConn, base net.PacketConn) net.PacketConn {
	u, ok := base.(batchUDPConn)
	if !ok {
		return s
	}
	// Enable DF bit on Linux UDP sockets so DPLPMTUD probes (1252B -> 1432B) work accurately.
	if rawConn, err := u.SyscallConn(); err == nil {
		_ = rawConn.Control(func(fd uintptr) {
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DO)
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_DO)
		})
	}
	if os.Getenv("WHYNET_OOB") == "0" {
		return s
	}
	bc := ipv4.NewPacketConn(base)
	b := &batchStealthPacketConn{
		StealthPacketConn: s,
		bc:                bc,
		msgs:              make([]ipv4.Message, stealthReadBatchSize),
	}
	for i := 0; i < stealthReadBatchSize; i++ {
		b.msgs[i].Buffers = [][]byte{b.bufs[i][:]}
	}
	return b
}

func (b *batchStealthPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if rec, ok := b.popRecovered(); ok {
		return copy(p, rec.data), rec.addr, nil
	}

	b.readMu.Lock()
	defer b.readMu.Unlock()

	for {
		for b.readPos < b.readCnt {
			msg := &b.msgs[b.readPos]
			b.readPos++
			if msg.N <= 0 || msg.N > len(b.bufs[b.readPos-1]) {
				continue
			}
			raw := b.bufs[b.readPos-1][:msg.N]
			origLen, ok := b.decodePacketInPlace(raw)
			if !ok {
				// Unauthenticated / replayed UDP probe -> silent drop!
				continue
			}
			out, emit := b.processDecodedPacket(raw[:origLen], msg.Addr, 0)
			if !emit {
				continue
			}
			return copy(p, out), msg.Addr, nil
		}

		// Re-check FEC recovery queue before blocking in recvmmsg.
		if rec, ok := b.popRecovered(); ok {
			return copy(p, rec.data), rec.addr, nil
		}

		for i := 0; i < stealthReadBatchSize; i++ {
			b.msgs[i].Buffers[0] = b.bufs[i][:]
			b.msgs[i].N = 0
			b.msgs[i].NN = 0
			b.msgs[i].Flags = 0
			b.msgs[i].Addr = nil
		}
		n, err := b.bc.ReadBatch(b.msgs, 0)
		b.readPos = 0
		b.readCnt = n
		if n == 0 {
			if err != nil {
				return 0, nil, err
			}
			continue
		}
		// Loop to process the received batch (even if err != nil, deliver valid packets first).
	}
}
