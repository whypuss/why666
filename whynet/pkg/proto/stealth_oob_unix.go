//go:build linux

package proto

import (
	"net"
	"os"
	"syscall"

	"golang.org/x/net/ipv4"
)

type oobUDPConn interface {
	net.PacketConn
	SyscallConn() (syscall.RawConn, error)
	SetReadBuffer(int) error
	SetWriteBuffer(int) error
	ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error)
	WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (n, oobn int, err error)
}

// oobStealthPacketConn wraps *net.UDPConn so quic-go keeps FULL kernel optimizations:
//   - recvmmsg batch reading (ReadBatch: up to 32 stealth UDP packets per syscall)
//   - Linux/Android kernel UDP_SEGMENT GSO (WriteMsgUDP: up to 45 stealth packets per syscall)
//   - ECN (IP_TOS / IPV6_TCLASS) & IP_PKTINFO preservation
type oobStealthPacketConn struct {
	*StealthPacketConn
	udp oobUDPConn
	bc  *ipv4.PacketConn
}

func wrapStealthOOB(s *StealthPacketConn, base net.PacketConn) net.PacketConn {
	if os.Getenv("WHYNET_OOB") == "1" {
		if u, ok := base.(oobUDPConn); ok {
			return &oobStealthPacketConn{
				StealthPacketConn: s,
				udp:               u,
				bc:                ipv4.NewPacketConn(u),
			}
		}
	}
	return s
}

func (o *oobStealthPacketConn) SyscallConn() (syscall.RawConn, error) {
	return o.udp.SyscallConn()
}

func (o *oobStealthPacketConn) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	for {
		n, err := o.bc.ReadBatch(ms, flags)
		if n == 0 || err != nil {
			return n, err
		}
		valid := 0
		for i := 0; i < n; i++ {
			if len(ms[i].Buffers) == 0 {
				continue
			}
			buf := ms[i].Buffers[0]
			if ms[i].N <= 0 || ms[i].N > len(buf) {
				continue
			}
			origLen, ok := o.decodePacketInPlace(buf[:ms[i].N])
			if !ok {
				// Unauthenticated / replayed UDP probe -> silent drop!
				continue
			}
			if o.handleControlPacket(buf[:origLen], ms[i].Addr) {
				continue
			}
			ms[i].N = origLen
			if valid != i {
				// Copy into ms[valid].Buffers[0] without swapping slice pointers so
				// quic-go's parallel c.buffers[idx] pool tracking stays 100% aligned!
				copy(ms[valid].Buffers[0][:origLen], buf[:origLen])
				copy(ms[valid].OOB[:ms[i].NN], ms[i].OOB[:ms[i].NN])
				ms[valid].N = origLen
				ms[valid].NN = ms[i].NN
				ms[valid].Flags = ms[i].Flags
				ms[valid].Addr = ms[i].Addr
			}
			valid++
		}
		if valid > 0 {
			return valid, nil
		}
		// All packets in this batch were invalid probes; read next batch.
	}
}

func (o *oobStealthPacketConn) ReadMsgUDP(b, oob []byte) (int, int, int, *net.UDPAddr, error) {
	for {
		n, oobn, flags, addr, err := o.udp.ReadMsgUDP(b, oob)
		if err != nil {
			return 0, 0, 0, addr, err
		}
		if origLen, ok := o.decodePacketInPlace(b[:n]); ok {
			if o.handleControlPacket(b[:origLen], addr) {
				continue
			}
			return origLen, oobn, flags, addr, nil
		}
	}
}

func (o *oobStealthPacketConn) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	if len(b) == 0 {
		return 0, 0, nil
	}
	var oobStack [128]byte
	gsoSize, newOOB := rewriteGSOSegment(oob, oobStack[:], StealthUDPHeaderSize)
	if gsoSize > 0 {
		// Kernel UDP_SEGMENT GSO burst: wrap each gsoSize 1-RTT segment with its own
		// 19B stealth header (no tail padding), producing uniform (gsoSize+19) segments
		// (and final tail <= gsoSize+19) sent in ONE single sendmsg syscall!
		segSize := int(gsoSize)
		numSegs := (len(b) + segSize - 1) / segSize
		totalNeed := len(b) + numSegs*StealthUDPHeaderSize
		var gsoPtr *[]byte
		var gsoBuf []byte
		if totalNeed <= 65536 {
			gsoPtr = gsoBufPool.Get().(*[]byte)
			gsoBuf = *gsoPtr
		} else {
			gsoBuf = make([]byte, totalNeed)
		}
		wOff := 0
		for off := 0; off < len(b); off += segSize {
			end := off + segSize
			if end > len(b) {
				end = len(b)
			}
			wOff += o.encodePacket(gsoBuf[wOff:], b[off:end], false)
		}
		_, oobn, err := o.udp.WriteMsgUDP(gsoBuf[:wOff], newOOB, addr)
		if gsoPtr != nil {
			gsoBufPool.Put(gsoPtr)
		}
		if err != nil {
			return 0, oobn, err
		}
		return len(b), oobn, nil
	}

	// Single packet OOB write (preserves ECN & IP_PKTINFO).
	need := StealthUDPHeaderSize + len(b) + 64
	var bufPtr *[]byte
	var dst []byte
	if need <= 2048 {
		bufPtr = udpBufPool.Get().(*[]byte)
		dst = *bufPtr
	} else {
		dst = make([]byte, need)
	}
	totalLen := o.encodePacket(dst, b, true)
	_, oobn, err := o.udp.WriteMsgUDP(dst[:totalLen], newOOB, addr)
	if bufPtr != nil {
		udpBufPool.Put(bufPtr)
	}
	if err != nil {
		return 0, oobn, err
	}
	return len(b), oobn, nil
}
