//go:build linux

package proto

import (
	"net"
	"os"
	"syscall"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

type batchReader interface {
	ReadBatch(ms []ipv4.Message, flags int) (int, error)
}

type oobUDPConn interface {
	net.PacketConn
	SyscallConn() (syscall.RawConn, error)
	SetReadBuffer(int) error
	SetWriteBuffer(int) error
	ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error)
	WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (n, oobn int, err error)
}

// oobStealthPacketConn wraps an unconnected *net.UDPConn so quic-go keeps FULL kernel optimizations:
//   - recvmmsg batch reading (ReadBatch: up to 32 stealth UDP packets per syscall, IPv4 & dual-stack IPv6)
//   - Linux kernel UDP_SEGMENT GSO (WriteMsgUDP: up to 45 stealth packets per single sendmsg syscall)
//   - Dual-stack safe: strips non-GSO IP_PKTINFO/IPV6_PKTINFO control messages so [::]:port never fails!
type oobStealthPacketConn struct {
	*StealthPacketConn
	udp oobUDPConn
	bc  batchReader
}

func wrapStealthOOB(s *StealthPacketConn, base net.PacketConn) net.PacketConn {
	env := os.Getenv("WHYNET_OOB")
	// Enabled by default on Linux servers (unconnected *net.UDPConn) unless WHYNET_OOB=0.
	// Clients remain opt-in (WHYNET_OOB=1) so connected UDP sockets never hit EISCONN.
	enable := (s.isServer && env != "0") || env == "1"
	if !enable {
		return s
	}
	u, ok := base.(oobUDPConn)
	if !ok {
		return s
	}
	var bc batchReader
	if la, ok := base.LocalAddr().(*net.UDPAddr); ok && la != nil && la.IP != nil && la.IP.To4() == nil {
		bc = ipv6.NewPacketConn(u)
	} else {
		bc = ipv4.NewPacketConn(u)
	}
	return &oobStealthPacketConn{
		StealthPacketConn: s,
		udp:               u,
		bc:                bc,
	}
}

func (o *oobStealthPacketConn) SyscallConn() (syscall.RawConn, error) {
	return o.udp.SyscallConn()
}

func (o *oobStealthPacketConn) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	// Drain any zero-delay FEC-recovered QUIC packets first.
	if o.recoveredCount.Load() > 0 {
		valid := 0
		for valid < len(ms) {
			rec, ok := o.popRecovered()
			if !ok {
				break
			}
			if len(ms[valid].Buffers) == 0 {
				continue
			}
			n := copy(ms[valid].Buffers[0], rec.data)
			ms[valid].N = n
			ms[valid].NN = 0
			ms[valid].Flags = 0
			ms[valid].Addr = rec.addr
			valid++
		}
		if valid > 0 {
			return valid, nil
		}
	}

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
			out, emit := o.processDecodedPacket(buf[:origLen], ms[i].Addr, 0)
			if !emit {
				continue
			}
			outLen := len(out)
			if valid != i {
				// Copy into ms[valid].Buffers[0] without swapping slice pointers so
				// quic-go's parallel c.buffers[idx] pool tracking stays 100% aligned!
				outLen = copy(ms[valid].Buffers[0], out)
				ms[valid].N = outLen
				ms[valid].NN = 0 // Strip PKTINFO OOB for dual-stack [::]:port safety
				ms[valid].Flags = ms[i].Flags
				ms[valid].Addr = ms[i].Addr
			} else {
				if outLen > 0 && &out[0] != &buf[0] {
					outLen = copy(buf, out)
				}
				ms[i].N = outLen
				ms[i].NN = 0 // Strip PKTINFO OOB for dual-stack [::]:port safety
			}
			valid++
		}
		if valid > 0 {
			return valid, nil
		}
		// All packets in this batch were invalid probes or control/parity frames; read next batch.
	}
}

func (o *oobStealthPacketConn) ReadMsgUDP(b, oob []byte) (int, int, int, *net.UDPAddr, error) {
	if rec, ok := o.popRecovered(); ok {
		ua, _ := rec.addr.(*net.UDPAddr)
		return copy(b, rec.data), 0, 0, ua, nil
	}
	for {
		n, _, flags, addr, err := o.udp.ReadMsgUDP(b, oob)
		if err != nil {
			return 0, 0, 0, addr, err
		}
		if origLen, ok := o.decodePacketInPlace(b[:n]); ok {
			out, emit := o.processDecodedPacket(b[:origLen], addr, 0)
			if !emit {
				continue
			}
			outLen := len(out)
			if outLen > 0 && &out[0] != &b[0] {
				outLen = copy(b, out)
			}
			return outLen, 0, flags, addr, nil
		}
	}
}

func (o *oobStealthPacketConn) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	if len(b) == 0 {
		return 0, 0, nil
	}
	var oobStack [128]byte
	gsoSize, newOOB := rewriteGSOSegment(oob, oobStack[:], StealthUDPHeaderSize)

	// When Extreme-Loss Packet FEC (>=10% loss) or sub-MTU blackhole fragmentation is active,
	// route segments through StealthPacketConn.WriteTo so FEC & fragmentation apply uniformly.
	// On clean & moderate links (<10% loss, 99.9% of time), full kernel GSO stays 100% untouched!
	if o.shouldBypassGSO(addr) {
		if gsoSize > 0 {
			segSize := int(gsoSize)
			for off := 0; off < len(b); off += segSize {
				end := off + segSize
				if end > len(b) {
					end = len(b)
				}
				if _, err := o.StealthPacketConn.WriteTo(b[off:end], addr); err != nil {
					return 0, 0, err
				}
			}
			return len(b), 0, nil
		}
		n, err := o.StealthPacketConn.WriteTo(b, addr)
		return n, 0, err
	}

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
