package client

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/whypuss/why666/whynet/pkg/proto"
	"github.com/whypuss/why666/whynet/pkg/transport"
)

var clientCopyPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64*1024)
		return &b
	},
}

// DialTCPFunc optionally overrides how the client dials its outer TCP socket to the WhyNet server
// (e.g. Android VpnService.protect(fd), iOS NEPacketTunnelProvider, sing-box detour, or mihomo proxy chain).
type DialTCPFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// ListenUDPFunc optionally overrides how the client opens its outer UDP PacketConn to the WhyNet server
// (returning the raw PacketConn and resolved remote net.Addr).
type ListenUDPFunc func(ctx context.Context, addr string) (net.PacketConn, net.Addr, error)

// Client maintains a hybrid WhyTLS + WhyUDP session to a WhyNet server and exposes
// both direct Go net.Conn / net.PacketConn dialers and local SOCKS5 / HTTP proxies.
type Client struct {
	cfg    *proto.ClientConfig
	logger *log.Logger

	dialTCPFn   DialTCPFunc
	listenUDPFn ListenUDPFunc

	ctx    context.Context
	cancel context.CancelFunc

	session *transport.Session
	vision  *proto.VisionPool

	activeVision    atomic.Int32
	visionBytes     atomic.Uint64
	visionCoolUntil atomic.Int64
	bondStripe      atomic.Uint64

	socksLn net.Listener
	httpLn  net.Listener

	udpMu       sync.RWMutex
	udpAssocs   map[uint32]*clientUDPAssoc
	pktConns    map[uint32]*virtualPacketConn
	nextAssocID atomic.Uint32

	redialTLSCh chan struct{}
	redialUDPCh chan struct{}
	scalingTLS  atomic.Bool
}

type clientUDPAssoc struct {
	id         uint32
	conn       *net.UDPConn
	clientAddr *net.UDPAddr
	mu         sync.Mutex
}

// New creates a WhyNet hybrid client.
func New(cfg *proto.ClientConfig, logger *log.Logger) (*Client, error) {
	if logger == nil {
		logger = log.Default()
	}
	if cfg.Mode == "" {
		cfg.Mode = proto.ModeHybrid
	}
	sessID, err := proto.NewSessionID()
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	c := &Client{
		cfg:         cfg,
		logger:      logger,
		ctx:         ctx,
		cancel:      cancel,
		udpAssocs:   make(map[uint32]*clientUDPAssoc),
		pktConns:    make(map[uint32]*virtualPacketConn),
		redialTLSCh: make(chan struct{}, 1),
		redialUDPCh: make(chan struct{}, 1),
	}

	c.session = transport.NewSession(
		ctx,
		sessID,
		true,
		cfg.Mode,
		cfg.UpMbps,
		nil,
		c.handleServerUDP,
		c.onLaneEnded,
	)
	c.session.SetPadProfile(proto.NewWhyTLSPadProfile(cfg.Token, sessID))
	maxVisionIdle := 2
	if transport.LowMemory() {
		maxVisionIdle = 1
	}
	c.vision = proto.NewVisionPool(maxVisionIdle, c.dialRawWhyTLS)
	return c, nil
}

// SetDialTCP installs a custom underlying TCP socket dialer (e.g. VpnService.protect or proxy chain).
func (c *Client) SetDialTCP(fn DialTCPFunc) {
	c.dialTCPFn = fn
}

// SetListenUDP installs a custom underlying UDP PacketConn factory (e.g. VpnService.protect or proxy chain).
func (c *Client) SetListenUDP(fn ListenUDPFunc) {
	c.listenUDPFn = fn
}

// DialTCP opens a proxied TCP stream (implementing net.Conn) over WhyUDP Native Multi-Stream,
// WhyTLS-Vision 0-RTT direct splice, or WhyTLS 1-to-1 Pool depending on Mode.
func (c *Client) DialTCP(ctx context.Context, targetAddr string) (net.Conn, error) {
	return c.openTCPConn(ctx, targetAddr)
}

func (c *Client) openVisionTCP(ctx context.Context, targetAddr string, allowColdDial bool) (transport.ProxyConn, error) {
	var conn net.Conn
	if c.vision != nil {
		conn = c.vision.Acquire()
	}
	if conn == nil {
		if !allowColdDial {
			return nil, errors.New("whynet vision pool empty")
		}
		var err error
		conn, err = c.dialRawWhyTLS(ctx)
		if err != nil {
			return nil, err
		}
	}
	if c.vision != nil && !transport.LowMemory() && c.activeVision.Load() < 4 {
		c.vision.Prewarm(c.ctx, 1)
	}
	c.activeVision.Add(1)
	vc := proto.NewClientVisionConn(conn, nil, targetAddr, func(tx, rx uint64) {
		c.visionBytes.Add(tx + rx)
	})
	if sid, sidErr := proto.NewSessionID(); sidErr == nil {
		vc.SetPadProfile(proto.NewWhyTLSPadProfile(c.cfg.Token, sid))
	}
	vc.SetOnClose(func() {
		c.activeVision.Add(-1)
	})
	return vc, nil
}

func (c *Client) openTCPConn(ctx context.Context, targetAddr string) (transport.ProxyConn, error) {
	if c.cfg.Mode == proto.ModeRace {
		return c.session.OpenTCPConn(ctx, targetAddr)
	}

	tlsSt, udpSt := c.session.LaneSnapshot()
	// Strict WhyTLS mode or WhyUDP unavailable:
	// - Prefer the persistent, reusable multi-lane WhyTLS pool (1..4+ long-lived TLS 1.3
	//   connections with 1-to-1 stream isolation & WhyTLSPadProfile SplitFirst+ChaffProb)
	//   whenever tlsSt.Healthy is true. This eliminates per-stream TCP+TLS re-handshakes
	//   and small-NAT conntrack churn on lossy/high-RTT links!
	// - On ultra-low-RTT (<65ms) clean links with a warm Vision socket already pooled,
	//   use 0-RTT Vision direct splice for maximum near-edge throughput.
	if c.cfg.Mode == proto.ModeTLS || !udpSt.Healthy {
		tlsRTT := tlsSt.MinRTT
		if tlsRTT <= 0 {
			tlsRTT = tlsSt.RTT
		}
		if tlsSt.Healthy && !(tlsRTT > 0 && tlsRTT < 65*time.Millisecond && c.vision != nil && c.vision.Len() > 0) {
			c.MaybeScaleWhyTLSPool()
			if st, err := c.session.OpenTCPConn(ctx, targetAddr); err == nil {
				return st, nil
			}
		}
		if vc, err := c.openVisionTCP(ctx, targetAddr, true); err == nil {
			return vc, nil
		}
		c.MaybeScaleWhyTLSPool()
		return c.session.OpenTCPConn(ctx, targetAddr)
	}

	// ModeHybrid RTT-Aware Smart Engine (v4.1):
	//   - Low-RTT clean links (minRTT < 65ms, e.g. LAN/Macau/HK/SG/JP): Kernel TCP BBR +
	//     hardware TSO/GRO + 100% raw zero-framing WhyTLS-Vision beats user-space Go QUIC
	//     by +30~40% throughput and -4ms ping -> promote WhyTLS-Vision to Primary!
	//     (WhyUDP remains active for UDP datagrams & instant TCP-block failover.)
	//   - High-RTT cross-border links (minRTT >= 65ms, e.g. 140ms AWS Sydney): WhyUDP is
	//     Primary for 1-2 streams, bursting extra concurrent flows onto <=4 Vision TCP lanes.
	udpRTT := udpSt.MinRTT
	if udpRTT <= 0 {
		udpRTT = udpSt.RTT
	}
	if c.cfg.Mode == proto.ModeHybrid && udpSt.Healthy && udpRTT > 0 && udpRTT < 65*time.Millisecond {
		visionReady := c.vision != nil && c.vision.Len() > 0
		if visionReady {
			if vc, err := c.openVisionTCP(ctx, targetAddr, false); err == nil {
				return vc, nil
			}
		} else if c.activeVision.Load() > 0 && time.Now().UnixNano() >= c.visionCoolUntil.Load() {
			vctx, vcancel := context.WithTimeout(ctx, 1200*time.Millisecond)
			vc, err := c.openVisionTCP(vctx, targetAddr, true)
			vcancel()
			if err == nil {
				return vc, nil
			}
			if ctx.Err() == nil {
				c.visionCoolUntil.Store(time.Now().Add(30 * time.Second).UnixNano())
			}
		} else if c.vision != nil && time.Now().UnixNano() >= c.visionCoolUntil.Load() {
			c.vision.Prewarm(c.ctx, 2)
		}
	}

	// ModeBond (Opt-in concurrent WhyUDP + WhyTLS-Vision dual-plane bonding):
	if c.cfg.Mode == proto.ModeBond && tlsSt.Healthy {
		activeUDP := c.session.ActiveStreamCount()
		activeVis := int(c.activeVision.Load())
		if activeUDP >= 1 && activeVis < 6 {
			if c.vision != nil && c.vision.Len() > 0 && c.bondStripe.Add(1)%3 == 0 {
				if vc, err := c.openVisionTCP(ctx, targetAddr, false); err == nil {
					return vc, nil
				}
			} else if c.vision != nil && c.vision.Len() == 0 {
				c.vision.Prewarm(c.ctx, 2)
			}
		}
	}

	c.MaybeScaleWhyTLSPool()
	st, err := c.session.OpenTCPConn(ctx, targetAddr)
	if err == nil {
		return st, nil
	}
	// Instant 0-RTT WhyTLS-Vision failover if WhyUDP failed (not context cancel).
	if ctx.Err() == nil && c.cfg.Mode != proto.ModeTLS {
		if vc, verr := c.openVisionTCP(ctx, targetAddr, true); verr == nil {
			return vc, nil
		}
	}
	return nil, err
}

// ListenPacket creates an in-process full-cone UDP relay net.PacketConn over WhyNet
// (ready for direct integration into sing-box Outbound.ListenPacket or mihomo PacketConn).
func (c *Client) ListenPacket() net.PacketConn {
	assocID := c.nextAssocID.Add(1)
	pc := &virtualPacketConn{
		id:     assocID,
		client: c,
		rxCh:   make(chan udpRelayMsg, 128),
		done:   make(chan struct{}),
	}
	c.udpMu.Lock()
	c.pktConns[assocID] = pc
	c.udpMu.Unlock()
	return pc
}

// Session returns the underlying multi-path transport session (for stats & direct tests).
func (c *Client) Session() *transport.Session {
	return c.session
}

func (c *Client) onLaneEnded(kind transport.LaneKind) {
	if c.ctx.Err() != nil {
		return
	}
	if kind == transport.LaneTLS {
		// Only trigger redial if our primary WhyTLS pool dropped to 0 healthy lanes.
		if c.session.TLSLaneCount() == 0 {
			select {
			case c.redialTLSCh <- struct{}{}:
			default:
			}
		}
	} else {
		select {
		case c.redialUDPCh <- struct{}{}:
		default:
		}
	}
}

// MaybeScaleWhyTLSPool asynchronously grows the warm WhyTLS connection pool (up to 8 lanes)
// targeting 1-to-1 stream isolation (AnyTLS-style) ONLY when WhyTLS is actively carrying
// streams (e.g. tls mode, UDP unavailable, or RTT-inflation melt-breaker). When WhyUDP is
// serving all traffic in hybrid mode, WhyTLS strictly stays at 1 silent warm standby lane.
func (c *Client) MaybeScaleWhyTLSPool() {
	tlsCount := c.session.TLSLaneCount()
	if tlsCount == 0 || tlsCount >= transport.MaxTLSPoolSize {
		return
	}
	framedActive := c.session.FramedStreamCount()
	if framedActive == 0 || framedActive < tlsCount {
		return
	}
	if !c.scalingTLS.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer c.scalingTLS.Store(false)
		dialCtx, cancel := context.WithTimeout(c.ctx, 8*time.Second)
		defer cancel()
		_ = c.dialAndAttachTLS(dialCtx)
	}()
}

// Connect establishes the initial TLS and/or UDP lanes concurrently (Happy Eyeballs)
// and launches automatic background lane healing + active RTT probing.
func (c *Client) Connect(ctx context.Context) error {
	wantTLS := true
	wantUDP := c.cfg.Mode != proto.ModeTLS

	type dialRes struct {
		kind transport.LaneKind
		err  error
	}
	resCh := make(chan dialRes, 2)
	expected := 0

	if wantTLS {
		expected++
		go func() {
			// Derive from c.ctx (not ephemeral caller ctx) so early return never kills the standby dial!
			dctx, cancel := context.WithTimeout(c.ctx, 8*time.Second)
			defer cancel()
			err := c.dialAndAttachTLS(dctx)
			resCh <- dialRes{kind: transport.LaneTLS, err: err}
		}()
	}
	if wantUDP {
		expected++
		go func() {
			dctx, cancel := context.WithTimeout(c.ctx, 8*time.Second)
			defer cancel()
			err := c.dialAndAttachUDP(dctx)
			resCh <- dialRes{kind: transport.LaneUDP, err: err}
		}()
	}

	var tlsErr, udpErr error
	received := 0

	// Happy Eyeballs with 150ms WhyUDP preference:
	// - If WhyUDP finishes first, return IMMEDIATELY (WhyTLS finishes silently in background).
	// - If WhyTLS finishes first in hybrid/udp mode, wait up to 150ms for WhyUDP so initial
	//   speed-test flows land directly on WhyUDP instead of single-lane WhyTLS.
	var udpGrace <-chan time.Time
	var udpGraceTimer *time.Timer
	defer func() {
		if udpGraceTimer != nil {
			udpGraceTimer.Stop()
		}
	}()

	for received < expected {
		select {
		case r := <-resCh:
			received++
			if r.kind == transport.LaneTLS {
				tlsErr = r.err
			} else {
				udpErr = r.err
			}
			if r.err == nil {
				if r.kind == transport.LaneUDP || !wantUDP || received >= expected {
					goto connected
				}
				if udpGraceTimer == nil {
					udpGraceTimer = time.NewTimer(150 * time.Millisecond)
					udpGrace = udpGraceTimer.C
				}
			}
		case <-udpGrace:
			goto connected
		case <-ctx.Done():
			goto connected
		}
	}

connected:
	if !c.session.HasAnyHealthyLane() {
		return fmt.Errorf("failed to connect to tcp=%s udp=%s (tls=%v, udp=%v)", c.cfg.Server, c.cfg.EffectiveUDPServer(), tlsErr, udpErr)
	}

	// Let the slower lane finish connecting in the background; if it fails, trigger redial.
	if remaining := expected - received; remaining > 0 {
		go func(rem int) {
			for i := 0; i < rem; i++ {
				select {
				case <-c.ctx.Done():
					return
				case r := <-resCh:
					if r.err != nil {
						c.onLaneEnded(r.kind)
					}
				}
			}
		}(remaining)
	}

	c.session.StartProbing(3 * time.Second)
	if wantTLS {
		go c.redialLoop(transport.LaneTLS, c.redialTLSCh)
		if tlsErr != nil {
			c.onLaneEnded(transport.LaneTLS)
		}
	}
	if wantUDP {
		go c.redialLoop(transport.LaneUDP, c.redialUDPCh)
		if udpErr != nil {
			c.onLaneEnded(transport.LaneUDP)
		}
	}
	// Avoid burst-prewarming multiple silent TLS connections at Connect() (which creates
	// a sharp flow-burst fingerprint on ISP DPI and wastes small-NAT conntrack entries).
	// VisionPool warms lazily on first active TCP flow.

	tlsSt, udpSt := c.session.LaneSnapshot()
	c.logger.Printf("[whynet-client] connected to tcp=%s udp=%s (mode=%s, session=%s, TLS=%v, UDP/QUIC=%v)",
		c.cfg.Server, c.cfg.EffectiveUDPServer(), c.cfg.Mode, c.session.IDHex()[:12], tlsSt.Healthy, udpSt.Healthy)
	return nil
}

func (c *Client) redialLoop(kind transport.LaneKind, ch <-chan struct{}) {
	backoff := time.Second
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ch:
		}
		for {
			if c.ctx.Err() != nil {
				return
			}
			dialCtx, cancel := context.WithTimeout(c.ctx, 8*time.Second)
			var err error
			if kind == transport.LaneTLS {
				err = c.dialAndAttachTLS(dialCtx)
			} else {
				err = c.dialAndAttachUDP(dialCtx)
			}
			cancel()
			if err == nil {
				backoff = time.Second
				break
			}
			timer := time.NewTimer(backoff)
			select {
			case <-c.ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			backoff *= 2
			maxBackoff := 10 * time.Second
			if kind == transport.LaneUDP {
				// Back off up to 60s when UDP is blocked/throttled by ISP so we don't
				// continuously spam failed UDP probes on carrier-filtered ports.
				maxBackoff = 60 * time.Second
			}
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}
	}
}

type bufferedTLSConn struct {
	net.Conn
	br *bufio.Reader
}

func (b *bufferedTLSConn) Read(p []byte) (int, error) {
	return b.br.Read(p)
}

// dialRawWhyTLS opens a Ghost-Gate-authenticated Chrome uTLS 1.3 connection ready for
// 0-RTT WhyTLS-Vision (TypeVisionOpenTCP) with zero extra Hello round-trip.
func (c *Client) dialRawWhyTLS(ctx context.Context) (net.Conn, error) {
	var rawConn net.Conn
	var err error
	if c.dialTCPFn != nil {
		rawConn, err = c.dialTCPFn(ctx, "tcp", c.cfg.Server)
	} else {
		rawDialer := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 15 * time.Second}
		rawConn, err = rawDialer.DialContext(ctx, "tcp", c.cfg.Server)
	}
	if err != nil {
		return nil, err
	}
	conn, err := proto.DialWhyTLS(ctx, rawConn, c.cfg.SNI, c.cfg.Token, c.cfg.Insecure, c.cfg.PinSHA256)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return conn, nil
}

func (c *Client) dialAndAttachTLS(ctx context.Context) error {
	var rawConn net.Conn
	var err error
	if c.dialTCPFn != nil {
		rawConn, err = c.dialTCPFn(ctx, "tcp", c.cfg.Server)
	} else {
		rawDialer := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 15 * time.Second}
		rawConn, err = rawDialer.DialContext(ctx, "tcp", c.cfg.Server)
	}
	if err != nil {
		return err
	}
	// WhyTLS: Zero-SNI Chrome uTLS + hidden 32-byte anti-replay SessionID HMAC!
	conn, err := proto.DialWhyTLS(ctx, rawConn, c.cfg.SNI, c.cfg.Token, c.cfg.Insecure, c.cfg.PinSHA256)
	if err != nil {
		_ = rawConn.Close()
		return err
	}

	bucket := proto.CurrentAuthBucket(time.Now())
	digest := proto.AuthDigest(c.cfg.Token, c.session.ID, bucket)
	hello := proto.HelloPayload{
		SessionID:  c.session.ID,
		TimeBucket: bucket,
		AuthDigest: digest,
		Mode:       c.cfg.Mode,
		UpMbps:     c.cfg.UpMbps,
		DownMbps:   c.cfg.DownMbps,
	}
	// Zero-Extra-RTT Pipelined Binary Hello: write padded TypeHello and attach immediately
	// without burning a full HTTP/HelloAck round-trip!
	helloPad := 32 + proto.RandIntn(97)
	_ = conn.SetWriteDeadline(time.Now().Add(8 * time.Second))
	if err := proto.WriteFrame(conn, &proto.Frame{
		Version: proto.Version2,
		Type:    proto.TypeHello,
		Flags:   proto.FlagPadded,
		Payload: proto.WrapPaddedPayload(proto.EncodeHello(hello), helloPad),
	}); err != nil {
		_ = conn.Close()
		return err
	}
	_ = conn.SetWriteDeadline(time.Time{})

	br := bufio.NewReaderSize(conn, 128*1024)
	lane := transport.NewLane(transport.LaneTLS, &bufferedTLSConn{Conn: conn, br: br}, nil)
	c.session.AttachLane(lane)
	return nil
}

func (c *Client) dialAndAttachUDP(ctx context.Context) error {
	openUDP := func(dctx context.Context) (net.PacketConn, net.Addr, error) {
		if c.listenUDPFn != nil {
			return c.listenUDPFn(dctx, c.cfg.EffectiveUDPServer())
		}
		udpAddr, rerr := net.ResolveUDPAddr("udp", c.cfg.EffectiveUDPServer())
		if rerr != nil {
			return nil, nil, rerr
		}
		network := "udp4"
		if udpAddr.IP != nil && udpAddr.IP.To4() == nil {
			network = "udp6"
		}
		rawUDP, lerr := net.ListenUDP(network, nil)
		if lerr != nil {
			rawUDP, lerr = net.ListenUDP("udp", nil)
			if lerr != nil {
				return nil, nil, lerr
			}
		}
		_ = rawUDP.SetReadBuffer(transport.SockBufBytes())
		_ = rawUDP.SetWriteBuffer(transport.SockBufBytes())
		return rawUDP, udpAddr, nil
	}

	// Default: direct 0ms QUIC Initial (zero startup RTT penalty & zero 3-port probe fingerprint).
	// Opt-in multi-port ECMP racing via WHYNET_ECMP=3.
	numPaths := 1
	if strings.TrimSpace(os.Getenv("WHYNET_ECMP")) == "3" || strings.EqualFold(strings.TrimSpace(os.Getenv("WHYNET_ECMP")), "true") {
		numPaths = proto.DefaultECMPProbePaths
		if transport.LowMemory() {
			numPaths = 2
		}
	}
	basePC, stealthPC, raddr, ecmpRTT, err := proto.SelectBestECMPUDP(ctx, numPaths, c.cfg.Token, openUDP)
	if err != nil {
		return err
	}

	// Apply any cached safe outer wire ceiling (0ms blackhole bypass on reconnect).
	cachedSafeWire, hasCachedWire := proto.DefaultMTUPathCache.Lookup(raddr.String())
	if hasCachedWire && cachedSafeWire > 0 {
		proto.SetStealthMaxSafeWire(stealthPC, cachedSafeWire)
		proto.SendMTUHint(stealthPC, raddr, cachedSafeWire)
	}

	quicSNI := c.cfg.SNI
	if quicSNI == "" {
		quicSNI = "localhost"
	}
	tlsConf := proto.BuildClientTLSConfig(quicSNI, c.cfg.Insecure || c.cfg.SNI == "", c.cfg.PinSHA256, []string{"h3"})

	dialCtx := ctx
	var cancelFirst context.CancelFunc
	if !hasCachedWire {
		if dl, ok := ctx.Deadline(); !ok || time.Until(dl) >= 5*time.Second {
			dialCtx, cancelFirst = context.WithTimeout(ctx, 4*time.Second)
		}
	}
	dialT0 := time.Now()
	qconn, err := quic.Dial(dialCtx, stealthPC, raddr, tlsConf, transport.DefaultQUICConfig())
	if cancelFirst != nil {
		cancelFirst()
	}
	// Passive Size-Blackhole Self-Healing: if 1252B QUIC Initial timed out, quietly
	// probe stepped wire sizes and self-heal if the server responds on smaller sizes.
	if err != nil && ctx.Err() == nil && !hasCachedWire {
		probeRTT := ecmpRTT
		if probeRTT <= 0 {
			probeRTT = 150 * time.Millisecond
		}
		if safeWire, ok := proto.ProbeSafeWireSize(ctx, stealthPC, raddr, proto.DialBlackholeSizeSteps, probeRTT, true); ok && safeWire < proto.MaxStealthUDPPacketSize {
			proto.DefaultMTUPathCache.Store(raddr.String(), safeWire)
			proto.SetStealthMaxSafeWire(stealthPC, safeWire)
			proto.SendMTUHint(stealthPC, raddr, safeWire)
			dialT0 = time.Now()
			qconn, err = quic.Dial(ctx, stealthPC, raddr, tlsConf, transport.DefaultQUICConfig())
		}
	}
	if err != nil {
		_ = stealthPC.Close()
		return err
	}
	handshakeRTT := time.Since(dialT0)

	stream, err := qconn.OpenStreamSync(ctx)
	if err != nil {
		_ = qconn.CloseWithError(0, "")
		_ = stealthPC.Close()
		return err
	}

	bucket := proto.CurrentAuthBucket(time.Now())
	digest := proto.AuthDigest(c.cfg.Token, c.session.ID, bucket)
	hello := proto.HelloPayload{
		SessionID:  c.session.ID,
		TimeBucket: bucket,
		AuthDigest: digest,
		Mode:       c.cfg.Mode,
		UpMbps:     c.cfg.UpMbps,
		DownMbps:   c.cfg.DownMbps,
	}

	helloFlags := uint8(proto.FlagPadded)
	// Auto-enable adaptive Datagram + Packet FEC by default (0% overhead on clean <2% links;
	// automatically protects 2%+ lossy small-NAT routes). Set WHYNET_FEC=0 to disable.
	if os.Getenv("WHYNET_FEC") != "0" {
		helloFlags |= proto.FlagDatagramFEC | proto.FlagPacketFEC
	}
	helloPad := 32 + proto.RandIntn(97)
	_ = stream.SetWriteDeadline(time.Now().Add(8 * time.Second))
	if err := proto.WriteFrame(stream, &proto.Frame{
		Version: proto.Version2,
		Type:    proto.TypeHello,
		Flags:   helloFlags,
		Payload: proto.WrapPaddedPayload(proto.EncodeHello(hello), helloPad),
	}); err != nil {
		_ = qconn.CloseWithError(0, "")
		_ = stealthPC.Close()
		return err
	}
	_ = stream.SetWriteDeadline(time.Time{})

	// Pipelined 0-Extra-RTT WhyUDP: attach immediately after writing TypeHello on Stream 0!
	// TypeHelloAck is consumed asynchronously by Session.readLoop (saving 1 full RTT on connect).
	lane := transport.NewLane(transport.LaneUDP, stream, qconn)
	lane.RecordRTT(handshakeRTT)
	lane.SetPacketConn(stealthPC)
	_ = basePC // closed transitively by stealthPC.Close()
	lane.SetStealthPacketConn(stealthPC)
	transport.ApplyWhyUDPCongestionWithLoss(qconn, c.cfg.UpMbps, lane.SetLossRate)
	c.session.AttachLane(lane)
	return nil
}

// StartProxies starts configured local SOCKS5 and HTTP proxy listeners.
func (c *Client) StartProxies() error {
	if c.cfg.Socks5Addr != "" {
		ln, err := net.Listen("tcp", c.cfg.Socks5Addr)
		if err != nil {
			return fmt.Errorf("listen socks5 %s: %w", c.cfg.Socks5Addr, err)
		}
		c.socksLn = ln
		go c.acceptSocks5Loop()
		c.logger.Printf("[whynet-client] SOCKS5 (TCP+UDP) listening on %s", ln.Addr().String())
	}
	if c.cfg.HTTPAddr != "" {
		ln, err := net.Listen("tcp", c.cfg.HTTPAddr)
		if err != nil {
			return fmt.Errorf("listen http %s: %w", c.cfg.HTTPAddr, err)
		}
		c.httpLn = ln
		go c.acceptHTTPLoop()
		c.logger.Printf("[whynet-client] HTTP/HTTPS proxy listening on %s", ln.Addr().String())
	}
	return nil
}

func (c *Client) Socks5Addr() string {
	if c.socksLn != nil {
		return c.socksLn.Addr().String()
	}
	return ""
}

func (c *Client) HTTPAddr() string {
	if c.httpLn != nil {
		return c.httpLn.Addr().String()
	}
	return ""
}

func (c *Client) Close() error {
	c.cancel()
	if c.vision != nil {
		c.vision.CloseAll()
	}
	if c.socksLn != nil {
		_ = c.socksLn.Close()
	}
	if c.httpLn != nil {
		_ = c.httpLn.Close()
	}
	c.udpMu.Lock()
	for id, a := range c.udpAssocs {
		_ = a.conn.Close()
		delete(c.udpAssocs, id)
	}
	for id, pc := range c.pktConns {
		pc.closeInternal()
		delete(c.pktConns, id)
	}
	c.udpMu.Unlock()
	return c.session.Close()
}

// --- Local SOCKS5 Server (TCP CONNECT + UDP ASSOCIATE) ---

func (c *Client) acceptSocks5Loop() {
	for {
		conn, err := c.socksLn.Accept()
		if err != nil {
			if c.ctx.Err() != nil {
				return
			}
			continue
		}
		go c.handleSocks5(conn)
	}
}

func (c *Client) handleSocks5(conn net.Conn) {
	defer conn.Close()
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	// Reply: version 5, NO AUTH (0x00)
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	var req [4]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil || req[0] != 0x05 {
		return
	}
	cmd := req[1]
	atyp := req[3]

	targetAddr, err := readSocks5Addr(conn, atyp)
	if err != nil {
		return
	}

	switch cmd {
	case 0x01: // CONNECT (TCP)
		dialCtx, cancel := context.WithTimeout(c.ctx, 15*time.Second)
		st, err := c.openTCPConn(dialCtx, targetAddr)
		cancel()
		if err != nil {
			_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer st.Close()
		_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			bp := clientCopyPool.Get().(*[]byte)
			_, _ = io.CopyBuffer(st, conn, *bp)
			clientCopyPool.Put(bp)
			_ = st.CloseWrite()
		}()
		go func() {
			defer wg.Done()
			bp := clientCopyPool.Get().(*[]byte)
			_, _ = io.CopyBuffer(conn, st, *bp)
			clientCopyPool.Put(bp)
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}()
		wg.Wait()

	case 0x03: // UDP ASSOCIATE
		c.handleSocks5UDP(conn)

	default:
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	}
}

func (c *Client) handleSocks5UDP(tcpConn net.Conn) {
	host, _, _ := net.SplitHostPort(tcpConn.LocalAddr().String())
	if host == "" {
		host = "127.0.0.1"
	}
	udpLn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(host), Port: 0})
	if err != nil {
		_, _ = tcpConn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer udpLn.Close()

	assocID := c.nextAssocID.Add(1)
	assoc := &clientUDPAssoc{id: assocID, conn: udpLn}
	c.udpMu.Lock()
	c.udpAssocs[assocID] = assoc
	c.udpMu.Unlock()
	defer func() {
		c.udpMu.Lock()
		delete(c.udpAssocs, assocID)
		c.udpMu.Unlock()
	}()

	laddr := udpLn.LocalAddr().(*net.UDPAddr)
	ab, err := proto.EncodeAddr(laddr.String())
	if err != nil {
		return
	}
	reply := append([]byte{0x05, 0x00, 0x00}, ab...)
	if _, err := tcpConn.Write(reply); err != nil {
		return
	}

	// Read UDP packets from local client until TCP control connection closes.
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, raddr, rerr := udpLn.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			if n < 6 || buf[2] != 0 { // RSV(2) + FRAG(1) must be 0
				continue
			}
			dstAddr, consumed, perr := proto.DecodeAddr(buf[3:n])
			if perr != nil {
				continue
			}
			assoc.mu.Lock()
			assoc.clientAddr = raddr
			assoc.mu.Unlock()

			payload := buf[3+consumed : n]
			_ = c.session.SendUDP(c.ctx, assocID, dstAddr, payload)
		}
	}()

	// Hold open while TCP control stream stays alive.
	_, _ = io.Copy(io.Discard, tcpConn)
}

func (c *Client) handleServerUDP(assocID uint32, srcAddr string, payload []byte) {
	c.udpMu.RLock()
	vpc := c.pktConns[assocID]
	assoc := c.udpAssocs[assocID]
	c.udpMu.RUnlock()
	if vpc != nil {
		vpc.enqueue(srcAddr, payload)
		return
	}
	if assoc == nil {
		return
	}
	assoc.mu.Lock()
	caddr := assoc.clientAddr
	assoc.mu.Unlock()
	if caddr == nil {
		return
	}
	ab, err := proto.EncodeAddr(srcAddr)
	if err != nil {
		return
	}
	pkt := make([]byte, 3+len(ab)+len(payload))
	copy(pkt[3:3+len(ab)], ab)
	copy(pkt[3+len(ab):], payload)
	_, _ = assoc.conn.WriteToUDP(pkt, caddr)
}

func readSocks5Addr(r io.Reader, atyp byte) (string, error) {
	switch atyp {
	case 0x01:
		var buf [6]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return "", err
		}
		return net.JoinHostPort(net.IP(buf[:4]).String(), strconv.Itoa(int(binary.BigEndian.Uint16(buf[4:6])))), nil
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", err
		}
		buf := make([]byte, int(l[0])+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		domain := string(buf[:l[0]])
		port := binary.BigEndian.Uint16(buf[l[0]:])
		return net.JoinHostPort(domain, strconv.Itoa(int(port))), nil
	case 0x04:
		var buf [18]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return "", err
		}
		return net.JoinHostPort(net.IP(buf[:16]).String(), strconv.Itoa(int(binary.BigEndian.Uint16(buf[16:18])))), nil
	default:
		return "", fmt.Errorf("unsupported socks5 atyp 0x%02x", atyp)
	}
}

// --- Local HTTP/HTTPS CONNECT Proxy ---

func (c *Client) acceptHTTPLoop() {
	for {
		conn, err := c.httpLn.Accept()
		if err != nil {
			if c.ctx.Err() != nil {
				return
			}
			continue
		}
		go c.handleHTTP(conn)
	}
}

func (c *Client) handleHTTP(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}

	target := req.Host
	if !strings.Contains(target, ":") {
		if req.Method == http.MethodConnect {
			target += ":443"
		} else {
			target += ":80"
		}
	}

	dialCtx, cancel := context.WithTimeout(c.ctx, 15*time.Second)
	st, err := c.openTCPConn(dialCtx, target)
	cancel()
	if err != nil {
		_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	defer st.Close()

	if req.Method == http.MethodConnect {
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
	} else {
		req.Header.Del("Proxy-Connection")
		if err := req.Write(st); err != nil {
			return
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		bp := clientCopyPool.Get().(*[]byte)
		_, _ = io.CopyBuffer(st, br, *bp)
		clientCopyPool.Put(bp)
		_ = st.CloseWrite()
	}()
	go func() {
		defer wg.Done()
		bp := clientCopyPool.Get().(*[]byte)
		_, _ = io.CopyBuffer(conn, st, *bp)
		clientCopyPool.Put(bp)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

// --- In-Process Full-Cone UDP PacketConn (for sing-box / mihomo / core embedding) ---

type udpRelayMsg struct {
	addr string
	data []byte
}

type virtualPacketConn struct {
	id        uint32
	client    *Client
	rxCh      chan udpRelayMsg
	done      chan struct{}
	closeOnce sync.Once
	readDL    atomic.Int64
}

var _ net.PacketConn = (*virtualPacketConn)(nil)

func (v *virtualPacketConn) enqueue(addr string, data []byte) {
	cp := make([]byte, len(data))
	copy(cp, data)
	select {
	case v.rxCh <- udpRelayMsg{addr: addr, data: cp}:
	default:
	}
}

func (v *virtualPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	var timer *time.Timer
	var dlCh <-chan time.Time
	if dl := v.readDL.Load(); dl > 0 {
		wait := time.Until(time.Unix(0, dl))
		if wait <= 0 {
			return 0, nil, os.ErrDeadlineExceeded
		}
		timer = time.NewTimer(wait)
		defer timer.Stop()
		dlCh = timer.C
	}
	select {
	case m := <-v.rxCh:
		n := copy(p, m.data)
		ua, err := net.ResolveUDPAddr("udp", m.addr)
		if err != nil {
			return n, &net.UDPAddr{}, nil
		}
		return n, ua, nil
	case <-dlCh:
		return 0, nil, os.ErrDeadlineExceeded
	case <-v.done:
		return 0, nil, net.ErrClosed
	}
}

func (v *virtualPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if err := v.client.session.SendUDP(v.client.ctx, v.id, addr.String(), p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (v *virtualPacketConn) closeInternal() {
	v.closeOnce.Do(func() {
		close(v.done)
	})
}

func (v *virtualPacketConn) Close() error {
	v.closeInternal()
	v.client.udpMu.Lock()
	delete(v.client.pktConns, v.id)
	v.client.udpMu.Unlock()
	return nil
}

func (v *virtualPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}
}

func (v *virtualPacketConn) SetDeadline(t time.Time) error {
	return v.SetReadDeadline(t)
}

func (v *virtualPacketConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		v.readDL.Store(0)
	} else {
		v.readDL.Store(t.UnixNano())
	}
	return nil
}

func (v *virtualPacketConn) SetWriteDeadline(_ time.Time) error {
	return nil
}
