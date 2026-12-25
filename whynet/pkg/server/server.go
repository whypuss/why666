package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/whypuss/why666/whynet/pkg/proto"
	"github.com/whypuss/why666/whynet/pkg/transport"
)

var relayCopyPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64*1024)
		return &b
	},
}

// Server runs WhyNet v2.1 (WhyTLS Ghost-TCP + WhyUDP) dual-plane listeners:
//   - WhyTLS (TCP): Zero-SNI Ghost Gate (32B ClientHello SessionID HMAC + anti-replay).
//     Unauthorized or replayed TCP probes NEVER receive a ServerHello or self-signed
//     certificate — they hit the Ghost Blackhole with zero third-party SNI dependency.
//     Authenticated clients use pipelined zero-extra-RTT binary handshakes, dynamic
//     per-session padding curves, and 1..4 parallel TLS connection pooling.
//   - WhyUDP (QUIC): Authenticated QUIC-1RTT StealthPacketConn wrapper. Unauthorized
//     or replayed UDP/QUIC probes are 100% silently dropped before reaching quic-go.
// TCPStreamHandler allows an embedding core (e.g. sing-box inbound or mihomo listener)
// to take over accepted inbound TCP streams and route them through its own rule engine.
type TCPStreamHandler func(ctx context.Context, stream net.Conn, targetAddr string)

// OutboundDialTCPFunc optionally overrides how the standalone server dials target TCP hosts.
type OutboundDialTCPFunc func(ctx context.Context, addr string) (net.Conn, error)

type Server struct {
	cfg     *proto.ServerConfig
	tlsCert tls.Certificate
	pinHex  string
	logger  *log.Logger

	streamHandler TCPStreamHandler
	dialTCPFn     OutboundDialTCPFunc

	ctx    context.Context
	cancel context.CancelFunc

	tcpLn     net.Listener
	tcpTLS    *tls.Config
	udpRawPC  net.PacketConn
	stealthPC net.PacketConn
	quicLn    *quic.Listener

	clock     *proto.ClockCalibrator
	tcpReplay *proto.ReplayCache
	ghostSem  chan struct{}

	sessMu   sync.Mutex
	sessions map[[proto.SessionIDSize]byte]*serverSession

	udpMu sync.Mutex
}

type serverSession struct {
	sess      *transport.Session
	udpMu     sync.Mutex
	udpConns  map[uint32]*net.UDPConn
	lastEmpty time.Time

	// addrCache avoids a per-datagram net.ResolveUDPAddr call (which can trigger
	// a DNS lookup for every single relayed packet) on the UDP hot path.
	addrMu    sync.RWMutex
	addrCache map[string]*net.UDPAddr
}

// resolveUDPAddr returns a cached *net.UDPAddr for targetAddr, resolving at most
// once per unique destination. Fast-paths literal ip:port without any allocation
// beyond the map lookup.
func (ss *serverSession) resolveUDPAddr(targetAddr string) *net.UDPAddr {
	ss.addrMu.RLock()
	if addr, ok := ss.addrCache[targetAddr]; ok {
		ss.addrMu.RUnlock()
		return addr
	}
	ss.addrMu.RUnlock()

	addr, err := net.ResolveUDPAddr("udp", targetAddr)
	if err != nil {
		return nil
	}

	ss.addrMu.Lock()
	if ss.addrCache == nil || len(ss.addrCache) > 4096 {
		ss.addrCache = make(map[string]*net.UDPAddr, 64)
	}
	ss.addrCache[targetAddr] = addr
	ss.addrMu.Unlock()
	return addr
}

func (ss *serverSession) closeAllUDP() {
	ss.udpMu.Lock()
	defer ss.udpMu.Unlock()
	for id, c := range ss.udpConns {
		_ = c.Close()
		delete(ss.udpConns, id)
	}
}

// New creates a WhyNet v2.1 (WhyTLS + WhyUDP) dual-plane server from cfg.
func New(cfg *proto.ServerConfig, logger *log.Logger) (*Server, error) {
	if logger == nil {
		logger = log.Default()
	}
	var cert tls.Certificate
	var pin string
	var err error
	if cfg.Cert != "" && cfg.Key != "" {
		cert, err = tls.LoadX509KeyPair(cfg.Cert, cfg.Key)
		if err != nil {
			return nil, fmt.Errorf("load tls cert/key: %w", err)
		}
		pin, _ = proto.CertPinSHA256File(cfg.Cert)
	} else {
		certHost := strings.TrimSpace(cfg.SNI)
		if certHost == "" {
			certHost = "localhost"
		}
		certPEM, keyPEM, p, genErr := proto.GenerateSelfSignedCert(certHost, 3650)
		if genErr != nil {
			return nil, fmt.Errorf("generate ephemeral cert: %w", genErr)
		}
		cert, err = tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, err
		}
		pin = p
	}

	ctx, cancel := context.WithCancel(context.Background())
	return &Server{
		cfg:       cfg,
		tlsCert:   cert,
		pinHex:    pin,
		logger:    logger,
		ctx:       ctx,
		cancel:    cancel,
		clock:     proto.NewClockCalibrator(),
		tcpReplay: proto.NewReplayCache(10*time.Minute, 65536),
		ghostSem:  make(chan struct{}, 128),
		sessions:  make(map[[proto.SessionIDSize]byte]*serverSession),
	}, nil
}

// SetTCPStreamHandler installs a custom handler for decoded inbound TCP streams
// (useful when embedding WhyNet as an inbound inside sing-box, mihomo, or Xray).
// The handler receives an already-acknowledged net.Conn and is responsible for closing it.
func (s *Server) SetTCPStreamHandler(fn TCPStreamHandler) {
	s.streamHandler = fn
}

// SetDialTCP overrides how the server dials outbound TCP destinations when using the default relay handler.
func (s *Server) SetDialTCP(fn OutboundDialTCPFunc) {
	s.dialTCPFn = fn
}

// PinSHA256 returns the lowercase hex SHA-256 certificate pin of this server.
func (s *Server) PinSHA256() string {
	return s.pinHex
}

// Addr returns the bound TCP/UDP listening address once Start has been called.
func (s *Server) Addr() string {
	if s.tcpLn != nil {
		return s.tcpLn.Addr().String()
	}
	if s.quicLn != nil {
		return s.quicLn.Addr().String()
	}
	return s.cfg.Listen
}

// TCPAddr returns the bound WhyTLS (TCP) listening address, or empty if disabled/unavailable.
func (s *Server) TCPAddr() string {
	if s.tcpLn != nil {
		return s.tcpLn.Addr().String()
	}
	return ""
}

// UDPAddr returns the bound WhyUDP (QUIC) listening address, or empty if disabled/unavailable.
func (s *Server) UDPAddr() string {
	if s.quicLn != nil {
		return s.quicLn.Addr().String()
	}
	return ""
}

// Start binds WhyTLS (Ghost Gate -> TLS 1.3) and WhyUDP (StealthPacketConn -> QUIC)
// sockets and begins serving. Degrades gracefully if either transport fails to bind.
func (s *Server) Start() error {
	listenAddr := s.cfg.Listen
	quicAddr := s.cfg.EffectiveUDPListen()
	var tcpErr, udpErr error

	// Non-blocking virtual UTC clock calibration (for unprivileged LXC/NAT VPS containers).
	go func() {
		syncCtx, cancel := context.WithTimeout(s.ctx, 5*time.Second)
		defer cancel()
		if off, ok := s.clock.Sync(syncCtx); ok && off != 0 {
			s.logger.Printf("[whynet-server] calibrated virtual UTC clock offset=%v", off.Round(time.Second))
		}
	}()

	if s.cfg.TLSEnabled() {
		s.tcpTLS = &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{s.tlsCert},
			NextProtos:   []string{"h2", "http/1.1"},
		}
		ln, err := net.Listen("tcp", listenAddr)
		if err != nil {
			tcpErr = fmt.Errorf("listen tcp %s: %w", listenAddr, err)
			if !s.cfg.UDPEnabled() {
				return tcpErr
			}
			s.logger.Printf("[whynet-server] WARN: WhyTLS listener on %s unavailable (%v); trying WhyUDP", listenAddr, err)
		} else {
			s.tcpLn = ln
			if s.cfg.UDPListen == "" {
				if host, port, splitErr := net.SplitHostPort(listenAddr); splitErr == nil && (port == "0" || port == "") {
					_, boundPort, _ := net.SplitHostPort(ln.Addr().String())
					quicAddr = net.JoinHostPort(host, boundPort)
				}
			}
		}
	}

	if s.cfg.UDPEnabled() {
		qTLS := &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{s.tlsCert},
			NextProtos:   []string{"h3"},
		}
		rawPC, err := net.ListenPacket("udp", quicAddr)
		if err != nil {
			if host, port, splitErr := net.SplitHostPort(quicAddr); splitErr == nil && (host == "" || host == "::") {
				rawPC, err = net.ListenPacket("udp4", "0.0.0.0:"+port)
			}
		}
		if err == nil {
			if uc, ok := rawPC.(*net.UDPConn); ok {
				_ = uc.SetReadBuffer(transport.SockBufBytes())
				_ = uc.SetWriteBuffer(transport.SockBufBytes())
			}
			stealthPC := proto.NewStealthPacketConn(rawPC, s.cfg.Token, true)
			qln, qerr := quic.Listen(stealthPC, qTLS, transport.DefaultQUICConfig())
			if qerr != nil {
				_ = rawPC.Close()
				err = qerr
			} else {
				s.udpRawPC = rawPC
				s.stealthPC = stealthPC
				s.quicLn = qln
			}
		}
		if err != nil {
			udpErr = fmt.Errorf("listen quic %s: %w", quicAddr, err)
			if s.tcpLn == nil {
				return fmt.Errorf("both WhyTLS and WhyUDP listeners failed (tcp=%v, udp=%v)", tcpErr, udpErr)
			}
			s.logger.Printf("[whynet-server] WARN: WhyUDP listener on %s unavailable (%v); running in WhyTLS mode", quicAddr, err)
		}
	}

	if s.tcpLn == nil && s.quicLn == nil {
		return fmt.Errorf("no transport listener started (tcp=%v, udp=%v)", tcpErr, udpErr)
	}

	if s.tcpLn != nil {
		go s.acceptRawTCPLoop()
	}
	if s.quicLn != nil {
		go s.acceptQUICLoop()
	}
	go s.reapSessionsLoop()

	s.logger.Printf("[whynet-server] WhyNet v2.1 (WhyTLS Ghost-TCP + WhyUDP) listening TCP=%q (enabled=%v) UDP=%q (enabled=%v) default_mode=%s",
		s.TCPAddr(), s.tcpLn != nil, s.UDPAddr(), s.quicLn != nil, s.cfg.Mode)
	return nil
}

// Close gracefully shuts down listeners and active sessions.
func (s *Server) Close() error {
	s.cancel()
	if s.tcpLn != nil {
		_ = s.tcpLn.Close()
	}
	if s.quicLn != nil {
		_ = s.quicLn.Close()
	}
	if s.stealthPC != nil {
		_ = s.stealthPC.Close()
	} else if s.udpRawPC != nil {
		_ = s.udpRawPC.Close()
	}
	s.sessMu.Lock()
	for id, ss := range s.sessions {
		ss.closeAllUDP()
		_ = ss.sess.Close()
		delete(s.sessions, id)
	}
	s.sessMu.Unlock()
	return nil
}

func (s *Server) optionalMasqueradeTarget() string {
	m := strings.TrimSpace(s.cfg.Masquerade)
	if m == "" || strings.EqualFold(m, "decoy") || strings.EqualFold(m, "blackhole") {
		return ""
	}
	if strings.Contains(m, "://") {
		if u, err := url.Parse(m); err == nil && u.Host != "" {
			if _, _, err := net.SplitHostPort(u.Host); err == nil {
				return u.Host
			}
			if u.Scheme == "http" {
				return net.JoinHostPort(u.Host, "80")
			}
			return net.JoinHostPort(u.Host, "443")
		}
		return ""
	}
	if _, _, err := net.SplitHostPort(m); err == nil {
		return m
	}
	return net.JoinHostPort(m, "443")
}

func (s *Server) getOrCreateSession(id [proto.SessionIDSize]byte, mode proto.Mode, downMbps uint32) *serverSession {
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	if ss, ok := s.sessions[id]; ok {
		ss.lastEmpty = time.Time{}
		return ss
	}
	if mode == "" {
		mode = s.cfg.Mode
	}
	pace := s.cfg.UpMbps
	if downMbps > 0 && (pace == 0 || downMbps < pace) {
		pace = downMbps
	}

	ss := &serverSession{
		udpConns:  make(map[uint32]*net.UDPConn),
		addrCache: make(map[string]*net.UDPAddr, 64),
	}
	ss.sess = transport.NewSession(
		s.ctx,
		id,
		false,
		mode,
		pace,
		func(st *transport.Stream, targetAddr string) {
			s.handleOpenTCP(ss, st, targetAddr)
		},
		func(assocID uint32, addr string, payload []byte) {
			s.handleUDPData(ss, assocID, addr, payload)
		},
		func(kind transport.LaneKind) {
			s.sessMu.Lock()
			if !ss.sess.HasAnyHealthyLane() {
				ss.lastEmpty = time.Now()
			}
			s.sessMu.Unlock()
			if s.stealthPC != nil {
				proto.ReapStealthPeers(s.stealthPC, 2*time.Minute)
			}
		},
	)
	ss.sess.SetPadProfile(proto.NewWhyTLSPadProfile(s.cfg.Token, id))
	s.sessions[id] = ss
	return ss
}

func (s *Server) reapSessionsLoop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			now := time.Now()
			s.sessMu.Lock()
			for id, ss := range s.sessions {
				if !ss.sess.HasAnyHealthyLane() && !ss.lastEmpty.IsZero() && now.Sub(ss.lastEmpty) > 45*time.Second {
					ss.closeAllUDP()
					_ = ss.sess.Close()
					delete(s.sessions, id)
				}
			}
			s.sessMu.Unlock()
			if s.stealthPC != nil {
				proto.ReapStealthPeers(s.stealthPC, 2*time.Minute)
			}
		}
	}
}

// prefixConn replays pre-read ClientHello bytes to tls.Server without allocating extra sockets.
type prefixConn struct {
	net.Conn
	prefix []byte
}

func (p *prefixConn) Read(b []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(b, p.prefix)
		p.prefix = p.prefix[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (bc *bufferedConn) Read(p []byte) (int, error) {
	return bc.br.Read(p)
}

func (s *Server) acceptRawTCPLoop() {
	for {
		conn, err := s.tcpLn.Accept()
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			continue
		}
		go s.handleRawTCPConn(conn)
	}
}

func (s *Server) handleRawTCPConn(rawConn net.Conn) {
	_ = rawConn.SetReadDeadline(time.Now().Add(6 * time.Second))
	clientHelloRaw, sid, hasSID, err := proto.ReadTLSClientHelloRecord(rawConn)
	_ = rawConn.SetReadDeadline(time.Time{})
	if err != nil {
		_ = rawConn.Close()
		return
	}

	// WhyTLS Ghost Gate:
	// Only clients presenting a fresh, HMAC-verified 32-byte ClientHello SessionID
	// ever reach our TLS 1.3 server. Unauthorized/replayed probes NEVER receive a
	// ServerHello or self-signed cert — zero third-party SNI / REALITY dependency!
	if !hasSID || !proto.VerifyStealthSessionID(s.cfg.Token, sid, s.clock.Now(), s.clock.IsCalibrated(), s.tcpReplay) {
		m := strings.TrimSpace(s.cfg.Masquerade)
		if strings.EqualFold(m, "blackhole") || os.Getenv("WHYNET_GHOST_BLACKHOLE") == "1" {
			s.ghostBlackhole(rawConn)
			return
		}
		if target := s.optionalMasqueradeTarget(); target != "" {
			s.spliceToMasquerade(rawConn, clientHelloRaw, target)
			return
		}
		// Default Zero-Domain Decoy TLS Fallback: completes the exact same TLS 1.3
		// handshake as authenticated clients and responds with a standard nginx 404 /
		// HTTP/2 GOAWAY, eliminating active-probing behavioral discrepancy on bare-IP nodes.
		s.serveDecoyTLS(rawConn, clientHelloRaw)
		return
	}

	tlsConn := tls.Server(&prefixConn{Conn: rawConn, prefix: clientHelloRaw}, s.tcpTLS)
	hsCtx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
	err = tlsConn.HandshakeContext(hsCtx)
	cancel()
	if err != nil {
		_ = tlsConn.Close()
		return
	}

	s.handleWhyTLS(tlsConn)
}

// serveDecoyTLS completes the exact same TLS 1.3 handshake as authenticated clients
// and serves a minimal standard HTTP/1.1 404 or HTTP/2 SETTINGS+GOAWAY response.
// This preserves Zero-Domain / Bare-IP simplicity while eliminating the behavioral
// distinguisher where real clients receive ServerHello and active probers hit dead silence.
func (s *Server) serveDecoyTLS(rawConn net.Conn, clientHelloRaw []byte) {
	defer rawConn.Close()
	select {
	case s.ghostSem <- struct{}{}:
		defer func() { <-s.ghostSem }()
	default:
		return
	}
	// Non-TLS probes (e.g. raw HTTP/banner scan): close cleanly after brief drain.
	if len(clientHelloRaw) < 6 || clientHelloRaw[0] != 0x16 || clientHelloRaw[5] != 0x01 {
		_ = rawConn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_, _ = rawConn.Write([]byte("HTTP/1.1 400 Bad Request\r\nServer: nginx\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		return
	}
	tlsConn := tls.Server(&prefixConn{Conn: rawConn, prefix: clientHelloRaw}, s.tcpTLS)
	hsCtx, cancel := context.WithTimeout(s.ctx, 6*time.Second)
	err := tlsConn.HandshakeContext(hsCtx)
	cancel()
	if err != nil {
		return
	}
	defer tlsConn.Close()

	_ = tlsConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var buf [1024]byte
	n, err := tlsConn.Read(buf[:])
	if err != nil || n == 0 {
		return
	}
	_ = tlsConn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	req := string(buf[:n])
	if strings.HasPrefix(req, "PRI * HTTP/2.0\r\n") {
		// Minimal valid HTTP/2 empty SETTINGS frame (9B) + GOAWAY(NO_ERROR) frame (17B).
		h2Resp := []byte{
			0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x08, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		}
		_, _ = tlsConn.Write(h2Resp)
		return
	}
	if strings.HasPrefix(req, "GET ") || strings.HasPrefix(req, "HEAD ") || strings.HasPrefix(req, "POST ") ||
		strings.HasPrefix(req, "PUT ") || strings.HasPrefix(req, "OPTIONS ") {
		body := "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
		resp := fmt.Sprintf("HTTP/1.1 404 Not Found\r\nServer: nginx\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(body))
		if !strings.HasPrefix(req, "HEAD ") {
			resp += body
		}
		_, _ = tlsConn.Write([]byte(resp))
	}
}

// ghostBlackhole silently holds and drains an unauthorized probe for a randomized
// duration without writing a single byte (no ServerHello, no cert, no error oracle),
// bounded by ghostSem so flood scanners cannot exhaust file descriptors.
func (s *Server) ghostBlackhole(conn net.Conn) {
	defer conn.Close()
	select {
	case s.ghostSem <- struct{}{}:
		defer func() { <-s.ghostSem }()
	default:
		// Under flood, drop immediately with zero bytes written.
		return
	}

	hold := time.Duration(1500+proto.RandIntn(4000)) * time.Millisecond
	deadline := time.Now().Add(hold)
	_ = conn.SetReadDeadline(deadline)
	var sink [1024]byte
	var drained int
	for drained < 4096 {
		if s.ctx.Err() != nil {
			return
		}
		n, err := conn.Read(sink[:])
		drained += n
		if err != nil {
			return
		}
	}
}

func (s *Server) spliceToMasquerade(clientConn net.Conn, initialBytes []byte, target string) {
	defer clientConn.Close()
	upstream, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		return
	}
	defer upstream.Close()

	if len(initialBytes) > 0 {
		_ = upstream.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := upstream.Write(initialBytes); err != nil {
			return
		}
		_ = upstream.SetWriteDeadline(time.Time{})
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, clientConn)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, upstream)
		if tc, ok := clientConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

// handleWhyTLS handles an authenticated WhyTLS TLS 1.3 connection:
//   - TypeVisionOpenTCP (v3.2+): 0-RTT direct 1-to-1 WhyTLS-Vision stream (6 shaped
//     handshake writes -> 100% raw zero-framing 64 KiB io.CopyBuffer direct splice!).
//   - TypeHello (legacy/mux): pipelined binary Hello attaching to the parallel WhyTLS pool.
func (s *Server) handleWhyTLS(conn net.Conn) {
	br := bufio.NewReaderSize(conn, 128*1024)
	// Client already passed the Ghost Gate (32B anti-replay SessionID HMAC), so
	// allow up to 75s for pre-warmed idle WhyTLS-Vision connections awaiting first stream.
	_ = conn.SetReadDeadline(time.Now().Add(75 * time.Second))
	f, err := proto.ReadFrame(br)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		_ = conn.Close()
		return
	}

	if f.Type == proto.TypeVisionOpenTCP {
		s.handleVisionTCP(conn, br, f.Payload)
		return
	}
	if f.Type != proto.TypeHello {
		_ = conn.Close()
		return
	}

	hello, err := proto.DecodeHello(f.Payload)
	if err != nil {
		_ = conn.Close()
		return
	}

	if !s.verifyHello(hello, s.clock.Now()) {
		s.logger.Printf("[whynet-server] WARN: WhyTLS inner auth failed from %s", conn.RemoteAddr())
		_ = conn.Close()
		return
	}

	ackPad := 32 + proto.RandIntn(97)
	ack := &proto.Frame{
		Version: proto.Version2,
		Type:    proto.TypeHelloAck,
		Flags:   proto.FlagPadded,
		Payload: proto.WrapPaddedPayload([]byte{0}, ackPad),
	}
	if err := proto.WriteFrame(conn, ack); err != nil {
		_ = conn.Close()
		return
	}

	ss := s.getOrCreateSession(hello.SessionID, hello.Mode, hello.DownMbps)
	lane := transport.NewLane(transport.LaneTLS, &bufferedConn{Conn: conn, br: br}, nil)
	ss.sess.AttachLane(lane)
}

// handleVisionTCP relays a 0-RTT 1-to-1 WhyTLS-Vision stream (6 shaped handshake chunks
// followed by 100% raw zero-framing 64 KiB io.CopyBuffer direct splice over TLS 1.3).
func (s *Server) handleVisionTCP(conn net.Conn, br *bufio.Reader, addrPayload []byte) {
	defer conn.Close()

	targetAddr, _, err := proto.DecodeAddr(addrPayload)
	if err != nil {
		return
	}
	vc := proto.NewServerVisionConn(conn, br)
	if sid, sidErr := proto.NewSessionID(); sidErr == nil {
		vc.SetPadProfile(proto.NewWhyTLSPadProfile(s.cfg.Token, sid))
	}

	if s.streamHandler != nil {
		s.streamHandler(s.ctx, vc, targetAddr)
		return
	}

	var remote net.Conn
	if s.dialTCPFn != nil {
		dctx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
		remote, err = s.dialTCPFn(dctx, targetAddr)
		cancel()
	} else {
		remote, err = net.DialTimeout("tcp", targetAddr, 10*time.Second)
	}
	if err != nil {
		return
	}
	defer remote.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		bp := relayCopyPool.Get().(*[]byte)
		_, _ = io.CopyBuffer(remote, vc, *bp)
		relayCopyPool.Put(bp)
		if tc, ok := remote.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		// Bound reverse drain to 30s so half-close never leaks zombie goroutines/sockets
		// without prematurely killing slow HTTP/API/streaming responses after client CloseWrite.
		_ = remote.SetReadDeadline(time.Now().Add(30 * time.Second))
	}()
	go func() {
		defer wg.Done()
		bp := relayCopyPool.Get().(*[]byte)
		_, _ = io.CopyBuffer(vc, remote, *bp)
		relayCopyPool.Put(bp)
		_ = vc.CloseWrite()
		// Bound reverse drain to 30s so client->server goroutine always exits cleanly
		// without truncating slow peer half-close streams.
		_ = vc.SetReadDeadline(time.Now().Add(30 * time.Second))
	}()
	wg.Wait()
}

func (s *Server) verifyHello(hello proto.HelloPayload, now time.Time) bool {
	expectedBucketDigest := proto.AuthDigest(s.cfg.Token, hello.SessionID, hello.TimeBucket)
	curBucket := proto.CurrentAuthBucket(now)
	skew := hello.TimeBucket - curBucket
	if skew < 0 {
		skew = -skew
	}
	maxSkew := int64(proto.AuthMaxSkewBuckets)
	if s.clock.IsCalibrated() {
		maxSkew = 8
	}
	if skew <= maxSkew && expectedBucketDigest == hello.AuthDigest {
		return true
	}
	return proto.VerifyAuthDigest(s.cfg.Token, hello.SessionID, hello.AuthDigest[:], now)
}

func (s *Server) acceptQUICLoop() {
	for {
		qconn, err := s.quicLn.Accept(s.ctx)
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			continue
		}
		go s.handleQUICConn(qconn)
	}
}

func (s *Server) handleQUICConn(qconn *quic.Conn) {
	// Pipelined 0-Extra-RTT WhyUDP support:
	// Client writes TypeHello on Stream 0 and may immediately open proxy streams (Stream 4, 8, ...)
	// in the same flight. Accept streams in a short loop until Stream 0 arrives so UDP reordering
	// never breaks auth, while strictly gating all pending proxy streams until verifyHello passes!
	const maxEarlyPendingStreams = 16
	var ctrlStream *quic.Stream
	var pendingStreams []*quic.Stream

	acceptCtx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
	for ctrlStream == nil {
		st, err := qconn.AcceptStream(acceptCtx)
		if err != nil {
			cancel()
			_ = qconn.CloseWithError(0, "")
			return
		}
		if st.StreamID() == 0 {
			ctrlStream = st
			break
		}
		if len(pendingStreams) < maxEarlyPendingStreams {
			pendingStreams = append(pendingStreams, st)
		} else {
			st.CancelRead(0)
			_ = st.Close()
		}
	}
	cancel()

	_ = ctrlStream.SetReadDeadline(time.Now().Add(10 * time.Second))
	f, err := proto.ReadFrame(ctrlStream)
	_ = ctrlStream.SetReadDeadline(time.Time{})
	if err != nil || f.Type != proto.TypeHello {
		_ = qconn.CloseWithError(0, "")
		return
	}

	hello, err := proto.DecodeHello(f.Payload)
	if err != nil {
		_ = qconn.CloseWithError(0, "")
		return
	}
	if !s.verifyHello(hello, s.clock.Now()) {
		s.logger.Printf("[whynet-server] WARN: WhyUDP inner auth failed from %s", qconn.RemoteAddr())
		_ = qconn.CloseWithError(0, "")
		return
	}

	clientFEC := (f.Flags & proto.FlagDatagramFEC) != 0
	clientPktFEC := (f.Flags & proto.FlagPacketFEC) != 0
	ackFlags := proto.FlagPadded
	if clientFEC {
		ackFlags |= proto.FlagDatagramFEC
	}
	if clientPktFEC {
		ackFlags |= proto.FlagPacketFEC
	}
	ackPad := 32 + proto.RandIntn(97)
	ack := &proto.Frame{
		Version: proto.Version2,
		Type:    proto.TypeHelloAck,
		Flags:   ackFlags,
		Payload: proto.WrapPaddedPayload([]byte{0}, ackPad),
	}
	if err := proto.WriteFrame(ctrlStream, ack); err != nil {
		_ = qconn.CloseWithError(0, "")
		return
	}

	paceMbps := s.cfg.UpMbps
	if hello.DownMbps > 0 && (paceMbps == 0 || hello.DownMbps < paceMbps) {
		paceMbps = hello.DownMbps
	}

	ss := s.getOrCreateSession(hello.SessionID, hello.Mode, hello.DownMbps)
	lane := transport.NewLane(transport.LaneUDP, ctrlStream, qconn)
	if clientFEC {
		lane.EnableDatagramFEC(true)
	}
	peerAddr := qconn.RemoteAddr()
	if clientPktFEC && s.stealthPC != nil {
		proto.SetStealthPeerPacketFEC(s.stealthPC, peerAddr, true)
	}
	transport.ApplyWhyUDPCongestionWithLoss(qconn, paceMbps, func(loss float64) {
		lane.SetLossRate(loss)
		if s.stealthPC != nil {
			proto.SetStealthPeerLossRate(s.stealthPC, peerAddr, loss)
		}
	})
	ss.sess.AttachLane(lane)

	for _, pst := range pendingStreams {
		go s.handleNativeQUICStream(pst, lane)
	}
	go s.acceptNativeQUICStreams(qconn, lane)
}

func (s *Server) acceptNativeQUICStreams(qconn *quic.Conn, lane *transport.Lane) {
	defer func() {
		if s.stealthPC != nil {
			proto.RemoveStealthPeer(s.stealthPC, qconn.RemoteAddr())
		}
	}()
	for {
		stream, err := qconn.AcceptStream(s.ctx)
		if err != nil {
			return
		}
		go s.handleNativeQUICStream(stream, lane)
	}
}

func (s *Server) handleNativeQUICStream(stream *quic.Stream, lane *transport.Lane) {
	defer func() {
		stream.CancelRead(0)
		_ = stream.Close()
	}()

	_ = stream.SetReadDeadline(time.Now().Add(10 * time.Second))
	targetAddr, err := proto.ReadNativeOpenTCP(stream)
	_ = stream.SetReadDeadline(time.Time{})
	if err != nil {
		return
	}

	if s.streamHandler != nil {
		ackPad := 32 + proto.RandIntn(65)
		if err := proto.WriteNativeOpenAck(stream, nil, ackPad); err != nil {
			return
		}
		s.streamHandler(s.ctx, &serverNativeConn{stream: stream, lane: lane}, targetAddr)
		return
	}

	var remote net.Conn
	if s.dialTCPFn != nil {
		dctx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
		remote, err = s.dialTCPFn(dctx, targetAddr)
		cancel()
	} else {
		remote, err = net.DialTimeout("tcp", targetAddr, 10*time.Second)
	}
	if err != nil {
		_ = proto.WriteNativeOpenAck(stream, err, 0)
		return
	}
	defer remote.Close()

	ackPad := 32 + proto.RandIntn(65)
	ackWriter := &earlyNativeAckWriter{stream: stream, padLen: ackPad}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		bp := relayCopyPool.Get().(*[]byte)
		n, _ := io.CopyBuffer(remote, stream, *bp)
		relayCopyPool.Put(bp)
		if n > 0 {
			lane.RecordNativeBytes(0, uint64(n))
		}
		if tc, ok := remote.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		bp := relayCopyPool.Get().(*[]byte)
		n, _ := io.CopyBuffer(ackWriter, remote, *bp)
		relayCopyPool.Put(bp)
		_ = ackWriter.flushIfNeeded()
		if n > 0 {
			lane.RecordNativeBytes(uint64(n), 0)
		}
		_ = stream.Close()
	}()
	wg.Wait()
}

// earlyNativeAckWriter coalesces [NativeOpenAck(OK) + first response chunk] into
// ONE single QUIC stream write, matching Hysteria2's zero-extra-packet serverConn.
type earlyNativeAckWriter struct {
	stream  *quic.Stream
	padLen  int
	ackSent bool
}

func (w *earlyNativeAckWriter) Write(p []byte) (int, error) {
	if !w.ackSent {
		w.ackSent = true
		if err := proto.WriteNativeOpenAckWithData(w.stream, w.padLen, p); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	return w.stream.Write(p)
}

func (w *earlyNativeAckWriter) flushIfNeeded() error {
	if w.ackSent {
		return nil
	}
	w.ackSent = true
	return proto.WriteNativeOpenAck(w.stream, nil, w.padLen)
}

type serverNativeConn struct {
	stream *quic.Stream
	lane   *transport.Lane
}

func (c *serverNativeConn) Read(p []byte) (int, error) {
	n, err := c.stream.Read(p)
	if n > 0 {
		c.lane.RecordNativeBytes(0, uint64(n))
	}
	return n, err
}

func (c *serverNativeConn) Write(p []byte) (int, error) {
	n, err := c.stream.Write(p)
	if n > 0 {
		c.lane.RecordNativeBytes(uint64(n), 0)
	}
	return n, err
}

func (c *serverNativeConn) Close() error {
	c.stream.CancelRead(0)
	return c.stream.Close()
}

func (c *serverNativeConn) LocalAddr() net.Addr                { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (c *serverNativeConn) RemoteAddr() net.Addr               { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (c *serverNativeConn) SetDeadline(t time.Time) error      { return c.stream.SetDeadline(t) }
func (c *serverNativeConn) SetReadDeadline(t time.Time) error  { return c.stream.SetReadDeadline(t) }
func (c *serverNativeConn) SetWriteDeadline(t time.Time) error { return c.stream.SetWriteDeadline(t) }

func (s *Server) handleOpenTCP(ss *serverSession, st *transport.Stream, targetAddr string) {
	if s.streamHandler != nil {
		ss.sess.SendOpenAck(st.ID, nil)
		s.streamHandler(s.ctx, st, targetAddr)
		_ = st.Close()
		return
	}

	var remote net.Conn
	var err error
	if s.dialTCPFn != nil {
		dctx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
		remote, err = s.dialTCPFn(dctx, targetAddr)
		cancel()
	} else {
		remote, err = net.DialTimeout("tcp", targetAddr, 10*time.Second)
	}
	if err != nil {
		ss.sess.SendOpenAck(st.ID, err)
		_ = st.Close()
		return
	}
	ss.sess.SendOpenAck(st.ID, nil)

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		_, _ = io.Copy(remote, st)
		if tc, ok := remote.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()

	go func() {
		defer wg.Done()
		_, _ = io.Copy(st, remote)
		_ = st.CloseWrite()
	}()

	wg.Wait()
	_ = remote.Close()
	_ = st.Close()
}

func (s *Server) handleUDPData(ss *serverSession, assocID uint32, targetAddr string, payload []byte) {
	dst := ss.resolveUDPAddr(targetAddr)
	if dst == nil {
		return
	}

	ss.udpMu.Lock()
	uconn, exists := ss.udpConns[assocID]
	if !exists {
		var err error
		uconn, err = net.ListenUDP("udp", nil)
		if err != nil {
			ss.udpMu.Unlock()
			return
		}
		ss.udpConns[assocID] = uconn
		ss.udpMu.Unlock()

		go func(id uint32, c *net.UDPConn) {
			defer func() {
				_ = c.Close()
				ss.udpMu.Lock()
				delete(ss.udpConns, id)
				ss.udpMu.Unlock()
			}()
			buf := make([]byte, 64*1024)
			for {
				_ = c.SetReadDeadline(time.Now().Add(60 * time.Second))
				n, raddr, rerr := c.ReadFromUDP(buf)
				if rerr != nil {
					var ne net.Error
					if errors.As(rerr, &ne) && ne.Timeout() {
						return
					}
					return
				}
				_ = ss.sess.SendUDP(s.ctx, id, raddr.String(), buf[:n])
			}
		}(assocID, uconn)
	} else {
		ss.udpMu.Unlock()
	}

	_, _ = uconn.WriteToUDP(payload, dst)
}
