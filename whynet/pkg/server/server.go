package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/whypuss/why666/whynet/pkg/proto"
	"github.com/whypuss/why666/whynet/pkg/transport"
)

// Server runs WhyNet v2 Stealth-Turbo dual-plane listeners:
//   - TCP plane: REALITY-grade Stealth Gate (ClientHello SessionID HMAC + anti-replay).
//     Unauthorized/probed TCP connections are transparently spliced to the real SNI:443
//     website without ever terminating TLS or exposing our self-signed cert.
//   - UDP plane: Authenticated QUIC-1RTT StealthPacketConn wrapper. Unauthorized or
//     replayed UDP/QUIC probes are silently dropped before ever reaching quic-go.
type Server struct {
	cfg     *proto.ServerConfig
	tlsCert tls.Certificate
	pinHex  string
	logger  *log.Logger

	ctx    context.Context
	cancel context.CancelFunc

	tcpLn    net.Listener
	tcpTLS   *tls.Config
	udpRawPC net.PacketConn
	quicLn   *quic.Listener

	clock     *proto.ClockCalibrator
	tcpReplay *proto.ReplayCache

	sessMu   sync.Mutex
	sessions map[[proto.SessionIDSize]byte]*serverSession

	udpMu sync.Mutex
}

type serverSession struct {
	sess      *transport.Session
	udpMu     sync.Mutex
	udpConns  map[uint32]*net.UDPConn
	lastEmpty time.Time
}

func (ss *serverSession) closeAllUDP() {
	ss.udpMu.Lock()
	defer ss.udpMu.Unlock()
	for id, c := range ss.udpConns {
		_ = c.Close()
		delete(ss.udpConns, id)
	}
}

// New creates a WhyNet v2 Stealth-Turbo dual-plane server from cfg.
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
		certPEM, keyPEM, p, genErr := proto.GenerateSelfSignedCert(cfg.SNI, 3650)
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
		sessions:  make(map[[proto.SessionIDSize]byte]*serverSession),
	}, nil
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

// TCPAddr returns the bound TCP/TLS listening address, or empty if disabled/unavailable.
func (s *Server) TCPAddr() string {
	if s.tcpLn != nil {
		return s.tcpLn.Addr().String()
	}
	return ""
}

// UDPAddr returns the bound UDP/QUIC listening address, or empty if disabled/unavailable.
func (s *Server) UDPAddr() string {
	if s.quicLn != nil {
		return s.quicLn.Addr().String()
	}
	return ""
}

// Start binds TCP (raw Stealth Gate -> TLS 1.3) and UDP (StealthPacketConn -> QUIC)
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
		// ZERO custom ALPN strings ("http/1.1" only, matching Chrome uTLS ClientHello).
		s.tcpTLS = &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{s.tlsCert},
			NextProtos:   []string{"http/1.1"},
		}
		ln, err := net.Listen("tcp", listenAddr)
		if err != nil {
			tcpErr = fmt.Errorf("listen tcp %s: %w", listenAddr, err)
			if !s.cfg.UDPEnabled() {
				return tcpErr
			}
			s.logger.Printf("[whynet-server] WARN: TCP listener on %s unavailable (%v); trying UDP/QUIC", listenAddr, err)
		} else {
			s.tcpLn = ln
			// Preserve original wildcard unless ephemeral port 0 was requested and no separate udp_listen was configured.
			if s.cfg.UDPListen == "" {
				if host, port, splitErr := net.SplitHostPort(listenAddr); splitErr == nil && (port == "0" || port == "") {
					_, boundPort, _ := net.SplitHostPort(ln.Addr().String())
					quicAddr = net.JoinHostPort(host, boundPort)
				}
			}
		}
	}

	if s.cfg.UDPEnabled() {
		// ZERO custom ALPN strings ("h3" only).
		qTLS := &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{s.tlsCert},
			NextProtos:   []string{"h3"},
		}
		rawPC, err := net.ListenPacket("udp", quicAddr)
		if err != nil {
			// Fallback to explicit IPv4 wildcard on IPv4-only / restricted LXC kernels.
			if host, port, splitErr := net.SplitHostPort(quicAddr); splitErr == nil && (host == "" || host == "::") {
				rawPC, err = net.ListenPacket("udp4", "0.0.0.0:"+port)
			}
		}
		if err == nil {
			if uc, ok := rawPC.(*net.UDPConn); ok {
				_ = uc.SetReadBuffer(7 * 1024 * 1024)
				_ = uc.SetWriteBuffer(7 * 1024 * 1024)
			}
			stealthPC := proto.NewStealthPacketConn(rawPC, s.cfg.Token, true)
			qln, qerr := quic.Listen(stealthPC, qTLS, transport.DefaultQUICConfig())
			if qerr != nil {
				_ = rawPC.Close()
				err = qerr
			} else {
				s.udpRawPC = rawPC
				s.quicLn = qln
			}
		}
		if err != nil {
			udpErr = fmt.Errorf("listen quic %s: %w", quicAddr, err)
			if s.tcpLn == nil {
				return fmt.Errorf("both TCP and UDP listeners failed (tcp=%v, udp=%v)", tcpErr, udpErr)
			}
			s.logger.Printf("[whynet-server] WARN: QUIC/UDP listener on %s unavailable (%v); running in TLS 1.3 TCP mode", quicAddr, err)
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

	s.logger.Printf("[whynet-server] WhyNet v2 Stealth-Turbo listening TCP=%q (enabled=%v) UDP/QUIC=%q (enabled=%v) default_mode=%s fallback=%q",
		s.TCPAddr(), s.tcpLn != nil, s.UDPAddr(), s.quicLn != nil, s.cfg.Mode, s.fallbackTarget())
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
	if s.udpRawPC != nil {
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

func (s *Server) fallbackTarget() string {
	if m := strings.TrimSpace(s.cfg.Masquerade); m != "" {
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
		} else {
			if _, _, err := net.SplitHostPort(m); err == nil {
				return m
			}
			return net.JoinHostPort(m, "443")
		}
	}
	sni := strings.TrimSpace(s.cfg.SNI)
	if sni == "" || strings.EqualFold(sni, "localhost") || net.ParseIP(sni) != nil {
		return ""
	}
	return net.JoinHostPort(sni, "443")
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
		udpConns: make(map[uint32]*net.UDPConn),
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
		},
	)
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

// bufferedConn preserves any bytes already buffered by bufio.Reader after HTTP handshake.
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

	// REALITY-Grade TCP Stealth Gate:
	// Only clients presenting a fresh, HMAC-verified 32-byte ClientHello SessionID
	// ever reach our TLS 1.3 server. Everyone else (GFW probers, scanners, browsers,
	// replay attacks) is transparently spliced to the REAL SNI:443 website!
	if !hasSID || !proto.VerifyStealthSessionID(s.cfg.Token, sid, s.clock.Now(), s.clock.IsCalibrated(), s.tcpReplay) {
		s.spliceToFallback(rawConn, clientHelloRaw)
		return
	}

	// Authenticated WhyNet v2 client -> terminate TLS 1.3 using standard ALPN "http/1.1".
	tlsConn := tls.Server(&prefixConn{Conn: rawConn, prefix: clientHelloRaw}, s.tcpTLS)
	hsCtx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
	err = tlsConn.HandshakeContext(hsCtx)
	cancel()
	if err != nil {
		_ = tlsConn.Close()
		return
	}

	s.handleAuthenticatedTLS(tlsConn)
}

// spliceToFallback transparently forwards raw TCP bytes (including the initial ClientHello)
// to the real SNI:443 website so active probers observe a 100% genuine TLS cert & website.
func (s *Server) spliceToFallback(clientConn net.Conn, initialBytes []byte) {
	defer clientConn.Close()
	target := s.fallbackTarget()
	if target == "" {
		return
	}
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

func (s *Server) handleAuthenticatedTLS(conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReaderSize(conn, 64*1024)
	req, err := http.ReadRequest(br)
	if err != nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	// Neutral v2 HTTP/1.1 streaming handshake (zero "whynet" strings even inside TLS).
	tokHex := strings.TrimSpace(req.Header.Get("X-Session-Token"))
	helloRaw, err := hex.DecodeString(tokHex)
	if err != nil {
		_ = conn.Close()
		return
	}
	hello, err := proto.DecodeHello(helloRaw)
	if err != nil {
		_ = conn.Close()
		return
	}

	now := s.clock.Now()
	if !s.verifyHello(hello, now) {
		s.logger.Printf("[whynet-server] WARN: TLS inner auth failed from %s", conn.RemoteAddr())
		_ = conn.Close()
		return
	}

	respHdr := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\n"+
			"Content-Type: application/octet-stream\r\n"+
			"Cache-Control: no-store\r\n"+
			"X-Trace-Id: %s\r\n\r\n",
		proto.RandHex(12+proto.RandIntn(24)),
	)
	if _, err := io.WriteString(conn, respHdr); err != nil {
		_ = conn.Close()
		return
	}

	ss := s.getOrCreateSession(hello.SessionID, hello.Mode, hello.DownMbps)
	lane := transport.NewLane(transport.LaneTLS, &bufferedConn{Conn: conn, br: br}, nil)
	ss.sess.AttachLane(lane)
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
		maxSkew = 8 // ±4 minutes when UTC clock is calibrated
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
	ctx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
	stream, err := qconn.AcceptStream(ctx)
	cancel()
	if err != nil {
		_ = qconn.CloseWithError(0, "")
		return
	}

	_ = stream.SetReadDeadline(time.Now().Add(10 * time.Second))
	f, err := proto.ReadFrame(stream)
	_ = stream.SetReadDeadline(time.Time{})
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
		s.logger.Printf("[whynet-server] WARN: QUIC inner auth failed from %s", qconn.RemoteAddr())
		_ = qconn.CloseWithError(0, "")
		return
	}

	ackPad := 32 + proto.RandIntn(97)
	ack := &proto.Frame{
		Version: proto.Version2,
		Type:    proto.TypeHelloAck,
		Flags:   proto.FlagPadded,
		Payload: proto.WrapPaddedPayload([]byte{0}, ackPad),
	}
	if err := proto.WriteFrame(stream, ack); err != nil {
		_ = qconn.CloseWithError(0, "")
		return
	}

	ss := s.getOrCreateSession(hello.SessionID, hello.Mode, hello.DownMbps)
	lane := transport.NewLane(transport.LaneUDP, stream, qconn)
	ss.sess.AttachLane(lane)
}

func (s *Server) handleOpenTCP(ss *serverSession, st *transport.Stream, targetAddr string) {
	remote, err := net.DialTimeout("tcp", targetAddr, 10*time.Second)
	if err != nil {
		ss.sess.SendOpenAck(st.ID, err)
		_ = st.Close()
		return
	}
	ss.sess.SendOpenAck(st.ID, nil)

	var wg sync.WaitGroup
	wg.Add(2)

	// Client -> Target
	go func() {
		defer wg.Done()
		_, _ = io.Copy(remote, st)
		if tc, ok := remote.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()

	// Target -> Client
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
	dst, err := net.ResolveUDPAddr("udp", targetAddr)
	if err != nil {
		return
	}

	ss.udpMu.Lock()
	uconn, exists := ss.udpConns[assocID]
	if !exists {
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
