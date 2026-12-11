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
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/whypuss/why666/whynet/pkg/proto"
	"github.com/whypuss/why666/whynet/pkg/transport"
)

// Server runs both TLS 1.3 (TCP) and QUIC (UDP) listeners on the same port,
// binding client lanes into unified multi-path hybrid sessions.
type Server struct {
	cfg     *proto.ServerConfig
	tlsCert tls.Certificate
	pinHex  string
	logger  *log.Logger

	ctx    context.Context
	cancel context.CancelFunc

	tcpLn  net.Listener
	quicLn *quic.Listener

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

// New creates a WhyNet dual-plane server from cfg.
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
		cfg:      cfg,
		tlsCert:  cert,
		pinHex:   pin,
		logger:   logger,
		ctx:      ctx,
		cancel:   cancel,
		sessions: make(map[[proto.SessionIDSize]byte]*serverSession),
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

// Start binds TCP (TLS 1.3) and UDP (QUIC) sockets (same port or independent ports) and begins serving.
// If one transport fails to bind while the other succeeds, the server degrades gracefully instead of exiting.
func (s *Server) Start() error {
	listenAddr := s.cfg.Listen
	quicAddr := s.cfg.EffectiveUDPListen()
	var tcpErr, udpErr error

	if s.cfg.TLSEnabled() {
		tlsConf := &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{s.tlsCert},
			NextProtos:   []string{"whynet", "http/1.1"},
		}
		ln, err := tls.Listen("tcp", listenAddr, tlsConf)
		if err != nil {
			tcpErr = fmt.Errorf("listen tls %s: %w", listenAddr, err)
			if !s.cfg.UDPEnabled() {
				return tcpErr
			}
			s.logger.Printf("[whynet-server] WARN: TCP/TLS listener on %s unavailable (%v); trying UDP/QUIC", listenAddr, err)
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
		qTLS := &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{s.tlsCert},
			NextProtos:   []string{"h3", "whynet"},
		}
		qln, err := quic.ListenAddr(quicAddr, qTLS, transport.DefaultQUICConfig())
		if err != nil {
			// Fallback to explicit IPv4 wildcard on IPv4-only / restricted LXC kernels.
			if host, port, splitErr := net.SplitHostPort(quicAddr); splitErr == nil && (host == "" || host == "::") {
				qln, err = quic.ListenAddr("0.0.0.0:"+port, qTLS, transport.DefaultQUICConfig())
			}
		}
		if err != nil {
			udpErr = fmt.Errorf("listen quic %s: %w", quicAddr, err)
			if s.tcpLn == nil {
				return fmt.Errorf("both TCP and UDP listeners failed (tcp=%v, udp=%v)", tcpErr, udpErr)
			}
			s.logger.Printf("[whynet-server] WARN: QUIC/UDP listener on %s unavailable (%v); running in TLS 1.3 TCP mode", quicAddr, err)
		} else {
			s.quicLn = qln
		}
	}

	if s.tcpLn == nil && s.quicLn == nil {
		return fmt.Errorf("no transport listener started (tcp=%v, udp=%v)", tcpErr, udpErr)
	}

	if s.tcpLn != nil {
		go s.acceptTLSLoop()
	}
	if s.quicLn != nil {
		go s.acceptQUICLoop()
	}
	go s.reapSessionsLoop()

	s.logger.Printf("[whynet-server] listening TCP=%q (enabled=%v) UDP/QUIC=%q (enabled=%v) default_mode=%s",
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
	s.sessMu.Lock()
	for id, ss := range s.sessions {
		ss.closeAllUDP()
		_ = ss.sess.Close()
		delete(s.sessions, id)
	}
	s.sessMu.Unlock()
	return nil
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
	// Server's outbound pacing respects min(server.up_mbps, client.down_mbps) if specified.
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

// bufferedConn preserves any bytes already buffered by bufio.Reader after HTTP Upgrade.
type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (bc *bufferedConn) Read(p []byte) (int, error) {
	return bc.br.Read(p)
}

func (s *Server) acceptTLSLoop() {
	for {
		conn, err := s.tcpLn.Accept()
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			continue
		}
		go s.handleTLSConn(conn)
	}
}

func (s *Server) handleTLSConn(conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReaderSize(conn, 16*1024)
	req, err := http.ReadRequest(br)
	if err != nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	// Validate WhyNet Upgrade handshake.
	if !strings.EqualFold(req.Header.Get("Upgrade"), "whynet") || req.URL.Path != "/whynet/v1" {
		s.serveMasquerade(conn, req)
		return
	}

	sessHex := strings.TrimSpace(req.Header.Get("X-WhyNet-Session"))
	authHex := strings.TrimSpace(req.Header.Get("X-WhyNet-Auth"))
	sessBytes, err1 := hex.DecodeString(sessHex)
	authBytes, err2 := hex.DecodeString(authHex)
	if err1 != nil || err2 != nil || len(sessBytes) != proto.SessionIDSize {
		s.serveMasquerade(conn, req)
		return
	}
	var sessID [proto.SessionIDSize]byte
	copy(sessID[:], sessBytes)

	if !proto.VerifyAuthDigest(s.cfg.Token, sessID, authBytes, time.Now()) {
		s.logger.Printf("[whynet-server] WARN: TLS auth failed from %s (token mismatch or >24h clock skew)", conn.RemoteAddr())
		s.serveMasquerade(conn, req)
		return
	}

	mode, err := proto.ParseMode(req.Header.Get("X-WhyNet-Mode"))
	if err != nil {
		mode = s.cfg.Mode
	}
	var downMbps uint32
	if v := req.Header.Get("X-WhyNet-Down"); v != "" {
		_, _ = fmt.Sscanf(v, "%d", &downMbps)
	}

	_, err = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: whynet\r\nConnection: Upgrade\r\n\r\n")
	if err != nil {
		_ = conn.Close()
		return
	}

	ss := s.getOrCreateSession(sessID, mode, downMbps)
	lane := transport.NewLane(transport.LaneTLS, &bufferedConn{Conn: conn, br: br}, nil)
	ss.sess.AttachLane(lane)
}

func (s *Server) serveMasquerade(conn net.Conn, req *http.Request) {
	defer conn.Close()
	if s.cfg.Masquerade != "" {
		// Lightweight upstream reverse-proxy masquerade.
		client := &http.Client{Timeout: 6 * time.Second}
		target := strings.TrimRight(s.cfg.Masquerade, "/") + req.URL.RequestURI()
		upReq, err := http.NewRequestWithContext(s.ctx, http.MethodGet, target, nil)
		if err == nil {
			if resp, err := client.Do(upReq); err == nil {
				defer resp.Body.Close()
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
				_, _ = fmt.Fprintf(conn, "HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
					resp.Status, resp.Header.Get("Content-Type"), len(body))
				_, _ = conn.Write(body)
				return
			}
		}
	}
	const html = "<!doctype html><html><head><title>Welcome</title></head><body><h1>It works!</h1><p>Service operational.</p></body></html>"
	_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(html), html)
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
		_ = qconn.CloseWithError(1, "accept stream timeout")
		return
	}

	_ = stream.SetReadDeadline(time.Now().Add(10 * time.Second))
	f, err := proto.ReadFrame(stream)
	_ = stream.SetReadDeadline(time.Time{})
	if err != nil || f.Type != proto.TypeHello {
		_ = qconn.CloseWithError(2, "invalid hello")
		return
	}

	hello, err := proto.DecodeHello(f.Payload)
	if err != nil {
		_ = qconn.CloseWithError(3, "invalid hello payload")
		return
	}
	expectedBucketDigest := proto.AuthDigest(s.cfg.Token, hello.SessionID, hello.TimeBucket)
	curBucket := proto.CurrentAuthBucket(time.Now())
	skew := hello.TimeBucket - curBucket
	if skew < 0 {
		skew = -skew
	}
	quicAuthed := (skew <= proto.AuthMaxSkewBuckets && expectedBucketDigest == hello.AuthDigest) ||
		proto.VerifyAuthDigest(s.cfg.Token, hello.SessionID, hello.AuthDigest[:], time.Now())
	if !quicAuthed {
		s.logger.Printf("[whynet-server] WARN: QUIC auth failed from %s (token mismatch or >24h clock skew)", qconn.RemoteAddr())
		_ = qconn.CloseWithError(3, "unauthorized")
		return
	}

	ack := &proto.Frame{
		Version: proto.Version1,
		Type:    proto.TypeHelloAck,
		Payload: []byte{0},
	}
	if err := proto.WriteFrame(stream, ack); err != nil {
		_ = qconn.CloseWithError(4, "hello ack write failed")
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

		// Spawn full-cone reply reader for this UDP association.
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
