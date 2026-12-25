package client_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/whypuss/why666/whynet/pkg/client"
	"github.com/whypuss/why666/whynet/pkg/proto"
	"github.com/whypuss/why666/whynet/pkg/server"
)

func startEchoTCP(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func startEchoUDP(t *testing.T) (string, func()) {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, addr, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDP(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().String(), func() { _ = pc.Close() }
}

func TestHybridModesAndDualPlaneTraffic(t *testing.T) {
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()

	logger := log.New(io.Discard, "", 0)
	token := "whynet-e2e-secret-token"
	srv, err := server.New(&proto.ServerConfig{
		Listen: "127.0.0.1:0",
		Token:  token,
		SNI:    "localhost",
		Mode:   proto.ModeHybrid,
	}, logger)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	payload := make([]byte, 512*1024) // 512 KiB -> 16 chunks across both planes
	_, _ = rand.Read(payload)

	for _, mode := range []proto.Mode{proto.ModeTLS, proto.ModeUDP, proto.ModeHybrid, proto.ModeRace} {
		t.Run(string(mode), func(t *testing.T) {
			cli, err := client.New(&proto.ClientConfig{
				Server:    srv.Addr(),
				Token:     token,
				SNI:       "localhost",
				Mode:      mode,
				PinSHA256: srv.PinSHA256(),
			}, logger)
			if err != nil {
				t.Fatal(err)
			}
			defer cli.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			if err := cli.Connect(ctx); err != nil {
				t.Fatalf("Connect(%s): %v", mode, err)
			}

			st, err := cli.Session().OpenTCP(ctx, echoAddr)
			if err != nil {
				t.Fatalf("OpenTCP(%s): %v", mode, err)
			}

			errCh := make(chan error, 1)
			go func() {
				_, werr := st.Write(payload)
				_ = st.CloseWrite()
				errCh <- werr
			}()
			got, rerr := io.ReadAll(st)
			werr := <-errCh
			_ = st.Close()

			if rerr != nil || werr != nil {
				t.Fatalf("stream error: rerr=%v werr=%v", rerr, werr)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("payload mismatch in mode=%s: got %d want %d", mode, len(got), len(payload))
			}

			tlsSt, udpSt := cli.Session().LaneSnapshot()
			if mode == proto.ModeHybrid {
				// Open a few small streams to verify healthy hybrid lanes stay responsive.
				if !tlsSt.Healthy && !udpSt.Healthy {
					t.Fatalf("expected healthy lane in hybrid mode")
				}
				if tlsSt.BytesTx == 0 && udpSt.BytesTx == 0 {
					t.Fatalf("expected non-zero traffic in hybrid mode")
				}
			}
			if mode == proto.ModeRace {
				dups, _ := st.ReorderStats()
				if dups == 0 {
					t.Fatalf("expected duplicate frames to be deduplicated in race mode")
				}
			}
		})
	}
}

func TestMasqueradeAntiProbing(t *testing.T) {
	// Start a mock "real website" HTTPS server with its OWN distinct certificate & body.
	realCertPEM, realKeyPEM, realPin, err := proto.GenerateSelfSignedCert("real-site.example", 365)
	if err != nil {
		t.Fatal(err)
	}
	realCert, err := tls.X509KeyPair(realCertPEM, realKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	realLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{realCert}})
	if err != nil {
		t.Fatal(err)
	}
	defer realLn.Close()
	realHTTP := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("GENUINE_REAL_WEBSITE_CONTENT"))
		}),
	}
	go func() { _ = realHTTP.Serve(realLn) }()

	logger := log.New(io.Discard, "", 0)
	srv, err := server.New(&proto.ServerConfig{
		Listen:     "127.0.0.1:0",
		Token:      "real-token",
		SNI:        "real-site.example",
		Masquerade: realLn.Addr().String(),
	}, logger)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// 1. Active TCP Prober (standard HTTPS client without WhyNet Stealth SessionID):
	// MUST be transparently spliced to realLn and observe realPin, NEVER srv.PinSHA256()!
	var observedCertPin string
	hc := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: proto.BuildClientTLSConfig("real-site.example", true, realPin, []string{"http/1.1"}),
		},
		Timeout: 5 * time.Second,
	}
	resp, err := hc.Get("https://" + srv.Addr() + "/")
	if err != nil {
		t.Fatalf("REALITY fallback GET failed (did prober get WhyNet cert instead of realPin?): %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(body), "GENUINE_REAL_WEBSITE_CONTENT") {
		t.Fatalf("unexpected REALITY fallback response: status=%d body=%q", resp.StatusCode, string(body))
	}
	_ = observedCertPin

	// 2. Active UDP Prober (raw QUIC/garbage UDP packet without StealthPacketConn MAC):
	// MUST receive ZERO bytes (100% silent drop)!
	udpProbe, err := net.Dial("udp", srv.UDPAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer udpProbe.Close()
	fakeQUICInitial := make([]byte, 1200)
	fakeQUICInitial[0] = 0xc3 // QUIC v1 Initial Long Header
	_, _ = udpProbe.Write(fakeQUICInitial)
	_ = udpProbe.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	buf := make([]byte, 2048)
	if n, rerr := udpProbe.Read(buf); rerr == nil && n > 0 {
		t.Fatalf("expected silent drop on unauthenticated UDP probe, got %d bytes back!", n)
	}
}

func TestStealthReplayProtectionAndZeroPlaintextMarker(t *testing.T) {
	// Verify replay cache rejects replayed Stealth SessionIDs.
	rc := proto.NewReplayCache(5*time.Minute, 1024)
	token := "anti-replay-secret"
	now := time.Now()
	sid, err := proto.MakeStealthSessionID(token, now)
	if err != nil {
		t.Fatal(err)
	}
	if !proto.VerifyStealthSessionID(token, sid, now, true, rc) {
		t.Fatal("first presentation of fresh Stealth SessionID should succeed")
	}
	if proto.VerifyStealthSessionID(token, sid, now, true, rc) {
		t.Fatal("replayed Stealth SessionID MUST be rejected!")
	}
	// Wrong token must fail.
	if proto.VerifyStealthSessionID("wrong-token", sid, now, true, rc) {
		t.Fatal("wrong token MUST be rejected")
	}

	// Verify ClientHello generated by DialWhyTLS with empty SNI (Zero-SNI mode)
	// has ZERO "whynet"/"whytls" plaintext marker and succeeds!
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	capturedCh := make(chan []byte, 1)
	go func() {
		raw, _, hasSID, _ := proto.ReadTLSClientHelloRecord(c2)
		if !hasSID {
			capturedCh <- nil
		} else {
			capturedCh <- raw
		}
		_ = c2.Close()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _ = proto.DialWhyTLS(ctx, c1, "", token, true, "")
	rawHello := <-capturedCh
	if len(rawHello) == 0 {
		t.Fatal("failed to capture WhyTLS Zero-SNI uTLS ClientHello with 32-byte Stealth SessionID")
	}
	lower := bytes.ToLower(rawHello)
	if bytes.Contains(lower, []byte("whynet")) || bytes.Contains(lower, []byte("whytls")) {
		t.Fatalf("SECURITY VIOLATION: plaintext whynet/whytls found in WhyTLS ClientHello!")
	}
}

func TestWhyTLSGhostGateZeroCertLeakAndParallelPool(t *testing.T) {
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()

	logger := log.New(io.Discard, "", 0)
	token := "whytls-ghost-pool-secret"
	// Opt-in Ghost Blackhole mode (zero cert leak on unauthenticated probes).
	srv, err := server.New(&proto.ServerConfig{
		Listen:     "127.0.0.1:0",
		Token:      token,
		Mode:       proto.ModeHybrid,
		Masquerade: "blackhole",
	}, logger)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// 1. Unauthorized TLS prober MUST NOT receive any ServerHello or self-signed cert!
	probeCtx, probeCancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer probeCancel()
	rawProbe, err := net.DialTimeout("tcp", srv.TCPAddr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	tlsProbe := tls.Client(rawProbe, &tls.Config{InsecureSkipVerify: true})
	if err := tlsProbe.HandshakeContext(probeCtx); err == nil {
		t.Fatal("SECURITY VIOLATION: Ghost Gate allowed unauthorized prober to complete TLS handshake!")
	}
	_ = rawProbe.Close()

	// 2. Authenticated Zero-SNI WhyTLS client + parallel pool scaling test!
	cli, err := client.New(&proto.ClientConfig{
		Server:    srv.Addr(),
		Token:     token,
		SNI:       "", // Pure Zero-SNI WhyTLS!
		Mode:      proto.ModeTLS,
		PinSHA256: srv.PinSHA256(),
	}, logger)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := cli.Connect(ctx); err != nil {
		t.Fatalf("Zero-SNI WhyTLS connect failed: %v", err)
	}

	// Open 6 concurrent streams and trigger pool scaling.
	streams := make([]io.ReadWriteCloser, 0, 6)
	for i := 0; i < 6; i++ {
		cli.MaybeScaleWhyTLSPool()
		st, err := cli.Session().OpenTCP(ctx, echoAddr)
		if err != nil {
			t.Fatalf("OpenTCP #%d failed: %v", i, err)
		}
		streams = append(streams, st)
	}
	// Give async pool scaler a brief moment to attach extra WhyTLS lanes.
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) && cli.Session().TLSLaneCount() < 2 {
		cli.MaybeScaleWhyTLSPool()
		time.Sleep(25 * time.Millisecond)
	}
	if n := cli.Session().TLSLaneCount(); n < 2 {
		t.Fatalf("expected WhyTLS parallel pool to scale >= 2 lanes, got %d", n)
	}

	// Echo distinct payload on every stream cleanly.
	for i, st := range streams {
		want := []byte("WHYTLS_POOL_STREAM_PAYLOAD_" + strings.Repeat("A", 500))
		if _, err := st.Write(want); err != nil {
			t.Fatalf("stream %d write: %v", i, err)
		}
		buf := make([]byte, len(want))
		if _, err := io.ReadFull(st, buf); err != nil || !bytes.Equal(buf, want) {
			t.Fatalf("stream %d echo failed: err=%v match=%v", i, err, bytes.Equal(buf, want))
		}
		_ = st.Close()
	}
}

func TestLocalHTTPAndSOCKS5UDPRelay(t *testing.T) {
	// Start local HTTP target
	targetSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("WHYNET_HTTP_PROXY_OK"))
		}),
	}
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()
	go func() { _ = targetSrv.Serve(targetLn) }()

	// Start local UDP echo target
	udpEchoAddr, stopUDPEcho := startEchoUDP(t)
	defer stopUDPEcho()

	logger := log.New(io.Discard, "", 0)
	token := "proxy-test-token"
	srv, err := server.New(&proto.ServerConfig{
		Listen: "127.0.0.1:0",
		Token:  token,
		SNI:    "localhost",
		Mode:   proto.ModeHybrid,
	}, logger)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	cli, err := client.New(&proto.ClientConfig{
		Server:     srv.Addr(),
		Token:      token,
		SNI:        "localhost",
		Mode:       proto.ModeHybrid,
		PinSHA256:  srv.PinSHA256(),
		Socks5Addr: "127.0.0.1:0",
		HTTPAddr:   "127.0.0.1:0",
	}, logger)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := cli.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	if err := cli.StartProxies(); err != nil {
		t.Fatal(err)
	}

	// 1. Test HTTP proxy inbound
	proxyURL, _ := url.Parse("http://" + cli.HTTPAddr())
	hc := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}
	resp, err := hc.Get("http://" + targetLn.Addr().String() + "/ping")
	if err != nil {
		t.Fatalf("HTTP proxy request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "WHYNET_HTTP_PROXY_OK" {
		t.Fatalf("unexpected HTTP proxy body: %q", string(body))
	}

	// 2. Test SOCKS5 UDP ASSOCIATE end-to-end (via QUIC Datagram!)
	s5Conn, err := net.DialTimeout("tcp", cli.Socks5Addr(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer s5Conn.Close()
	_, _ = s5Conn.Write([]byte{0x05, 0x01, 0x00})
	var authResp [2]byte
	if _, err := io.ReadFull(s5Conn, authResp[:]); err != nil || authResp[1] != 0x00 {
		t.Fatalf("socks5 auth failed: %v %v", authResp, err)
	}
	// CMD=0x03 (UDP ASSOCIATE) 0.0.0.0:0
	_, _ = s5Conn.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	var repHdr [4]byte
	if _, err := io.ReadFull(s5Conn, repHdr[:]); err != nil || repHdr[1] != 0x00 {
		t.Fatalf("socks5 udp associate failed: %v %v", repHdr, err)
	}
	var bndBuf [6]byte
	if _, err := io.ReadFull(s5Conn, bndBuf[:]); err != nil {
		t.Fatal(err)
	}
	relayAddr, _, err := proto.DecodeAddr(append([]byte{repHdr[3]}, bndBuf[:]...))
	if err != nil {
		t.Fatal(err)
	}

	udpClient, err := net.Dial("udp", relayAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer udpClient.Close()

	dstEnc, _ := proto.EncodeAddr(udpEchoAddr)
	msg := []byte("WHYNET_UDP_DATAGRAM_ECHO_OK")
	pkt := append([]byte{0, 0, 0}, dstEnc...)
	pkt = append(pkt, msg...)
	if _, err := udpClient.Write(pkt); err != nil {
		t.Fatal(err)
	}

	_ = udpClient.SetReadDeadline(time.Now().Add(5 * time.Second))
	rbuf := make([]byte, 2048)
	n, err := udpClient.Read(rbuf)
	if err != nil {
		t.Fatalf("udp relay read failed: %v", err)
	}
	_, consumed, err := proto.DecodeAddr(rbuf[3:n])
	if err != nil {
		t.Fatal(err)
	}
	gotMsg := rbuf[3+consumed : n]
	if !bytes.Equal(gotMsg, msg) {
		t.Fatalf("udp echo mismatch: got %q want %q", string(gotMsg), string(msg))
	}
}

func TestHybridFallbackWhenUDPBlocked(t *testing.T) {
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()

	// Server with UDP disabled (simulates ISP blocking all UDP!)
	f := false
	logger := log.New(io.Discard, "", 0)
	token := "fallback-token"
	srv, err := server.New(&proto.ServerConfig{
		Listen:    "127.0.0.1:0",
		Token:     token,
		SNI:       "localhost",
		EnableUDP: &f,
	}, logger)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Client still requests hybrid mode -> should seamlessly connect via TLS!
	cli, err := client.New(&proto.ClientConfig{
		Server:    srv.Addr(),
		Token:     token,
		SNI:       "localhost",
		Mode:      proto.ModeHybrid,
		PinSHA256: srv.PinSHA256(),
	}, logger)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	if err := cli.Connect(ctx); err != nil {
		t.Fatalf("hybrid client failed to fall back to TLS: %v", err)
	}

	st, err := cli.Session().OpenTCP(ctx, echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte("SURVIVED_UDP_BLOCK_VIA_TLS")
	_, _ = st.Write(want)
	_ = st.CloseWrite()
	got, err := io.ReadAll(st)
	_ = st.Close()
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("fallback echo mismatch: got=%q err=%v", string(got), err)
	}
}

func TestHybridFallbackWhenTCPBlockedUsesUDP(t *testing.T) {
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()

	// Server with TCP disabled (simulates TCP port blocked/unreachable while UDP port is open!)
	f := false
	logger := log.New(io.Discard, "", 0)
	token := "tcp-blocked-token"
	srv, err := server.New(&proto.ServerConfig{
		Listen:    "127.0.0.1:0",
		Token:     token,
		SNI:       "localhost",
		EnableTLS: &f,
	}, logger)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	start := time.Now()
	cli, err := client.New(&proto.ClientConfig{
		Server:    srv.Addr(),
		Token:     token,
		SNI:       "localhost",
		Mode:      proto.ModeHybrid,
		PinSHA256: srv.PinSHA256(),
	}, logger)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := cli.Connect(ctx); err != nil {
		t.Fatalf("hybrid client failed to fall back to UDP when TCP is blocked: %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("instant UDP failover took too long: %v (expected < 1s)", elapsed)
	}

	tlsSt, udpSt := cli.Session().LaneSnapshot()
	if tlsSt.Healthy || !udpSt.Healthy {
		t.Fatalf("expected TLS=false UDP=true, got TLS=%v UDP=%v", tlsSt.Healthy, udpSt.Healthy)
	}

	st, err := cli.Session().OpenTCP(ctx, echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte("SURVIVED_TCP_BLOCK_VIA_UDP")
	_, _ = st.Write(want)
	_ = st.CloseWrite()
	got, err := io.ReadAll(st)
	_ = st.Close()
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("udp-only echo mismatch: got=%q err=%v", string(got), err)
	}
}

func TestSeparateTCPAndUDPPorts(t *testing.T) {
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()

	// Pick two distinct ports: TCP on tcpAddr, UDP on udpAddr.
	l1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcpAddr := l1.Addr().String()
	l1.Close()

	l2, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udpAddr := l2.LocalAddr().String()
	l2.Close()

	logger := log.New(io.Discard, "", 0)
	token := "dual-port-token"
	srv, err := server.New(&proto.ServerConfig{
		Listen:    tcpAddr,
		UDPListen: udpAddr,
		Token:     token,
		SNI:       "localhost",
		Mode:      proto.ModeHybrid,
	}, logger)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Round-trip share URI with separate udpPort!
	uri := proto.BuildShareURI(proto.ClientConfig{
		Server:    tcpAddr,
		UDPServer: udpAddr,
		Token:     token,
		SNI:       "localhost",
		Mode:      proto.ModeHybrid,
		Insecure:  true,
		PinSHA256: srv.PinSHA256(),
	}, "dual-port")
	parsed, err := proto.ParseShareURI(uri)
	if err != nil {
		t.Fatalf("ParseShareURI(%s): %v", uri, err)
	}
	if parsed.Server != tcpAddr || parsed.EffectiveUDPServer() != udpAddr {
		t.Fatalf("parsed ports mismatch: server=%s udp=%s (want tcp=%s udp=%s)", parsed.Server, parsed.EffectiveUDPServer(), tcpAddr, udpAddr)
	}

	cli, err := client.New(parsed, logger)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := cli.Connect(ctx); err != nil {
		t.Fatalf("dual-port connect failed: %v", err)
	}

	// Wait briefly for both lanes to attach.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		ts, us := cli.Session().LaneSnapshot()
		if ts.Healthy && us.Healthy {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	ts, us := cli.Session().LaneSnapshot()
	if !ts.Healthy || !us.Healthy {
		t.Fatalf("expected both separate-port lanes healthy: TLS=%v UDP=%v", ts.Healthy, us.Healthy)
	}

	st, err := cli.Session().OpenTCP(ctx, echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte("DUAL_PORT_TCP_AND_UDP_OK")
	_, _ = st.Write(want)
	_ = st.CloseWrite()
	got, err := io.ReadAll(st)
	_ = st.Close()
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("dual-port echo mismatch: got=%q err=%v", string(got), err)
	}
}

func TestPersistentWhyTLSPoolReuseNoRehandshake(t *testing.T) {
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()

	logger := log.New(io.Discard, "", 0)
	token := "nat-persistent-tcp-reuse-secret"
	srv, err := server.New(&proto.ServerConfig{
		Listen: "127.0.0.1:0",
		Token:  token,
		Mode:   proto.ModeTLS,
	}, logger)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	cli, err := client.New(&proto.ClientConfig{
		Server:    srv.TCPAddr(),
		Token:     token,
		Mode:      proto.ModeTLS,
		Insecure:  true,
		PinSHA256: srv.PinSHA256(),
	}, logger)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	var outerTCPDials atomic.Int32
	cli.SetDialTCP(func(ctx context.Context, network, addr string) (net.Conn, error) {
		outerTCPDials.Add(1)
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, addr)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := cli.Connect(ctx); err != nil {
		t.Fatalf("ModeTLS connect failed: %v", err)
	}

	// Open 10 sequential proxied TCP streams via DialTCP:
	// All 10 MUST reuse the persistent WhyTLS connection pool (<= 2 outer TCP dials, NOT 10!).
	for i := 0; i < 10; i++ {
		conn, err := cli.DialTCP(ctx, echoAddr)
		if err != nil {
			t.Fatalf("DialTCP #%d failed: %v", i, err)
		}
		want := []byte(fmt.Sprintf("REUSED_TLS_STREAM_%02d", i))
		if _, err := conn.Write(want); err != nil {
			_ = conn.Close()
			t.Fatalf("write #%d failed: %v", i, err)
		}
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		got, err := io.ReadAll(conn)
		_ = conn.Close()
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("stream #%d mismatch: got=%q err=%v", i, string(got), err)
		}
	}

	if dials := outerTCPDials.Load(); dials > 2 {
		t.Fatalf("expected persistent WhyTLS pool reuse (<=2 outer TCP dials across 10 sequential streams), got %d dials", dials)
	}
}
