package client_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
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
				if tlsSt.BytesTx == 0 || udpSt.BytesTx == 0 {
					t.Fatalf("expected BOTH TLS and UDP lanes to carry traffic in hybrid mode: tls=%d udp=%d", tlsSt.BytesTx, udpSt.BytesTx)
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
	logger := log.New(io.Discard, "", 0)
	srv, err := server.New(&proto.ServerConfig{
		Listen: "127.0.0.1:0",
		Token:  "real-token",
		SNI:    "localhost",
	}, logger)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	hc := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		Timeout: 5 * time.Second,
	}
	resp, err := hc.Get("https://" + srv.Addr() + "/")
	if err != nil {
		t.Fatalf("masquerade GET failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(body), "It works!") {
		t.Fatalf("unexpected masquerade response: status=%d body=%q", resp.StatusCode, string(body))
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
