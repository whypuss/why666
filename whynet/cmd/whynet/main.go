package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/whypuss/why666/whynet/pkg/client"
	"github.com/whypuss/why666/whynet/pkg/proto"
	"github.com/whypuss/why666/whynet/pkg/server"
	"github.com/whypuss/why666/whynet/pkg/transport"
)

var (
	Version   = "v2.2.7"
	GitCommit = "dev"
)

func main() {
	if os.Getenv("GOMEMLIMIT") == "" {
		if limit := transport.RecommendedMemoryLimit(); limit > 0 {
			debug.SetMemoryLimit(limit)
		}
	}
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}

	sub := os.Args[1]
	switch sub {
	case "server":
		runServer(os.Args[2:])
	case "client":
		runClient(os.Args[2:])
	case "keygen":
		runKeygen(os.Args[2:])
	case "check":
		runCheck(os.Args[2:])
	case "bench":
		runBench(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("whynet %s (%s)\n", Version, GitCommit)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", sub)
		usage()
		os.Exit(1)
	}
}

func usage() {
	fmt.Printf(`WhyNet %s — Dual-Plane TLS 1.3 + QUIC/UDP Hybrid Accelerated Protocol (by why666)

Usage:
  whynet server  -c <server.json>
  whynet client  -c <client.json>
  whynet client  --url "whynet://..." [--socks 127.0.0.1:1080] [--http 127.0.0.1:1081] [--mode hybrid|race|udp|tls]
  whynet keygen  [--sni www.cloudflare.com] [--cert tls.cer] [--key tls.key] [--json]
  whynet check   -c <server.json>
  whynet bench   [--mb 8]
  whynet version
`, Version)
}

func runServer(args []string) {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	cfgPath := fs.String("c", "", "path to server config JSON")
	_ = fs.Parse(args)
	if *cfgPath == "" {
		log.Fatal("server requires -c <server.json>")
	}

	cfg, err := proto.LoadServerConfig(*cfgPath)
	if err != nil {
		log.Fatalf("load server config: %v", err)
	}

	srv, err := server.New(cfg, log.New(os.Stdout, "", log.LstdFlags))
	if err != nil {
		log.Fatalf("init server: %v", err)
	}
	if err := srv.Start(); err != nil {
		log.Fatalf("start server: %v", err)
	}
	defer srv.Close()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	log.Println("[whynet-server] shutting down...")
}

func runClient(args []string) {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	cfgPath := fs.String("c", "", "path to client config JSON")
	uri := fs.String("url", "", "whynet:// share URI")
	socksAddr := fs.String("socks", "127.0.0.1:1080", "local SOCKS5 listen address")
	httpAddr := fs.String("http", "127.0.0.1:1081", "local HTTP proxy listen address")
	modeOverride := fs.String("mode", "", "override mode: hybrid|race|udp|tls")
	_ = fs.Parse(args)

	var cfg *proto.ClientConfig
	var err error
	switch {
	case *cfgPath != "":
		cfg, err = proto.LoadClientConfig(*cfgPath)
		if err != nil {
			log.Fatalf("load client config: %v", err)
		}
	case *uri != "":
		cfg, err = proto.ParseShareURI(*uri)
		if err != nil {
			log.Fatalf("parse whynet URI: %v", err)
		}
		cfg.Socks5Addr = *socksAddr
		cfg.HTTPAddr = *httpAddr
	default:
		log.Fatal("client requires -c <client.json> or --url \"whynet://...\"")
	}

	if *modeOverride != "" {
		m, err := proto.ParseMode(*modeOverride)
		if err != nil {
			log.Fatalf("invalid mode: %v", err)
		}
		cfg.Mode = m
	}

	cli, err := client.New(cfg, log.New(os.Stdout, "", log.LstdFlags))
	if err != nil {
		log.Fatalf("init client: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	if err := cli.Connect(ctx); err != nil {
		cancel()
		log.Fatalf("connect failed: %v", err)
	}
	cancel()

	if err := cli.StartProxies(); err != nil {
		_ = cli.Close()
		log.Fatalf("start local proxies: %v", err)
	}
	defer cli.Close()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	log.Println("[whynet-client] shutting down...")
}

func runKeygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	sni := fs.String("sni", "www.cloudflare.com", "certificate CN/SAN hostname")
	certPath := fs.String("cert", "", "optional output path for PEM certificate")
	keyPath := fs.String("key", "", "optional output path for PEM private key")
	asJSON := fs.Bool("json", false, "output result as JSON")
	_ = fs.Parse(args)

	token, err := proto.GenerateToken(16)
	if err != nil {
		log.Fatalf("generate token: %v", err)
	}
	certPEM, keyPEM, pin, err := proto.GenerateSelfSignedCert(*sni, 3650)
	if err != nil {
		log.Fatalf("generate cert: %v", err)
	}

	if *certPath != "" {
		if err := os.WriteFile(*certPath, certPEM, 0600); err != nil {
			log.Fatalf("write cert: %v", err)
		}
	}
	if *keyPath != "" {
		if err := os.WriteFile(*keyPath, keyPEM, 0600); err != nil {
			log.Fatalf("write key: %v", err)
		}
	}

	if *asJSON {
		out := map[string]string{
			"token":      token,
			"sni":        *sni,
			"pin_sha256": pin,
			"cert":       *certPath,
			"key":        *keyPath,
		}
		_ = json.NewEncoder(os.Stdout).Encode(out)
		return
	}
	fmt.Printf("Token:     %s\nSNI:       %s\nPinSHA256: %s\n", token, *sni, pin)
	if *certPath != "" {
		fmt.Printf("Cert:      %s\n", *certPath)
	}
	if *keyPath != "" {
		fmt.Printf("Key:       %s\n", *keyPath)
	}
}

func runCheck(args []string) {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	cfgPath := fs.String("c", "", "path to server config JSON")
	_ = fs.Parse(args)
	if *cfgPath == "" {
		log.Fatal("check requires -c <server.json>")
	}
	cfg, err := proto.LoadServerConfig(*cfgPath)
	if err != nil {
		log.Fatalf("load server config: %v", err)
	}
	_, port, err := net.SplitHostPort(cfg.Listen)
	if err != nil || port == "" {
		log.Fatalf("invalid listen address %q: %v", cfg.Listen, err)
	}
	_, udpPort, err := net.SplitHostPort(cfg.EffectiveUDPListen())
	if err != nil || udpPort == "" {
		udpPort = port
	}
	pin := ""
	if cfg.Cert != "" {
		pin, _ = proto.CertPinSHA256File(cfg.Cert)
	}
	sni := cfg.SNI
	if sni == "" {
		sni = "localhost"
	}
	cli, err := client.New(&proto.ClientConfig{
		Server:    "127.0.0.1:" + port,
		UDPServer: "127.0.0.1:" + udpPort,
		Token:     cfg.Token,
		SNI:       sni,
		Mode:      proto.ModeHybrid,
		Insecure:  true,
		PinSHA256: pin,
	}, log.New(io.Discard, "", 0))
	if err != nil {
		log.Fatalf("init check client: %v", err)
	}
	defer cli.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := cli.Connect(ctx); err != nil {
		log.Fatalf("self-check handshake failed on tcp=127.0.0.1:%s udp=127.0.0.1:%s: %v", port, udpPort, err)
	}
	// Give the second lane and pipelined WhyTLS HelloAck up to 1s to confirm round-trip.
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		tlsSt, udpSt := cli.Session().LaneSnapshot()
		if tlsSt.Healthy && tlsSt.FramesRx > 0 && udpSt.Healthy {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	tlsSt, udpSt := cli.Session().LaneSnapshot()
	fmt.Printf("OK whytls=%v(%s) udp=%v(%s) mode=%s\n", tlsSt.Healthy && tlsSt.FramesRx > 0, port, udpSt.Healthy, udpPort, cfg.Mode)
}

func runBench(args []string) {
	fs := flag.NewFlagSet("bench", flag.ExitOnError)
	mb := fs.Int("mb", 8, "MiB to transfer per mode")
	_ = fs.Parse(args)

	logger := log.New(io.Discard, "", 0)
	token, _ := proto.GenerateToken(16)
	srv, err := server.New(&proto.ServerConfig{
		Listen: "127.0.0.1:0",
		Token:  token,
		SNI:    "localhost",
		Mode:   proto.ModeHybrid,
	}, logger)
	if err != nil {
		log.Fatalf("bench server init: %v", err)
	}
	if err := srv.Start(); err != nil {
		log.Fatalf("bench server start: %v", err)
	}
	defer srv.Close()

	// Local TCP echo server
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatalf("bench echo listen: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	payload := make([]byte, *mb*1024*1024)
	_, _ = rand.Read(payload)

	fmt.Printf("WhyNet %s Loopback Benchmark (%d MiB full-duplex echo per mode)\n", Version, *mb)
	fmt.Printf("Server: %s (TLS 1.3 + QUIC/UDP dual-plane)\n\n", srv.Addr())

	for _, mode := range []proto.Mode{proto.ModeTLS, proto.ModeUDP, proto.ModeHybrid, proto.ModeRace} {
		cli, err := client.New(&proto.ClientConfig{
			Server:    srv.Addr(),
			Token:     token,
			SNI:       "localhost",
			Mode:      mode,
			PinSHA256: srv.PinSHA256(),
		}, logger)
		if err != nil {
			log.Fatalf("client(%s): %v", mode, err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if err := cli.Connect(ctx); err != nil {
			cancel()
			log.Fatalf("connect(%s): %v", mode, err)
		}
		cancel()

		start := time.Now()
		st, err := cli.Session().OpenTCPConn(context.Background(), echoLn.Addr().String())
		if err != nil {
			log.Fatalf("open(%s): %v", mode, err)
		}
		errCh := make(chan error, 1)
		go func() {
			_, werr := st.Write(payload)
			_ = st.CloseWrite()
			errCh <- werr
		}()
		got, rerr := io.ReadAll(st)
		werr := <-errCh
		elapsed := time.Since(start)
		_ = st.Close()

		if rerr != nil || werr != nil || !bytes.Equal(got, payload) {
			log.Fatalf("integrity check failed in mode=%s (werr=%v rerr=%v len=%d/%d)", mode, werr, rerr, len(got), len(payload))
		}

		tlsSt, udpSt := cli.Session().LaneSnapshot()
		var dups, ooo uint64
		if rs, ok := st.(interface{ ReorderStats() (uint64, uint64) }); ok {
			dups, ooo = rs.ReorderStats()
		}
		mbps := (float64(len(payload)*2) * 8.0) / elapsed.Seconds() / 1_000_000.0
		fmt.Printf("  %-7s | %7.1f Mbps | %6.1f ms | TLS_Tx=%6.1f KB | UDP_Tx=%6.1f KB | OOO=%d Dup=%d | PASS\n",
			mode, mbps, float64(elapsed.Microseconds())/1000.0,
			float64(tlsSt.BytesTx)/1024.0, float64(udpSt.BytesTx)/1024.0, ooo, dups)

		_ = cli.Close()
	}
}
