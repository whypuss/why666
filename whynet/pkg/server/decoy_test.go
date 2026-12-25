package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/whypuss/why666/whynet/pkg/proto"
)

func TestDefaultDecoyTLSAntiActiveProbingAndZeroSNIAuth(t *testing.T) {
	// Default server config (Masquerade == "") MUST serve Decoy TLS to active probers
	// so bare-IP small NAT nodes have consistent TLS behavior out of the box!
	srv, err := New(&proto.ServerConfig{
		Listen: "127.0.0.1:0",
		Token:  "decoy-test-token-1234",
		Mode:   proto.ModeHybrid,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// 1. Unauthenticated active prober sends a standard TLS 1.3 ClientHello + HTTP GET:
	//    Server MUST complete the same TLS 1.3 handshake and reply with a standard HTTP 404.
	probeConn, err := tls.Dial("tcp", srv.TCPAddr(), &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("expected default decoy TLS handshake to succeed for active prober, got: %v", err)
	}
	defer probeConn.Close()
	_ = probeConn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(probeConn, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"); err != nil {
		t.Fatalf("probe write failed: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(probeConn), nil)
	if err != nil {
		t.Fatalf("expected standard HTTP response from default decoy TLS, got: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("expected 404 from decoy TLS, got %d", resp.StatusCode)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(bodyBytes), "404 Not Found") {
		t.Fatalf("unexpected decoy body: %q", string(bodyBytes))
	}

	// 2. Authenticated Zero-SNI client MUST pass Ghost Gate and complete WhyTLS handshake!
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rawConn, err := net.DialTimeout("tcp", srv.TCPAddr(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	authConn, err := proto.DialWhyTLS(ctx, rawConn, "", "decoy-test-token-1234", true, srv.PinSHA256())
	if err != nil {
		t.Fatalf("authenticated Zero-SNI DialWhyTLS failed: %v", err)
	}
	_ = authConn.Close()
}
