package proto

import (
	"bytes"
	"io"
	"testing"
	"time"
)

func TestFrameAndAddrCodec(t *testing.T) {
	addrs := []string{
		"127.0.0.1:443",
		"[2001:db8::1]:8443",
		"example.com:80",
	}
	for _, a := range addrs {
		enc, err := EncodeAddr(a)
		if err != nil {
			t.Fatalf("EncodeAddr(%q): %v", a, err)
		}
		got, n, err := DecodeAddr(enc)
		if err != nil || n != len(enc) || got != a {
			t.Fatalf("DecodeAddr(%q): got=%q n=%d/%d err=%v", a, got, n, len(enc), err)
		}
	}

	var buf bytes.Buffer
	orig := &Frame{
		Version:  Version1,
		Type:     TypeData,
		Flags:    FlagHighPrio | FlagDup,
		StreamID: 42,
		Seq:      99,
		Payload:  []byte("hello-whynet-hybrid"),
	}
	if err := WriteFrame(&buf, orig); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	got, err := ReadFrame(&buf)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if got.Type != orig.Type || got.Flags != orig.Flags || got.StreamID != orig.StreamID || got.Seq != orig.Seq || !bytes.Equal(got.Payload, orig.Payload) {
		t.Fatalf("frame mismatch: got=%+v want=%+v", got, orig)
	}
}

func TestReorderBufferOutOfOrderAndDedup(t *testing.T) {
	rb := NewReorderBuffer()

	// Deliver chunks out of order with duplicates (simulating hybrid + race dual-path delivery).
	_ = rb.Push(3, []byte("WORLD"))
	_ = rb.Push(1, []byte("HELLO"))
	_ = rb.Push(3, []byte("WORLD")) // duplicate
	_ = rb.Push(2, []byte("-"))
	_ = rb.Push(1, []byte("HELLO")) // already delivered duplicate
	rb.PushFin(4)

	out, err := io.ReadAll(rb)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(out) != "HELLO-WORLD" {
		t.Fatalf("got %q, want HELLO-WORLD", string(out))
	}
	dups, ooo := rb.Stats()
	if dups != 2 || ooo != 1 {
		t.Fatalf("unexpected stats: dups=%d ooo=%d", dups, ooo)
	}
}

func TestAuthDigestWindow(t *testing.T) {
	sid, err := NewSessionID()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	bucket := CurrentAuthBucket(now)
	digest := AuthDigest("secret-token", sid, bucket)

	if !VerifyAuthDigest("secret-token", sid, digest[:], now) {
		t.Fatal("expected valid digest to verify")
	}
	if !VerifyAuthDigest("secret-token", sid, digest[:], now.Add(25*time.Second)) {
		t.Fatal("expected adjacent time bucket digest to verify")
	}
	if VerifyAuthDigest("wrong-token", sid, digest[:], now) {
		t.Fatal("expected wrong token to fail")
	}
	if !VerifyAuthDigest("secret-token", sid, digest[:], now.Add(10*time.Minute)) {
		t.Fatal("expected clock-skewed VPS bucket (+10m) to verify")
	}
	if VerifyAuthDigest("secret-token", sid, digest[:], now.Add(48*time.Hour)) {
		t.Fatal("expected expired bucket digest (+48h) to fail")
	}
}

func TestShareURIRoundTrip(t *testing.T) {
	orig := ClientConfig{
		Server:    "1.2.3.4:8443",
		Token:     "tok123456",
		SNI:       "www.cloudflare.com",
		Mode:      ModeHybrid,
		Insecure:  true,
		PinSHA256: "abcdef0123456789",
		UpMbps:    100,
		DownMbps:  200,
	}
	uri := BuildShareURI(orig, "why666-whynet-test")
	parsed, err := ParseShareURI(uri)
	if err != nil {
		t.Fatalf("ParseShareURI(%s): %v", uri, err)
	}
	if parsed.Server != orig.Server || parsed.Token != orig.Token || parsed.Mode != orig.Mode ||
		parsed.SNI != orig.SNI || !parsed.Insecure || parsed.PinSHA256 != orig.PinSHA256 ||
		parsed.UpMbps != orig.UpMbps || parsed.DownMbps != orig.DownMbps {
		t.Fatalf("URI round-trip mismatch: got=%+v want=%+v", parsed, orig)
	}
}
