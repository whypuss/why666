package proto

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"testing"
)

func TestVisionConnShapedToRawSpliceRoundTrip(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	// Build 12 writes (first 6 shaped with random padding, next 6 pure raw zero-framing splice!)
	const numWrites = 12
	payloads := make([][]byte, numWrites)
	var expected bytes.Buffer
	for i := 0; i < numWrites; i++ {
		sz := 128 + i*4096
		if i == 11 {
			sz = 256 * 1024 // 256 KiB bulk raw write after splice!
		}
		buf := make([]byte, sz)
		_, _ = rand.Read(buf)
		payloads[i] = buf
		expected.Write(buf)
	}

	errCh := make(chan error, 1)
	go func() {
		sRaw, aerr := ln.Accept()
		if aerr != nil {
			errCh <- aerr
			return
		}
		defer sRaw.Close()
		br := bufio.NewReaderSize(sRaw, 64*1024)
		f, rerr := ReadFrame(br)
		if rerr != nil {
			errCh <- rerr
			return
		}
		if f.Type != TypeVisionOpenTCP {
			errCh <- io.ErrUnexpectedEOF
			return
		}
		addr, _, derr := DecodeAddr(f.Payload)
		if derr != nil || addr != "example.com:443" {
			errCh <- io.ErrShortWrite
			return
		}
		srvVC := NewServerVisionConn(sRaw, br)
		_, cerr := io.Copy(srvVC, srvVC)
		_ = srvVC.CloseWrite()
		errCh <- cerr
	}()

	cRaw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer cRaw.Close()
	clientVC := NewClientVisionConn(cRaw, nil, "example.com:443", nil)

	go func() {
		for _, p := range payloads {
			if _, werr := clientVC.Write(p); werr != nil {
				t.Errorf("clientVC.Write: %v", werr)
				return
			}
		}
		_ = clientVC.CloseWrite()
	}()

	got, err := io.ReadAll(clientVC)
	if err != nil {
		t.Fatalf("clientVC.ReadAll: %v", err)
	}
	if !bytes.Equal(got, expected.Bytes()) {
		t.Fatalf("VisionConn round-trip mismatch: got %d bytes, want %d", len(got), expected.Len())
	}
	if !clientVC.txRaw.Load() || !clientVC.rxRaw.Load() {
		t.Fatalf("expected both txRaw=%v and rxRaw=%v to be true after %d writes", clientVC.txRaw.Load(), clientVC.rxRaw.Load(), numWrites)
	}
	if serr := <-errCh; serr != nil {
		t.Fatalf("server echo error: %v", serr)
	}
}
