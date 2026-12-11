# WhyNet Protocol Specification (v1)

**WhyNet (`whynet`)** is a high-performance, dual-transport hybrid-accelerated proxy protocol engineered for [why666](https://github.com/whypuss/why666).

Unlike single-transport protocols (pure TCP/TLS or pure UDP/QUIC), WhyNet natively binds **TLS 1.3 (TCP)** and **QUIC (UDP)** under a unified multi-path session on the **same port**, providing hybrid acceleration, zero-drop failover, native UDP relay, and HTTP/1.1 active-probing masquerade.

---

## 1. Design Goals

1. **Dual-Plane Same-Port Transport**: A single server port accepts both TCP (`TLS 1.3 + HTTP/1.1 Upgrade`) and UDP (`QUIC / TLS 1.3 + RFC 9221 Datagrams`).
2. **Unified Multi-Path Session (`SessionID`)**: Both the TLS lane and the QUIC/UDP lane authenticate into the same 16-byte `SessionID`, allowing streams to transparently span both transports.
3. **Hybrid Acceleration Engine (4 Modes)**:
   - `hybrid` *(default)*: Dynamic multi-path striping weighted by live EWMA RTT and in-flight load, combined with dual-path racing for control/small latency-sensitive frames (`<= 512 B`) and instant zero-drop failover when UDP is throttled or blocked.
   - `race`: Redundant dual-path transmission of every frame over both TLS and UDP; receiver accepts the fastest arrival and drops duplicates via `(StreamID, Seq)`.
   - `udp`: QUIC/UDP primary with large receive windows and automatic fallback to TLS if UDP degrades.
   - `tls`: Strict TLS 1.3 over TCP only.
4. **Zero-Drop Ordered Reassembly**: Every stream carries a monotonic 32-bit `Seq` number per chunk. A per-stream **Reorder & Deduplication Buffer** reassembles out-of-order chunks arriving across TLS and UDP and discards duplicate `Seq` packets.
5. **Anti-Probing Masquerade**: Unauthenticated HTTPS requests to the TLS port receive a realistic HTTP `200 OK` fallback response (or reverse-proxied upstream content), resisting active probing.
6. **Native Full-Cone UDP Relay**: SOCKS5 UDP Associate traffic is transmitted over QUIC Datagrams (zero head-of-line blocking) with automatic fallback to framed `UDP_DATA` over TLS if UDP is unavailable.

---

## 2. Handshake & Authentication

### 2.1 TLS 1.3 Lane (TCP)
1. Client opens TCP + TLS 1.3 (`ALPN: ["whynet", "http/1.1"]`, optional `pinSHA256` verification).
2. Client sends an HTTP/1.1 Upgrade request:
   ```http
   POST /whynet/v1 HTTP/1.1
   Host: <sni>
   Upgrade: whynet
   Connection: Upgrade
   X-WhyNet-Auth: <hex(sha256(token + ":" + session_id_hex + ":" + unix_bucket_30s))>
   X-WhyNet-Session: <32-hex-char 16-byte SessionID>
   X-WhyNet-Mode: <hybrid|race|udp|tls>
   X-WhyNet-Up: <up_mbps>
   X-WhyNet-Down: <down_mbps>
   ```
3. Server validates `X-WhyNet-Auth` against time buckets `t-1, t, t+1` (30-second window, constant-time compare to prevent replay & timing attacks).
4. On success, Server replies `HTTP/1.1 101 Switching Protocols` and transitions the TLS connection to WhyNet Binary Framing.
5. On failure, Server serves a normal HTTP `200 OK` masquerade page (or proxies to `masquerade` URL) and closes.

### 2.2 QUIC/UDP Lane (UDP)
1. Client opens QUIC (`TLS 1.3`, `ALPN: ["h3", "whynet"]`, `EnableDatagrams: true`, tuned 8–32 MB flow windows).
2. Client opens bidirectional Stream 0 (control/data stream) and writes a `HELLO` frame containing `SessionID (16B) | TimeBucket (8B) | AuthDigest (32B) | Mode (1B) | UpMbps (4B) | DownMbps (4B)`.
3. Server validates the digest, binds the QUIC lane + Datagram channel to the matching `SessionID` (creating or attaching to the existing session), and replies with `HELLO_ACK`.

---

## 3. Binary Wire Format (v1)

All frames over both TLS and QUIC streams use the identical **15-byte fixed header** in big-endian byte order:

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Version (8)  |   Type (8)    |   Flags (8)   |               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+               +
|                      StreamID (32)            |               |
+                                               +-+-+-+-+-+-+-+-+
|                                               |               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+               +
|                        Seq (32)               |               |
+                                               +-+-+-+-+-+-+-+-+
|                                               |               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+               +
|                      Length (32)              |               |
+                                               +-+-+-+-+-+-+-+-+
|                     Payload (Length bytes) ...                |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| Field | Size | Description |
|---|---|---|
| `Version` | 1 byte | Protocol version (`0x01`) |
| `Type` | 1 byte | Frame type (`0x01`..`0x0B`) |
| `Flags` | 1 byte | Bitmask: `0x01`=DUP (redundant race copy), `0x02`=HIGH_PRIO, `0x04`=FIN_EOF |
| `StreamID` | 4 bytes | Stream identifier (`0` = session control) |
| `Seq` | 4 bytes | Per-stream monotonic sequence number starting at `1` |
| `Length` | 4 bytes | Payload length in bytes (max `262144` / 256 KiB) |

### Frame Types
- `0x01 HELLO`: QUIC lane authentication & session binding
- `0x02 HELLO_ACK`: QUIC lane authentication acknowledgement
- `0x03 OPEN_TCP`: Open TCP stream (`Payload = EncodedAddr`)
- `0x04 OPEN_ACK`: Stream open result (`Payload = [status(1B), errMsg...]`, `0=OK`)
- `0x05 DATA`: Ordered stream payload (`Seq >= 1`)
- `0x06 FIN`: Graceful write-half close (`Seq = finalSeq`)
- `0x07 RST`: Immediate stream reset
- `0x08 PING`: Lane telemetry probe (`Payload = TimestampNano(8B)`)
- `0x09 PONG`: Lane telemetry reply (`Payload = TimestampNano(8B)`)
- `0x0A UDP_DATA`: Framed UDP datagram (`Payload = SessionKey(4B) + EncodedAddr + Data`)

---

## 4. Share URI Format (`whynet://`)

```text
whynet://<token>@<host>:<port>?mode=hybrid&sni=<sni>&insecure=1&pinSHA256=<hex>&up=100&down=200#<remark>
```

Clients can connect directly using the URI:
```bash
whynet client --url "whynet://..." --socks 127.0.0.1:1080 --http 127.0.0.1:1081
```
