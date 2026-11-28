#![allow(dead_code)]

//! Protocol detection — magic byte inspection + port-based fallback.
//!
//! Called once per connection on the first non-empty payload. Returns `None`
//! for unrecognised traffic (connection continues without parsing).

use super::{Direction, Protocol};

/// HTTP/2 connection preface (24 bytes), sent by client.
pub(crate) const HTTP2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Detect the application-layer protocol from packet payload and port hints.
///
/// **Priority**: magic bytes first (highest confidence), port fallback second.
/// Returns `None` for unknown traffic — caller should set detection state to Unknown.
pub fn detect_protocol(
    payload: &[u8],
    src_port: u16,
    dst_port: u16,
    _direction: Direction,
) -> Option<Protocol> {
    if payload.is_empty() {
        return None;
    }

    // ── Magic byte checks (highest confidence) ───────────────────────

    // HTTP/2 client connection preface
    if payload.len() >= HTTP2_PREFACE.len() && payload.starts_with(HTTP2_PREFACE) {
        return Some(Protocol::Http2);
    }

    // HTTP/1.x request methods
    if is_http1_request(payload) || is_http1_response(payload) {
        return Some(Protocol::Http1);
    }

    // MySQL server greeting: seq_id=0x00 (byte 3) + protocol_version=0x0a (byte 4)
    if payload.len() >= 5 && payload[3] == 0x00 && payload[4] == 0x0a {
        return Some(Protocol::Mysql);
    }

    // PostgreSQL: startup messages or backend message types
    if is_postgres(payload) {
        return Some(Protocol::Postgres);
    }

    // Redis RESP: type prefix byte followed by \r\n within 128 bytes
    if is_redis(payload) {
        return Some(Protocol::Redis);
    }

    // AMQP 0-9-1 protocol header: "AMQP\x00\x00\x09\x01" (8 bytes)
    if payload.len() >= 8 && payload.starts_with(b"AMQP") {
        return Some(Protocol::Amqp);
    }

    // ── Port-based fallback (lower confidence) ───────────────────────
    // Check dst_port first (usually the server/service port), then src_port.

    for &port in &[dst_port, src_port] {
        match port {
            3306 => return Some(Protocol::Mysql),
            5432 => return Some(Protocol::Postgres),
            6379 => return Some(Protocol::Redis),
            50051 => return Some(Protocol::Grpc),
            80 | 8080 | 8000 | 443 | 8443 => return Some(Protocol::Http1),
            53 => return Some(Protocol::Dns),
            9092 => return Some(Protocol::Kafka),
            5672 => return Some(Protocol::Amqp),
            _ => {}
        }
    }
    None
}

/// [`detect_protocol`] for the first record of a TLS key: never DNS. DNS
/// over TLS (port 853) is not decoded, and the port-53 fallback would
/// otherwise read a TLS key's learned port as DNS and parse whatever its
/// plaintext holds (dns.rs module docs).
pub fn detect_tls_protocol(
    payload: &[u8],
    src_port: u16,
    dst_port: u16,
    direction: Direction,
) -> Option<Protocol> {
    detect_protocol(payload, src_port, dst_port, direction).filter(|&p| p != Protocol::Dns)
}

/// Whether the payload that triggered detection was sent by the *client*
/// (`Some(true)`), by the *server* (`Some(false)`), or cannot tell (`None`).
/// Only content one side alone sends names it: a message type both sides
/// use (PostgreSQL `E` `D` `C` `S`: Execute / ErrorResponse, Describe /
/// DataRow, Close / CommandComplete, Sync / ParameterStatus) is `None`,
/// so the socket's role or the port decides (audit L1). A Redis array
/// still names the client (see below).
///
/// Capture direction says nothing about role: at the server's socket,
/// requests arrive on ingress and responses leave on egress — the opposite of
/// the client's socket. Parsers expect `Egress` = client→server, so the caller
/// uses this to pin which endpoint is the server.
pub fn sent_by_client(protocol: Protocol, payload: &[u8]) -> Option<bool> {
    match protocol {
        Protocol::Http1 if is_http1_request(payload) => Some(true),
        Protocol::Http1 if is_http1_response(payload) => Some(false),
        Protocol::Http2 | Protocol::Grpc if payload.starts_with(HTTP2_PREFACE) => Some(true),
        // MySQL is server-first: detection keys on the server greeting.
        Protocol::Mysql if payload.len() >= 5 && payload[3] == 0x00 && payload[4] == 0x0a => {
            Some(false)
        }
        Protocol::Postgres if payload.len() >= 8 => {
            let code = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
            if code == 80877103 || code == 196608 {
                Some(true) // SSLRequest / StartupMessage
            } else if matches!(payload[0], b'R' | b'K' | b'Z' | b'T' | b'N') {
                Some(false) // backend only
            } else {
                None
            }
        }
        // Clients send commands as RESP arrays; servers reply with
        // scalars. A RESP2 array reply looks like a command too, but over
        // TLS (no socket role) the array is what tells a server process
        // its writes are replies, so it still names the client.
        Protocol::Redis if payload.first() == Some(&b'*') => Some(true),
        Protocol::Redis if matches!(payload.first(), Some(b'+' | b'-' | b':' | b'$')) => {
            Some(false)
        }
        Protocol::Amqp if payload.starts_with(b"AMQP") => Some(true),
        _ => None,
    }
}

/// Whether `payload` starts with an HTTP/2 *server* connection preface: a
/// SETTINGS frame (not an ACK) on stream 0 whose payload is whole settings
/// (RFC 9113 §3.4, §6.5) and is all in `payload`. A server may send it
/// before the client's preface arrives (grpc-go and grpc C-core write it on
/// accept). Only meaningful as the first byte of a stream: the caller
/// proves that (event_loop.rs `detect_event`); anywhere else these nine
/// bytes can be any data.
pub fn is_http2_server_preface(payload: &[u8]) -> bool {
    const SETTINGS: u8 = 0x4;
    /// More settings than RFC 9113 defines plus extensions in use.
    const MAX_SETTINGS: usize = 32;
    let Some(h) = payload.get(..9) else {
        return false;
    };
    let len = (h[0] as usize) << 16 | (h[1] as usize) << 8 | h[2] as usize;
    h[3] == SETTINGS
        && h[4] == 0
        && h[5..9] == [0; 4]
        && len.is_multiple_of(6)
        && len <= 6 * MAX_SETTINGS
        && payload.len() >= 9 + len
}

/// Well-known service ports used by the port-based detection fallback.
pub fn is_service_port(port: u16) -> bool {
    matches!(
        port,
        3306 | 5432 | 6379 | 50051 | 80 | 8080 | 8000 | 443 | 8443 | 53 | 9092 | 5672
    )
}

/// Check for HTTP/1.x request method prefixes.
fn is_http1_request(payload: &[u8]) -> bool {
    payload.starts_with(b"GET ")
        || payload.starts_with(b"POST ")
        || payload.starts_with(b"PUT ")
        || payload.starts_with(b"DELETE ")
        || payload.starts_with(b"HEAD ")
        || payload.starts_with(b"OPTIONS ")
        || payload.starts_with(b"PATCH ")
        || payload.starts_with(b"CONNECT ")
}

/// Check for HTTP/1.x response prefix.
fn is_http1_response(payload: &[u8]) -> bool {
    payload.starts_with(b"HTTP/1.")
}

/// Detect PostgreSQL wire protocol.
///
/// Checks for:
/// 1. SSLRequest: 8 bytes, code 80877103
/// 2. StartupMessage: 8+ bytes, protocol version 196608 (v3.0)
/// 3. Backend message types with valid 4-byte length
fn is_postgres(payload: &[u8]) -> bool {
    // Check for startup messages (no type byte, length + protocol code)
    if payload.len() >= 8 {
        let len = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
        let code = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);

        // SSLRequest
        if len == 8 && code == 80877103 {
            return true;
        }
        // StartupMessage v3.0
        if code == 196608 && (8..=10000).contains(&len) {
            return true;
        }
    }

    // Backend message types: R(auth), K(key), Z(ready), T(row desc),
    // D(data row), C(cmd complete), E(error), N(notice), S(param status)
    if payload.len() >= 5 {
        let msg_type = payload[0];
        if matches!(
            msg_type,
            b'R' | b'K' | b'Z' | b'T' | b'D' | b'C' | b'E' | b'N' | b'S'
        ) {
            let len = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
            // Sanity check: length should be reasonable
            if (4..=1_000_000).contains(&len) {
                return true;
            }
        }
    }

    false
}

/// Detect Redis RESP protocol.
///
/// RESP messages start with a type prefix (`+`, `-`, `:`, `$`, `*`)
/// followed by data and `\r\n`. We check for the prefix and a `\r\n`
/// within the first 128 bytes.
fn is_redis(payload: &[u8]) -> bool {
    if payload.is_empty() {
        return false;
    }
    let first = payload[0];
    if !matches!(first, b'+' | b'-' | b':' | b'$' | b'*') {
        return false;
    }
    // Look for \r\n within first 128 bytes
    let search_len = payload.len().min(128);
    payload[..search_len].windows(2).any(|w| w == b"\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── HTTP/2 ───────────────────────────────────────────────────────

    #[test]
    fn test_detect_http2_preface() {
        let preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";
        assert_eq!(
            detect_protocol(preface, 54321, 8080, Direction::Egress),
            Some(Protocol::Http2)
        );
    }

    /// A server's SETTINGS frame, whole in the payload; not an ACK, not
    /// on a stream, not part settings, not cut.
    #[test]
    fn http2_server_preface_shape() {
        // grpc C-core's first write (lab capture): SETTINGS + WINDOW_UPDATE.
        let grpc = b"\x00\x00\x18\x04\x00\x00\x00\x00\x00\
            \x00\x04\x00\x40\x00\x00\x00\x05\x00\x40\x00\x00\x00\x06\x00\x00\x40\x00\
            \xfe\x03\x00\x00\x00\x01\x00\x00\x04\x08\x00\x00\x00\x00\x00\x00\x3f\x00\x01";
        assert!(is_http2_server_preface(grpc));
        assert!(is_http2_server_preface(
            b"\x00\x00\x00\x04\x00\x00\x00\x00\x00"
        ));
        for bad in [
            &b"\x00\x00\x00\x04\x01\x00\x00\x00\x00"[..], // ACK
            b"\x00\x00\x00\x04\x00\x00\x00\x00\x01",      // stream 1
            b"\x00\x00\x05\x04\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00", // 5 bytes
            b"\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x03", // cut
            b"\x00\x00\x00\x01\x04\x00\x00\x00\x01",      // HEADERS
            b"\x00\x00\x00\x04\x00\x00\x00",              // short
        ] {
            assert!(!is_http2_server_preface(bad), "{bad:?}");
        }
        // Not detected by content alone: the caller proves a stream start.
        assert_eq!(detect_protocol(grpc, 9443, 55840, Direction::Egress), None);
    }

    // ── HTTP/1.x ─────────────────────────────────────────────────────

    #[test]
    fn test_detect_http1_get() {
        let payload = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert_eq!(
            detect_protocol(payload, 54321, 8080, Direction::Egress),
            Some(Protocol::Http1)
        );
    }

    #[test]
    fn test_detect_http1_post() {
        let payload = b"POST /api/users HTTP/1.1\r\nContent-Length: 42\r\n\r\n";
        assert_eq!(
            detect_protocol(payload, 54321, 80, Direction::Egress),
            Some(Protocol::Http1)
        );
    }

    #[test]
    fn test_detect_http1_response() {
        let payload = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
        assert_eq!(
            detect_protocol(payload, 80, 54321, Direction::Ingress),
            Some(Protocol::Http1)
        );
    }

    // ── MySQL ────────────────────────────────────────────────────────

    #[test]
    fn test_detect_mysql_greeting() {
        // MySQL greeting: length(3) + seq_id(0x00) + protocol_version(0x0a) + server version...
        let mut payload = vec![0u8; 64];
        // 3-byte length (little-endian), say 58 bytes
        payload[0] = 58;
        payload[1] = 0;
        payload[2] = 0;
        // seq_id = 0
        payload[3] = 0x00;
        // protocol_version = 10 (0x0a)
        payload[4] = 0x0a;
        // Server version string "8.0.32\0"
        let ver = b"8.0.32\0";
        payload[5..5 + ver.len()].copy_from_slice(ver);

        assert_eq!(
            detect_protocol(&payload, 54321, 3306, Direction::Ingress),
            Some(Protocol::Mysql)
        );
    }

    // ── PostgreSQL ───────────────────────────────────────────────────

    #[test]
    fn test_detect_postgres_ssl_request() {
        // SSLRequest: length=8, code=80877103
        let mut payload = [0u8; 8];
        payload[0..4].copy_from_slice(&8u32.to_be_bytes());
        payload[4..8].copy_from_slice(&80877103u32.to_be_bytes());
        assert_eq!(
            detect_protocol(&payload, 54321, 5432, Direction::Egress),
            Some(Protocol::Postgres)
        );
    }

    #[test]
    fn test_detect_postgres_startup() {
        // StartupMessage: length=some, code=196608 (v3.0)
        let mut payload = vec![0u8; 64];
        payload[0..4].copy_from_slice(&64u32.to_be_bytes());
        payload[4..8].copy_from_slice(&196608u32.to_be_bytes());
        assert_eq!(
            detect_protocol(&payload, 54321, 5432, Direction::Egress),
            Some(Protocol::Postgres)
        );
    }

    #[test]
    fn test_detect_postgres_backend_ready() {
        // ReadyForQuery: 'Z' + length(5) + status('I')
        let payload = [b'Z', 0, 0, 0, 5, b'I'];
        assert_eq!(
            detect_protocol(&payload, 5432, 54321, Direction::Ingress),
            Some(Protocol::Postgres)
        );
    }

    // ── Redis ────────────────────────────────────────────────────────

    #[test]
    fn test_detect_redis_simple_string() {
        let payload = b"+OK\r\n";
        assert_eq!(
            detect_protocol(payload, 6379, 54321, Direction::Ingress),
            Some(Protocol::Redis)
        );
    }

    #[test]
    fn test_detect_redis_array() {
        let payload = b"*2\r\n$3\r\nGET\r\n$5\r\nmykey\r\n";
        assert_eq!(
            detect_protocol(payload, 54321, 6379, Direction::Egress),
            Some(Protocol::Redis)
        );
    }

    #[test]
    fn test_detect_redis_error() {
        let payload = b"-ERR unknown command\r\n";
        assert_eq!(
            detect_protocol(payload, 6379, 54321, Direction::Ingress),
            Some(Protocol::Redis)
        );
    }

    // ── Port fallback ────────────────────────────────────────────────

    #[test]
    fn test_detect_port_fallback_mysql() {
        // Binary data that doesn't match any magic bytes, but port hint works
        let payload = [0xFF, 0xFE, 0xFD, 0xFC, 0xFB];
        assert_eq!(
            detect_protocol(&payload, 54321, 3306, Direction::Egress),
            Some(Protocol::Mysql)
        );
    }

    #[test]
    fn test_detect_port_fallback_postgres() {
        let payload = [0xFF, 0xFE, 0xFD, 0xFC, 0xFB];
        assert_eq!(
            detect_protocol(&payload, 54321, 5432, Direction::Egress),
            Some(Protocol::Postgres)
        );
    }

    #[test]
    fn test_detect_port_fallback_redis() {
        let payload = [0xFF, 0xFE, 0xFD, 0xFC, 0xFB];
        assert_eq!(
            detect_protocol(&payload, 54321, 6379, Direction::Egress),
            Some(Protocol::Redis)
        );
    }

    #[test]
    fn test_detect_port_fallback_grpc() {
        let payload = [0xFF, 0xFE, 0xFD, 0xFC, 0xFB];
        assert_eq!(
            detect_protocol(&payload, 54321, 50051, Direction::Egress),
            Some(Protocol::Grpc)
        );
    }

    #[test]
    fn test_detect_port_fallback_http() {
        let payload = [0xFF, 0xFE, 0xFD, 0xFC, 0xFB];
        assert_eq!(
            detect_protocol(&payload, 54321, 80, Direction::Egress),
            Some(Protocol::Http1)
        );
    }

    // ── Unknown ──────────────────────────────────────────────────────

    #[test]
    fn test_detect_unknown() {
        let payload = [0xFF, 0xFE, 0xFD, 0xFC, 0xFB];
        assert_eq!(
            detect_protocol(&payload, 54321, 12345, Direction::Egress),
            None
        );
    }

    #[test]
    fn test_detect_empty_payload() {
        assert_eq!(detect_protocol(&[], 54321, 80, Direction::Egress), None);
    }

    /// Codex R12 #1: a TLS key on port 53 is never DNS; other port
    /// fallbacks are unchanged.
    #[test]
    fn test_tls_key_is_never_dns() {
        let p = b"\x00\x1d\x12\x34\x01\x00";
        assert_eq!(
            detect_protocol(p, 40000, 53, Direction::Egress),
            Some(Protocol::Dns)
        );
        assert_eq!(detect_tls_protocol(p, 40000, 53, Direction::Egress), None);
        assert_eq!(detect_tls_protocol(p, 53, 40000, Direction::Ingress), None);
        assert_eq!(
            detect_tls_protocol(p, 40000, 6379, Direction::Egress),
            Some(Protocol::Redis)
        );
    }

    /// Audit L1: content names a side only where one side alone sends it.
    /// PostgreSQL `E` `D` `C` `S` are frontend Execute, Describe, Close,
    /// Sync as well as backend messages: they leave the side to the
    /// socket's role.
    #[test]
    fn sides_are_named_only_by_one_sided_content() {
        let pg = |t: u8| {
            let mut m = vec![t];
            m.extend_from_slice(&9u32.to_be_bytes());
            m.extend_from_slice(b"\0\0\0\0\0");
            m
        };
        for t in [b'E', b'D', b'C', b'S'] {
            assert_eq!(
                sent_by_client(Protocol::Postgres, &pg(t)),
                None,
                "{}",
                t as char
            );
        }
        for t in [b'R', b'K', b'Z', b'T', b'N'] {
            assert_eq!(sent_by_client(Protocol::Postgres, &pg(t)), Some(false));
        }
        assert_eq!(sent_by_client(Protocol::Redis, b"+PONG\r\n"), Some(false));
        assert_eq!(
            sent_by_client(Protocol::Http1, b"GET / HTTP/1.1\r\n"),
            Some(true)
        );
    }
}
