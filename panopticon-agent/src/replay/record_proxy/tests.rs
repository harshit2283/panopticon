use std::future::pending;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use panopticon_common::{TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_RST, TCP_FLAG_SYN};
use socket2::SockRef;
use tokio::net::TcpSocket;

use super::*;
use crate::config::{AgentConfig, PrivacyGate, PrivacyMode};
use crate::pipeline::{Pipeline, Shared};
use crate::replay::read_capture_file;

const EMAIL: &str = "nira.voss@example.com";
const CARD: &str = "4242424242424242";
const RESPONSE: &[u8] = b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok";

fn request() -> Vec<u8> {
    let body = format!(r#"{{"email":"{EMAIL}","card":"{CARD}"}}"#);
    format!(
        "POST /orders HTTP/1.1\r\nHost: demo.example.com\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn test_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "panopticon-record-proxy-{}-{name}",
        std::process::id()
    ));
    std::fs::create_dir(&dir).unwrap();
    dir
}

async fn assert_redacted_post(events: &[DataEvent], dir: &Path) {
    let output = dir.join("replay.jsonl");
    let config = AgentConfig {
        json_export_path: Some(output.to_str().unwrap().to_owned()),
        ..AgentConfig::default()
    };
    let shared =
        Shared::for_replay(config, Arc::new(PrivacyGate::new(PrivacyMode::Redacted))).unwrap();
    let pipeline = Pipeline::build(&shared).unwrap();
    pipeline.replay(events).await;
    pipeline.shutdown().await;

    let jsonl = std::fs::read_to_string(output).unwrap();
    let mut rows = jsonl.lines();
    let row: serde_json::Value =
        serde_json::from_str(rows.next().expect("one HTTP record")).unwrap();
    assert!(rows.next().is_none(), "{jsonl}");
    assert_eq!(row["protocol"], "http1");
    assert_eq!(row["method"], "POST");
    assert_eq!(row["status"], 201);
    let body = row["request_body"].as_str().expect("redacted request body");
    assert!(body.contains("<EMAIL>"), "{body}");
    assert!(body.contains("<CREDIT_CARD>"), "{body}");
    assert!(!jsonl.contains(EMAIL) && !jsonl.contains(CARD), "{jsonl}");
}

#[tokio::test]
async fn loopback_events_replay_redacted() {
    let dir = test_dir("events");
    let mut tcp = TcpEvents::new(1, (0x7f00_0001, 49000), (0x7f00_0001, 49100));
    let mut events = Vec::from(tcp.handshake());
    events.extend([
        tcp.data(true, &request()),
        tcp.fin(true),
        tcp.data(false, RESPONSE),
        tcp.fin(false),
        tcp.ack(true),
    ]);
    let mut capture = CaptureWriter::new(Vec::new(), 0).unwrap();
    for (n, mut event) in events.into_iter().enumerate() {
        event.timestamp_ns = n as u64 + 1;
        capture.write_event(&event).unwrap();
    }
    let bytes = capture.into_bytes().unwrap();
    let events = super::super::CaptureReader::new(bytes.as_slice())
        .unwrap()
        .read_all()
        .unwrap();
    assert_redacted_post(&events, &dir).await;
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn records_loopback_post_and_replays_redacted() {
    let dir = test_dir("socket");
    let out = dir.join("proxy.pncap");
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let SocketAddr::V4(upstream_v4) = upstream_addr else {
        unreachable!()
    };
    let request = request();
    let serve = async {
        let (mut socket, _) = upstream.accept().await.unwrap();
        let mut received = Vec::new();
        socket.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, request);
        socket.write_all(RESPONSE).await.unwrap();
        socket.shutdown().await.unwrap();
    };
    let send = async {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let client_addr = client.local_addr().unwrap();
        client.write_all(&request).await.unwrap();
        client.shutdown().await.unwrap();
        let mut received = Vec::new();
        client.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, RESPONSE);
        client_addr
    };
    let ((), client_addr, recording) = timeout(Duration::from_secs(10), async {
        tokio::join!(
            serve,
            send,
            record(
                proxy,
                upstream_v4,
                out.to_str().unwrap(),
                1,
                Duration::from_secs(5),
                pending(),
            )
        )
    })
    .await
    .expect("complete the proxied exchange");
    recording.unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&out).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let (header, events) = read_capture_file(&out).unwrap();
    assert_eq!(
        (events[0].src_addr, events[0].src_port),
        endpoint(client_addr).unwrap()
    );
    assert_eq!(
        (events[0].dst_addr, events[0].dst_port),
        endpoint(upstream_addr).unwrap()
    );
    assert!(header.timestamp_ns > 0 && header.timestamp_ns <= events[0].timestamp_ns);
    assert!(
        events
            .windows(2)
            .all(|pair| pair[0].timestamp_ns <= pair[1].timestamp_ns)
    );
    assert_redacted_post(&events, &dir).await;
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn transport_failures_end_only_the_current_connection() {
    let dir = test_dir("transport-failures");
    let out = dir.join("proxy.pncap");
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    // Pick an upstream port and close it, so the first connect is refused; the
    // port is bound again below for the later connections. A socket bound but
    // not listening is not enough: macOS drops a SYN to it (no reset), so the
    // proxy's connect would wait out its timeout instead of being refused.
    let SocketAddr::V4(upstream_addr) = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
    else {
        unreachable!()
    };
    let exercise = async {
        let mut refused = TcpStream::connect(proxy_addr).await.unwrap();
        assert_eq!(refused.read_to_end(&mut Vec::new()).await.unwrap(), 0);
        let (_, events) = read_capture_file(&out).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].tcp_flags, TCP_FLAG_SYN);
        assert_eq!(events[1].tcp_flags, TCP_FLAG_RST | TCP_FLAG_ACK);
        assert_eq!(events[1].src_port, upstream_addr.port());
        assert_eq!(events[1].tcp_seq, 0);
        assert_eq!(events[1].tcp_ack, events[0].tcp_seq + 1);

        let upstream = TcpSocket::new_v4().unwrap();
        upstream.set_reuseaddr(true).unwrap();
        upstream.bind(upstream_addr.into()).unwrap();
        let upstream = upstream.listen(1).unwrap();
        let mut reset = TcpStream::connect(proxy_addr).await.unwrap();
        let reset_addr = reset.local_addr().unwrap();
        let (mut server, _) = upstream.accept().await.unwrap();
        reset.write_all(b"x").await.unwrap();
        assert_eq!(server.read_u8().await.unwrap(), b'x');
        SockRef::from(&reset)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
        drop(reset);
        assert_eq!(server.read_to_end(&mut Vec::new()).await.unwrap(), 0);
        let (_, events) = read_capture_file(&out).unwrap();
        let last = events.last().unwrap();
        assert_eq!(last.socket_cookie, 2);
        assert_eq!(last.tcp_flags, TCP_FLAG_RST | TCP_FLAG_ACK);
        assert_eq!(last.src_port, reset_addr.port());
        assert_eq!(last.tcp_seq, 101);

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let (mut server, _) = upstream.accept().await.unwrap();
        client.shutdown().await.unwrap();
        assert_eq!(server.read_to_end(&mut Vec::new()).await.unwrap(), 0);
        server.write_all(b"ok").await.unwrap();
        server.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"ok");
    };
    let ((), recording) = timeout(Duration::from_secs(10), async {
        tokio::join!(
            exercise,
            record(
                proxy,
                upstream_addr,
                out.to_str().unwrap(),
                3,
                Duration::from_secs(5),
                pending()
            )
        )
    })
    .await
    .expect("relay all three connections");
    recording.unwrap();
    let (_, events) = read_capture_file(&out).unwrap();
    let mut third = events.iter().filter(|event| event.socket_cookie == 3);
    assert_eq!(
        third
            .clone()
            .filter(|event| event.tcp_flags & TCP_FLAG_FIN != 0)
            .count(),
        2
    );
    assert_eq!(third.next_back().unwrap().tcp_flags, TCP_FLAG_ACK);
    std::fs::remove_dir_all(dir).unwrap();
}
