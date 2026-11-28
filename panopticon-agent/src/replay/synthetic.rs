//! Write an invented PNCAP v4 capture for demos and tests, using no live traffic.
//!
//! From the workspace root, regenerate and validate it with:
//! `cargo test -p panopticon-agent replay::synthetic::generate -- --exact --nocapture`.
//! Set `PANOPTICON_SYNTHETIC_DIR` to choose the output directory; the default is
//! `<workspace>/target/synthetic`. Each run replaces `demo.pncap` and `replay.jsonl`.
//! The capture has fixed payloads and timestamps; the JSONL comes from the real
//! replay pipeline in redacted mode. It does not establish masking of every field.

use std::path::{Path, PathBuf};
use std::sync::{Arc, atomic::Ordering};

use panopticon_common::scope::{ROLE_CLIENT, STREAM_OFF_UNKNOWN};
use panopticon_common::{
    DataEvent, Direction, EventType, TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_SYN,
};

use super::{CaptureReader, CaptureWriter};
use crate::config::{AgentConfig, PrivacyGate, PrivacyMode};
use crate::pipeline::{Pipeline, Shared};

type Endpoint = (u32, u16);

fn packet(
    cookie: u64,
    from: Endpoint,
    to: Endpoint,
    client: bool,
    proto: u8,
    data: &[u8],
) -> DataEvent {
    // SAFETY: zero is valid for every DataEvent enum; zero the unused payload too.
    let mut e: DataEvent = unsafe { std::mem::zeroed() };
    assert!(data.len() <= e.payload.len());
    e.event_type = EventType::TcPacket;
    e.direction = if client {
        Direction::Egress
    } else {
        Direction::Ingress
    };
    (e.src_addr, e.src_port, e.dst_addr, e.dst_port) = (from.0, from.1, to.0, to.1);
    e.socket_cookie = cookie;
    e.cgroup_id = 17;
    e.pid = 4242;
    e.tgid = 4242;
    e.owner_tgid = 4242;
    e.scope_gen = 1;
    e.role = ROLE_CLIENT;
    e.stream_off = STREAM_OFF_UNKNOWN;
    e.ip_proto = proto;
    e.payload_len = data.len() as u32;
    e.orig_len = e.payload_len;
    e.payload[..data.len()].copy_from_slice(data);
    e
}

fn tcp(
    out: &mut Vec<DataEvent>,
    cookie: u64,
    cli: Endpoint,
    srv: Endpoint,
    messages: &[(bool, Vec<u8>)],
) {
    let (mut cseq, mut sseq) = (100u32, 900u32);
    let mut syn = packet(cookie, cli, srv, true, 6, b"");
    (syn.tcp_seq, syn.tcp_flags) = (cseq - 1, TCP_FLAG_SYN);
    out.push(syn);
    let mut synack = packet(cookie, srv, cli, false, 6, b"");
    (synack.tcp_seq, synack.tcp_ack, synack.tcp_flags) =
        (sseq - 1, cseq, TCP_FLAG_SYN | TCP_FLAG_ACK);
    out.push(synack);
    let mut ack = packet(cookie, cli, srv, true, 6, b"");
    (ack.tcp_seq, ack.tcp_ack, ack.tcp_flags) = (cseq, sseq, TCP_FLAG_ACK);
    out.push(ack);
    for (client, data) in messages {
        let (from, to, seq, other, base) = if *client {
            (cli, srv, &mut cseq, sseq, 100)
        } else {
            (srv, cli, &mut sseq, cseq, 900)
        };
        let mut e = packet(cookie, from, to, *client, 6, data);
        (e.tcp_seq, e.tcp_ack, e.tcp_flags) = (*seq, other, TCP_FLAG_ACK | 0x08);
        e.stream_off = (*seq - base) as u64;
        *seq += data.len() as u32;
        out.push(e);
    }
    for (client, flags) in [
        (true, TCP_FLAG_FIN | TCP_FLAG_ACK),
        (false, TCP_FLAG_FIN | TCP_FLAG_ACK),
        (true, TCP_FLAG_ACK),
    ] {
        let (from, to, seq, other) = if client {
            (cli, srv, &mut cseq, sseq)
        } else {
            (srv, cli, &mut sseq, cseq)
        };
        let mut e = packet(cookie, from, to, client, 6, b"");
        (e.tcp_seq, e.tcp_ack, e.tcp_flags) = (*seq, other, flags);
        if flags & TCP_FLAG_FIN != 0 {
            *seq += 1;
        }
        out.push(e);
    }
}

fn pg(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut b = vec![kind];
    b.extend_from_slice(&(4u32 + body.len() as u32).to_be_bytes());
    b.extend_from_slice(body);
    b
}

fn resp(parts: &[&str]) -> Vec<u8> {
    let mut b = format!("*{}\r\n", parts.len());
    for part in parts {
        b.push_str(&format!("${}\r\n{part}\r\n", part.len()));
    }
    b.into_bytes()
}

fn events() -> Vec<DataEvent> {
    let mut out = Vec::new();
    // A visitor resolves the fictional order service, submits order 7, then
    // the service caches a contact and reads the fictional visitor directory.
    let visitor = 0xc000_020a; // 192.0.2.10
    let service = 0xc633_6414; // 198.51.100.20
    let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    q.extend_from_slice(b"\x06orders\x07example\x04test\0\0\x01\0\x01");
    let mut a = q.clone();
    a[2..4].copy_from_slice(&[0x81, 0x80]);
    a[6..8].copy_from_slice(&1u16.to_be_bytes());
    a.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 20]);
    let (cli, dns) = ((visitor, 40000), (0xc000_0235, 53));
    out.push(packet(1001, cli, dns, true, 17, &q));
    out.push(packet(1001, dns, cli, false, 17, &a));

    // 4242 4242 4242 4242 is the widely documented Stripe test number and passes Luhn.
    let body = br#"{"order":7,"name":"Nira Voss","email":"nira.voss@example.com","phone":"+1-202-555-0147","card":"4242424242424242"}"#;
    let mut request = format!("POST /orders HTTP/1.1\r\nHost: orders.example.test\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    request.extend_from_slice(body);
    let reply = b"{\"order\":7,\"state\":\"accepted\"}";
    let mut response = format!(
        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        reply.len()
    )
    .into_bytes();
    response.extend_from_slice(reply);
    let split = request.len() - 24;
    tcp(
        &mut out,
        1002,
        (visitor, 40001),
        (service, 8080),
        &[
            (true, request[..split].to_vec()),
            (true, request[split..].to_vec()),
            (false, response),
        ],
    );

    let contact = "nira.voss@example.com";
    tcp(
        &mut out,
        1003,
        (service, 40002),
        (0xcb00_711e, 6379),
        &[
            (true, resp(&["SET", "order:7:contact", contact])),
            (false, b"+OK\r\n".to_vec()),
            (true, resp(&["GET", "order:7:contact"])),
            (
                false,
                format!("${}\r\n{contact}\r\n", contact.len()).into_bytes(),
            ),
        ],
    );

    let params = b"user\0demo_reader\0database\0visitor_demo\0\0";
    let mut startup = (8u32 + params.len() as u32).to_be_bytes().to_vec();
    startup.extend_from_slice(&196608u32.to_be_bytes());
    startup.extend_from_slice(params);
    let mut auth = pg(b'R', &0u32.to_be_bytes());
    auth.extend(pg(b'Z', b"I"));
    let names = ["name", "email", "phone"];
    let values = ["Tavi Quill", "tavi.quill@example.org", "+1-202-555-0186"];
    let mut description = 3u16.to_be_bytes().to_vec();
    let mut row = 3u16.to_be_bytes().to_vec();
    for (name, value) in names.iter().zip(values) {
        description.extend_from_slice(name.as_bytes());
        description.push(0);
        description.extend_from_slice(&0u32.to_be_bytes()); // table OID
        description.extend_from_slice(&0u16.to_be_bytes()); // attribute number
        description.extend_from_slice(&25u32.to_be_bytes()); // text OID
        description.extend_from_slice(&(-1i16).to_be_bytes()); // variable type size
        description.extend_from_slice(&(-1i32).to_be_bytes()); // type modifier
        description.extend_from_slice(&0u16.to_be_bytes()); // text format
        row.extend_from_slice(&(value.len() as u32).to_be_bytes());
        row.extend_from_slice(value.as_bytes());
    }
    let mut result = pg(b'T', &description);
    result.extend(pg(b'D', &row));
    result.extend(pg(b'C', b"SELECT 1\0"));
    result.extend(pg(b'Z', b"I"));
    tcp(
        &mut out,
        1004,
        (service, 40003),
        (0xcb00_7128, 5432),
        &[
            (true, startup),
            (false, auth),
            (
                true,
                pg(
                    b'Q',
                    b"SELECT name, email, phone FROM visitors WHERE id = 7\0",
                ),
            ),
            (false, result),
        ],
    );
    for (n, e) in out.iter_mut().enumerate() {
        e.timestamp_ns = 1_000_000_000 + n as u64 * 10_000_000;
    }
    out
}

#[tokio::test]
async fn generate() {
    let events = events();
    assert_eq!(
        events.len(),
        31,
        "three TCP conversations and one DNS exchange"
    );
    let dir = std::env::var_os("PANOPTICON_SYNTHETIC_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/synthetic"));
    std::fs::create_dir_all(&dir).unwrap();
    let mut writer = CaptureWriter::new(Vec::new(), 1_000_000_000).unwrap();
    for event in &events {
        writer.write_event(event).unwrap();
    }
    let bytes = writer.into_bytes().unwrap();
    let capture = dir.join("demo.pncap");
    std::fs::write(&capture, &bytes).unwrap();
    let mut reader = CaptureReader::new(std::fs::File::open(capture).unwrap()).unwrap();
    assert_eq!(reader.header().version, 4);
    assert_eq!(reader.header().event_count, 31);
    let read = reader.read_all().unwrap();
    assert_eq!(reader.events_read(), 31);
    assert_eq!(bytes.len(), 26 + 31 * super::CAPTURE_RECORD_BYTES);
    let mut roundtrip = CaptureWriter::new(Vec::new(), 1_000_000_000).unwrap();
    for event in &read {
        assert!(
            event.payload[event.payload_len as usize..]
                .iter()
                .all(|b| *b == 0)
        );
        roundtrip.write_event(event).unwrap();
    }
    assert_eq!(bytes, roundtrip.into_bytes().unwrap());
    println!(
        "capture version=4 events={} bytes={} DataEvent={}",
        read.len(),
        bytes.len(),
        std::mem::size_of::<DataEvent>()
    );

    let output = dir.join("replay.jsonl");
    let cfg = AgentConfig {
        json_export_path: Some(output.to_str().unwrap().to_owned()),
        ..AgentConfig::default()
    };
    let shared =
        Shared::for_replay(cfg, Arc::new(PrivacyGate::new(PrivacyMode::Redacted))).unwrap();
    let pipeline = Pipeline::build(&shared).unwrap();
    let start = std::time::Instant::now();
    pipeline.replay(&read).await;
    pipeline.shutdown().await;
    let replay_elapsed = start.elapsed();
    let out = std::fs::read_to_string(output).unwrap();
    println!("production JSONL:\n{out}");
    let rows: Vec<serde_json::Value> = out
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(rows.len(), 5);
    for (protocol, count) in [("dns", 1), ("http1", 1), ("redis", 2), ("postgres", 1)] {
        assert_eq!(
            rows.iter().filter(|r| r["protocol"] == protocol).count(),
            count,
            "{protocol}"
        );
    }
    let http = rows.iter().find(|r| r["protocol"] == "http1").unwrap();
    assert_eq!(http["method"], "POST");
    assert_eq!(http["status"], 201);
    for category in ["Email", "PhoneUs", "CreditCard"] {
        assert!(
            http["pii"]["entities"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["category"] == category),
            "missing {category}"
        );
    }
    for raw in [
        "nira.voss@example.com",
        "+1-202-555-0147",
        "4242424242424242",
        "tavi.quill@example.org",
    ] {
        assert!(!out.contains(raw), "raw PII in redacted output: {raw}");
    }
    let pg = rows.iter().find(|r| r["protocol"] == "postgres").unwrap();
    assert_eq!(pg["method"], "SELECT");
    assert_eq!(pg["status"], 0);
    assert!(
        pg.get("pii").is_none(),
        "the baseline discards result-row values"
    );
    let stats = &shared.stats;
    println!(
        "pipeline processed={} pii_detections={} parser_errors={} worker_panics={} truncated={} ignored={} reorder_gaps={} export_drops={} replay_shutdown_elapsed={:.6}s",
        stats.events_processed.load(Ordering::Relaxed),
        stats.pii_detections.load(Ordering::Relaxed),
        stats.drops_parser_error.load(Ordering::Relaxed),
        stats.worker_panics.load(Ordering::Relaxed),
        stats.truncated_events.load(Ordering::Relaxed),
        stats.tcp_segments_ignored.load(Ordering::Relaxed),
        stats.tcp_reorder_gaps.load(Ordering::Relaxed),
        stats.drops_export_full.load(Ordering::Relaxed),
        replay_elapsed.as_secs_f64()
    );
    assert_eq!(stats.events_processed.load(Ordering::Relaxed), 31);
    assert_eq!(stats.pii_detections.load(Ordering::Relaxed), 5);
    for n in [
        &stats.drops_parser_error,
        &stats.worker_panics,
        &stats.truncated_events,
        &stats.tcp_segments_ignored,
        &stats.tcp_reorder_gaps,
        &stats.drops_export_full,
    ] {
        assert_eq!(n.load(Ordering::Relaxed), 0);
    }
}
