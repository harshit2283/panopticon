//! Convert a PNCAP raw capture (`--capture-raw`) into a classic pcap file
//! that Wireshark and tshark open directly
//! (`panopticon-agent --privacy-mode full --decode-capture dump.pncap --pcap dump.pcap`).
//!
//! Events carry L7 payload only, so every packet gets synthesized IPv4 and
//! TCP (or UDP) headers from the event's addresses, ports and direction
//! (LINKTYPE_RAW). TCP sequence numbers run per flow and direction, advanced
//! by each event's original length: "Follow TCP stream" shows the payload in
//! order and a truncated capture shows up as missing bytes, not garbage.
//! (The packets' own numbers are not used: with no SYN in the file, a later
//! connection on the same addresses would start at an unrelated number and
//! tshark would not dissect it.)
//!
//! When both sockets of a TCP connection are on the node (loopback, or a
//! pod talking to a pod or host process), the agent captures every segment
//! twice: leaving the sender's socket and arriving at the receiver's. Two
//! sockets reporting the same segment (addresses, `tcp_seq`, length)
//! are the two views of one connection, and only one view is written, both
//! directions: the one with more captured payload bytes, the client's on a
//! tie. A connection is then one valid TCP stream, in the order its socket
//! saw it (the capture keeps each socket's records in order, not the two
//! sockets' relative order). Bytes only the other socket captured (its view
//! lost fewer records) are left out of the pcap; the capture and its JSON
//! decode keep both views. UDP datagrams carry no sequence number and are
//! written as captured, once per socket.
//!
//! TLS plaintext from the uprobes appears as cleartext streams:
//! - packets of a connection whose plaintext was captured are dropped (they
//!   are its ciphertext), and when both ends of one connection run on the
//!   node only the server's view (the lower port's) is kept: the other is
//!   the same bytes again;
//! - a TLS connection whose socket addresses were never seen gets stand-in
//!   endpoints `127.0.0.1:<port> -> 127.0.0.2:443`, the port derived from the
//!   process and connection.
//!
//! Timestamps are the kernel's monotonic clock (time since boot), so
//! Wireshark shows dates in January 1970.

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};

use anyhow::{Context, Result};
use panopticon_common::scope::ROLE_CLIENT;
use panopticon_common::{DataEvent, Direction, EventType};

use crate::replay::CaptureReader;

const LINKTYPE_RAW: u32 = 101;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

type Endpoint = (u32, u16);
type Flow = (Endpoint, Endpoint);
/// A captured TCP segment: (sender, receiver), SEG.SEQ, captured bytes.
type Segment = (Flow, u32, u32);

/// Segments per socket remembered to recognize the other socket's view of
/// the same connection: every segment of a view is looked up, so one shared
/// segment among the first ones of either view pairs them.
const PAIR_SAMPLE: u8 = 32;

/// What `convert` wrote and left out.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Converted {
    /// Packets written.
    pub packets: u64,
    /// Records left out as the second view of a node-local connection: the
    /// other socket's packets of a TCP connection captured at both ends, or
    /// the client's plaintext of a TLS connection whose server is on the
    /// node too.
    pub duplicates: u64,
    /// Records left out otherwise: no payload, or ciphertext of a TLS
    /// connection whose plaintext is written.
    pub skipped: u64,
}

/// `convert_file` writes the pcap owner-only: it holds decrypted payloads.
pub fn convert_file(input: &str, output: &str) -> Result<Converted> {
    let open = || {
        std::fs::File::open(input)
            .map(io::BufReader::new)
            .with_context(|| format!("cannot open capture {input}"))
    };
    let out = super::open_private(output, false)?;
    convert(open()?, open()?, io::BufWriter::new(out))
}

/// Read the capture twice (`first` to learn TLS connections' addresses and
/// which socket's view of each node-local TCP connection to write, `second`
/// to write) and write pcap to `out`.
pub fn convert<R: Read, W: Write>(first: R, second: R, out: W) -> Result<Converted> {
    let mut plan = Plan::default();
    for_each_event(first, |e| plan.observe(e))?;
    plan.pick_views();
    let mut pcap = PcapWriter::new(out)?;
    let mut done = Converted::default();
    for_each_event(second, |e| match plan.endpoints(e) {
        Emit::Packet(src, dst) => pcap.packet(e, src, dst),
        Emit::Duplicate => {
            done.duplicates += 1;
            Ok(())
        }
        Emit::Skip => {
            done.skipped += 1;
            Ok(())
        }
    })?;
    pcap.out.flush()?;
    done.packets = pcap.records;
    Ok(done)
}

/// What to do with one event.
enum Emit {
    /// Write it from sender to receiver.
    Packet(Endpoint, Endpoint),
    /// Another socket's view of the same bytes is written.
    Duplicate,
    Skip,
}

/// The segment a TCP packet event carries, or None for anything else.
fn tcp_segment(e: &DataEvent) -> Option<Segment> {
    (e.event_type == EventType::TcPacket && e.ip_proto == IPPROTO_TCP && e.payload_len > 0).then(
        || {
            let flow = ((e.src_addr, e.src_port), (e.dst_addr, e.dst_port));
            (flow, e.tcp_seq, e.payload_len)
        },
    )
}

/// One socket's view of a TCP connection.
#[derive(Default)]
struct TcpView {
    /// Captured payload bytes.
    bytes: u64,
    client: bool,
    /// Segments of it in `Plan::tcp_seen`.
    sampled: u8,
    /// The other socket of the same connection, when both were captured.
    peer: Option<u64>,
}

fn for_each_event<R: Read>(
    input: R,
    mut f: impl FnMut(&DataEvent) -> io::Result<()>,
) -> Result<()> {
    let mut reader = CaptureReader::new(input).context("not a Panopticon capture (PNCAP)")?;
    loop {
        match reader.read_event() {
            Ok(Some(event)) => f(&event)?,
            Ok(None) => return Ok(()),
            // The agent stopped mid-record.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e).context("invalid capture record"),
        }
    }
}

fn unordered(a: Endpoint, b: Endpoint) -> Flow {
    if a <= b { (a, b) } else { (b, a) }
}

/// (local, remote) of a TLS event that carries addresses.
fn tls_local_remote(e: &DataEvent) -> Option<Flow> {
    if e.src_addr == 0 && e.dst_addr == 0 {
        return None;
    }
    let (src, dst) = ((e.src_addr, e.src_port), (e.dst_addr, e.dst_port));
    Some(match e.direction {
        Direction::Egress => (src, dst),
        Direction::Ingress => (dst, src),
    })
}

/// Addresses of one library connection object over time: allocators reuse
/// `SSL*` pointers, so one key can stand for several connections in turn.
#[derive(Default)]
struct TlsConn {
    /// (local, remote) of each successive connection, in capture order.
    addrs: VecDeque<Flow>,
    /// The second pass is inside the front connection (saw its addresses).
    inside: bool,
}

/// What the first pass learns about TLS connections.
#[derive(Default)]
struct Plan {
    /// (pid, library connection) -> its connections' addresses.
    tls: HashMap<(u32, u64), TlsConn>,
    /// Address pair -> (pid, its local port): the process whose plaintext
    /// view is written.
    tls_owner: HashMap<Flow, (u32, u16)>,
    /// Socket cookie -> its view of a TCP connection.
    tcp_views: HashMap<u64, TcpView>,
    /// The first `PAIR_SAMPLE` segments of each view -> its socket cookie.
    tcp_seen: HashMap<Segment, u64>,
    /// Sockets whose view is left out: the other view of their connection
    /// is written.
    tcp_dropped: std::collections::HashSet<u64>,
}

impl Plan {
    fn observe(&mut self, e: &DataEvent) -> io::Result<()> {
        if let Some(seg) = tcp_segment(e) {
            let cookie = e.socket_cookie;
            let other = self.tcp_seen.get(&seg).copied();
            let view = self.tcp_views.entry(cookie).or_default();
            view.bytes += u64::from(e.payload_len);
            view.client |= e.role == ROLE_CLIENT;
            match other {
                Some(other) if other != cookie => {
                    view.peer.get_or_insert(other);
                    self.tcp_views
                        .entry(other)
                        .or_default()
                        .peer
                        .get_or_insert(cookie);
                }
                Some(_) => {}
                None if view.sampled < PAIR_SAMPLE => {
                    view.sampled += 1;
                    self.tcp_seen.insert(seg, cookie);
                }
                None => {}
            }
        }
        if e.event_type == EventType::TlsData
            && let Some(lr) = tls_local_remote(e)
        {
            let conn = self.tls.entry((e.pid, e.socket_cookie)).or_default();
            if conn.addrs.back() != Some(&lr) {
                conn.addrs.push_back(lr);
            }
            // With both ends on the node, keep the server's view (the end
            // with the lower port): a client's first write on a reused
            // connection object can carry the previous connection's
            // addresses, a server's reads and writes cannot.
            let owner = self
                .tls_owner
                .entry(unordered(lr.0, lr.1))
                .or_insert((e.pid, lr.0.1));
            if owner.0 != e.pid && lr.0.1 < owner.1 {
                *owner = (e.pid, lr.0.1);
            }
        }
        Ok(())
    }

    /// Of each connection captured at both sockets, keep the view with more
    /// payload bytes, then the client's, then the older socket's.
    fn pick_views(&mut self) {
        self.tcp_seen = HashMap::new();
        let rank = |cookie: u64, v: &TcpView| (v.bytes, v.client, std::cmp::Reverse(cookie));
        for (&cookie, view) in &self.tcp_views {
            if let Some(peer) = view.peer
                && let Some(p) = self.tcp_views.get(&peer)
                && rank(cookie, view) < rank(peer, p)
            {
                self.tcp_dropped.insert(cookie);
            }
        }
    }

    /// (local, remote) for a TLS event. Addresses are only missing before a
    /// connection's first socket I/O, so an event without them after one
    /// with them starts the key's next connection.
    fn tls_endpoints(&mut self, e: &DataEvent) -> Flow {
        let conn = self.tls.entry((e.pid, e.socket_cookie)).or_default();
        match tls_local_remote(e) {
            Some(lr) => {
                while conn.addrs.len() > 1 && conn.addrs.front() != Some(&lr) {
                    conn.addrs.pop_front();
                }
                conn.inside = true;
                lr
            }
            None => {
                if conn.inside && conn.addrs.len() > 1 {
                    conn.addrs.pop_front();
                }
                conn.inside = false;
                conn.addrs.front().copied().unwrap_or_else(|| {
                    let h = fxhash::hash64(&(e.pid, e.socket_cookie));
                    (
                        (0x7F00_0001, 1024 + (h % 60_000) as u16),
                        (0x7F00_0002, 443),
                    )
                })
            }
        }
    }

    /// Whether and from whom to whom the event's payload is written.
    fn endpoints(&mut self, e: &DataEvent) -> Emit {
        if e.payload_len == 0 {
            return Emit::Skip;
        }
        match e.event_type {
            EventType::TcPacket => {
                let (src, dst) = ((e.src_addr, e.src_port), (e.dst_addr, e.dst_port));
                if self.tls_owner.contains_key(&unordered(src, dst)) {
                    return Emit::Skip;
                }
                if e.ip_proto == IPPROTO_TCP && self.tcp_dropped.contains(&e.socket_cookie) {
                    Emit::Duplicate
                } else {
                    Emit::Packet(src, dst)
                }
            }
            EventType::TlsData => {
                let (local, remote) = self.tls_endpoints(e);
                if self
                    .tls_owner
                    .get(&unordered(local, remote))
                    .is_some_and(|&(owner, _)| owner != e.pid)
                {
                    return Emit::Duplicate;
                }
                match e.direction {
                    Direction::Egress => Emit::Packet(local, remote),
                    Direction::Ingress => Emit::Packet(remote, local),
                }
            }
            _ => Emit::Skip,
        }
    }
}

struct PcapWriter<W: Write> {
    out: W,
    /// Next TCP sequence number per (sender, receiver).
    next_seq: HashMap<Flow, u32>,
    ip_id: u16,
    records: u64,
}

impl<W: Write> PcapWriter<W> {
    fn new(mut out: W) -> io::Result<Self> {
        out.write_all(&0xa1b2_c3d4u32.to_le_bytes())?;
        out.write_all(&2u16.to_le_bytes())?;
        out.write_all(&4u16.to_le_bytes())?;
        out.write_all(&0i32.to_le_bytes())?; // thiszone
        out.write_all(&0u32.to_le_bytes())?; // sigfigs
        out.write_all(&65_535u32.to_le_bytes())?; // snaplen
        out.write_all(&LINKTYPE_RAW.to_le_bytes())?;
        Ok(Self {
            out,
            next_seq: HashMap::new(),
            ip_id: 0,
            records: 0,
        })
    }

    fn packet(&mut self, e: &DataEvent, src: Endpoint, dst: Endpoint) -> io::Result<()> {
        let payload = e.payload_bytes();
        let orig_payload = (e.orig_len as usize).max(payload.len());
        let udp = e.event_type == EventType::TcPacket && e.ip_proto == IPPROTO_UDP;
        let l4_len = if udp { 8 } else { 20 };

        let mut pkt = Vec::with_capacity(20 + l4_len + payload.len());
        let total = (20 + l4_len + payload.len()) as u16;
        self.ip_id = self.ip_id.wrapping_add(1);
        pkt.extend_from_slice(&[0x45, 0]);
        pkt.extend_from_slice(&total.to_be_bytes());
        pkt.extend_from_slice(&self.ip_id.to_be_bytes());
        pkt.extend_from_slice(&[0x40, 0, 64, if udp { IPPROTO_UDP } else { IPPROTO_TCP }]);
        pkt.extend_from_slice(&[0, 0]); // header checksum, below
        pkt.extend_from_slice(&src.0.to_be_bytes());
        pkt.extend_from_slice(&dst.0.to_be_bytes());
        let ip_sum = checksum(&pkt[..20], 0);
        pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());

        pkt.extend_from_slice(&src.1.to_be_bytes());
        pkt.extend_from_slice(&dst.1.to_be_bytes());
        if udp {
            pkt.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
            pkt.extend_from_slice(&[0, 0]); // optional for IPv4
            pkt.extend_from_slice(payload);
        } else {
            let seq = *self.next_seq.get(&(src, dst)).unwrap_or(&1);
            let ack = *self.next_seq.get(&(dst, src)).unwrap_or(&1);
            self.next_seq
                .insert((src, dst), seq.wrapping_add(orig_payload as u32));
            pkt.extend_from_slice(&seq.to_be_bytes());
            pkt.extend_from_slice(&ack.to_be_bytes());
            pkt.extend_from_slice(&[0x50, 0x18]); // 20-byte header; PSH|ACK
            pkt.extend_from_slice(&65_535u16.to_be_bytes()); // window
            pkt.extend_from_slice(&[0, 0, 0, 0]); // checksum, urgent pointer
            pkt.extend_from_slice(payload);
            // Pseudo-header: addresses, protocol, TCP length.
            let mut pseudo = [0u8; 12];
            pseudo[..4].copy_from_slice(&src.0.to_be_bytes());
            pseudo[4..8].copy_from_slice(&dst.0.to_be_bytes());
            pseudo[9] = IPPROTO_TCP;
            pseudo[10..].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
            let tcp_sum = checksum(&pkt[20..], sum16(&pseudo));
            pkt[36..38].copy_from_slice(&tcp_sum.to_be_bytes());
        }

        let ts = e.timestamp_ns;
        self.out
            .write_all(&((ts / 1_000_000_000) as u32).to_le_bytes())?;
        self.out
            .write_all(&((ts % 1_000_000_000 / 1000) as u32).to_le_bytes())?;
        self.out.write_all(&(pkt.len() as u32).to_le_bytes())?;
        self.out
            .write_all(&((20 + l4_len + orig_payload) as u32).to_le_bytes())?;
        self.out.write_all(&pkt)?;
        self.records += 1;
        Ok(())
    }
}

/// One's-complement sum of big-endian 16-bit words (odd byte padded).
fn sum16(data: &[u8]) -> u32 {
    data.chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
        .sum()
}

/// Internet checksum of `data`, starting from a partial sum.
fn checksum(data: &[u8], initial: u32) -> u16 {
    let mut sum = initial + sum16(data);
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replay::CaptureWriter;

    fn event(
        kind: EventType,
        dir: Direction,
        src: Endpoint,
        dst: Endpoint,
        data: &[u8],
    ) -> DataEvent {
        // SAFETY: all-zero is valid for DataEvent (every enum has a 0 variant).
        let mut e: DataEvent = unsafe { std::mem::zeroed() };
        e.event_type = kind;
        e.direction = dir;
        e.pid = 42;
        e.socket_cookie = 7;
        (e.src_addr, e.src_port, e.dst_addr, e.dst_port) = (src.0, src.1, dst.0, dst.1);
        e.ip_proto = IPPROTO_TCP;
        e.payload[..data.len()].copy_from_slice(data);
        e.payload_len = data.len() as u32;
        e.orig_len = data.len() as u32;
        e.timestamp_ns = 1_500_000_000;
        e
    }

    struct Record {
        orig_len: u32,
        pkt: Vec<u8>,
    }

    fn convert_events(events: &[DataEvent]) -> (Vec<u8>, Vec<Record>) {
        let mut w = CaptureWriter::new(Vec::new(), 0).unwrap();
        for e in events {
            w.write_event(e).unwrap();
        }
        let capture = w.into_bytes().unwrap();
        let mut out = Vec::new();
        convert(&capture[..], &capture[..], &mut out).unwrap();
        let (header, mut rest) = out.split_at(24);
        let mut records = Vec::new();
        while !rest.is_empty() {
            let u32_at = |i: usize| u32::from_le_bytes(rest[i..i + 4].try_into().unwrap());
            let (incl, orig) = (u32_at(8) as usize, u32_at(12));
            records.push(Record {
                orig_len: orig,
                pkt: rest[16..16 + incl].to_vec(),
            });
            rest = &rest[16 + incl..];
        }
        (header.to_vec(), records)
    }

    fn seq(pkt: &[u8]) -> u32 {
        u32::from_be_bytes(pkt[24..28].try_into().unwrap())
    }

    const CLIENT: Endpoint = (0x0A00_0002, 40_000);
    const SERVER: Endpoint = (0x0A00_0001, 80);

    #[test]
    fn writes_tcp_flows_with_running_sequence_numbers() {
        let req = b"GET /a HTTP/1.1\r\n\r\n";
        let resp = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
        let mut truncated = event(
            EventType::TcPacket,
            Direction::Egress,
            CLIENT,
            SERVER,
            b"POST",
        );
        truncated.orig_len = 100; // only 4 of 100 bytes captured
        let (header, recs) = convert_events(&[
            event(EventType::TcPacket, Direction::Ingress, CLIENT, SERVER, req),
            event(EventType::TcPacket, Direction::Egress, SERVER, CLIENT, resp),
            event(
                EventType::SockConnect,
                Direction::Egress,
                CLIENT,
                SERVER,
                b"",
            ),
            truncated,
            event(
                EventType::TcPacket,
                Direction::Ingress,
                CLIENT,
                SERVER,
                b"next",
            ),
        ]);
        assert_eq!(&header[..4], &[0xd4, 0xc3, 0xb2, 0xa1]);
        assert_eq!(
            u32::from_le_bytes(header[20..24].try_into().unwrap()),
            LINKTYPE_RAW
        );
        assert_eq!(recs.len(), 4, "the payload-less event is skipped");

        let first = &recs[0].pkt;
        assert_eq!(first[0], 0x45);
        assert_eq!(
            u16::from_be_bytes([first[2], first[3]]) as usize,
            first.len()
        );
        assert_eq!(first[9], IPPROTO_TCP);
        assert_eq!(&first[12..16], &[10, 0, 0, 2]);
        assert_eq!(&first[16..20], &[10, 0, 0, 1]);
        assert_eq!(u16::from_be_bytes([first[20], first[21]]), 40_000);
        assert_eq!(u16::from_be_bytes([first[22], first[23]]), 80);
        assert_eq!(&first[40..], req);
        assert_eq!(checksum(&first[..20], 0), 0, "valid IP header checksum");

        // Each direction counts its own bytes; ack is the other side's next.
        assert_eq!(seq(&recs[0].pkt), 1);
        assert_eq!(seq(&recs[1].pkt), 1);
        assert_eq!(
            u32::from_be_bytes(recs[1].pkt[28..32].try_into().unwrap()),
            1 + req.len() as u32
        );
        assert_eq!(seq(&recs[2].pkt), 1 + req.len() as u32);
        // The truncated segment advances by its original length.
        assert_eq!(recs[2].orig_len, 40 + 100);
        assert_eq!(seq(&recs[3].pkt), 1 + req.len() as u32 + 100);
    }

    fn ack(pkt: &[u8]) -> u32 {
        u32::from_be_bytes(pkt[28..32].try_into().unwrap())
    }

    /// A packet event of socket `cookie` (role `role`) carrying `data` at
    /// SEG.SEQ `seq`, acknowledging `ack` (the converter pairs views by them).
    fn view(
        (cookie, role): (u64, u8),
        dir: Direction,
        (src, dst): Flow,
        (seq, ack): (u32, u32),
        data: &[u8],
    ) -> DataEvent {
        let mut e = event(EventType::TcPacket, dir, src, dst, data);
        (e.socket_cookie, e.role) = (cookie, role);
        (e.tcp_seq, e.tcp_ack) = (seq, ack);
        e
    }

    /// Payload bytes per (sender, receiver) in record order. Each segment
    /// must start where the previous one of its direction ended (the first
    /// at 1) and acknowledge everything the other direction sent before it
    /// in the file.
    fn tcp_streams(recs: &[Record]) -> HashMap<Flow, Vec<u8>> {
        let ep = |p: &[u8], a: usize, b: usize| {
            (
                u32::from_be_bytes(p[a..a + 4].try_into().unwrap()),
                u16::from_be_bytes([p[b], p[b + 1]]),
            )
        };
        let mut streams: HashMap<Flow, Vec<u8>> = HashMap::new();
        for r in recs {
            let p = &r.pkt;
            let (src, dst) = (ep(p, 12, 20), ep(p, 16, 22));
            let back = streams.get(&(dst, src)).map_or(0, Vec::len) as u32;
            let s = streams.entry((src, dst)).or_default();
            assert_eq!(
                seq(p),
                1 + s.len() as u32,
                "{src:?} -> {dst:?}: out of sequence"
            );
            assert_eq!(
                ack(p),
                1 + back,
                "{src:?} -> {dst:?}: ack is not the peer's next byte"
            );
            s.extend_from_slice(&p[40..]);
        }
        streams
    }

    #[test]
    fn node_local_connection_written_once_from_one_view() {
        use panopticon_common::scope::ROLE_SERVER;
        let (req, resp) = (
            &b"GET /a HTTP/1.1\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\n\r\n"[..],
        );
        // The client's socket and the server's (the server's is older here).
        let (c, s) = ((12, ROLE_CLIENT), (11, ROLE_SERVER));
        let (cs, ss) = (1_000_000, 7_000_000); // each end's first sequence number
        let (n, m) = (req.len() as u32, resp.len() as u32);
        let (up, down) = ((CLIENT, SERVER), (SERVER, CLIENT));
        let src_ports = |recs: &[Record]| -> Vec<u16> {
            recs.iter()
                .map(|r| u16::from_be_bytes([r.pkt[20], r.pkt[21]]))
                .collect()
        };
        // Both sockets of one connection on the node: every segment twice,
        // leaving one socket and arriving at the other, the two sockets'
        // records interleaved in any order.
        let both = [
            view(s, Direction::Ingress, up, (cs, ss), req),
            view(s, Direction::Egress, down, (ss, cs + n), resp),
            view(c, Direction::Egress, up, (cs, ss), req),
            view(c, Direction::Ingress, down, (ss, cs + n), resp),
            view(c, Direction::Egress, up, (cs + n, ss + m), req),
            view(s, Direction::Ingress, up, (cs + n, ss + m), req),
        ];
        let (_, recs) = convert_events(&both);
        assert_eq!(recs.len(), 3, "each segment once");
        let streams = tcp_streams(&recs);
        assert_eq!(streams[&up], [req, req].concat());
        assert_eq!(streams[&down], resp);

        // The client's view lost a record: the server's, more complete, is
        // written.
        let partial = [
            view(c, Direction::Egress, up, (cs, ss), req),
            view(s, Direction::Ingress, up, (cs, ss), req),
            view(s, Direction::Egress, down, (ss, cs + n), resp),
            view(c, Direction::Egress, up, (cs + n, ss + m), req),
            view(s, Direction::Ingress, up, (cs + n, ss + m), req),
        ];
        let (_, recs) = convert_events(&partial);
        assert_eq!(recs.len(), 3);
        let streams = tcp_streams(&recs);
        assert_eq!(streams[&up], [req, req].concat());
        assert_eq!(streams[&down], resp);

        // The same 4-tuple reused by a later connection with only its
        // server's socket in scope: written as well, its bytes continuing
        // the flow's numbering.
        let mut later = both.to_vec();
        later.push(view(
            (13, ROLE_SERVER),
            Direction::Ingress,
            up,
            (50, 60),
            b"PUT /b",
        ));
        let (_, recs) = convert_events(&later);
        assert_eq!(recs.len(), 4);
        assert_eq!(&recs[3].pkt[40..], b"PUT /b");
        assert_eq!(seq(&recs[3].pkt), 1 + 2 * n);

        // A retransmission both sockets captured: once, from the kept view.
        let mut rexmit = both.to_vec();
        rexmit.push(view(s, Direction::Ingress, up, (cs, ss + m), req));
        rexmit.push(view(c, Direction::Egress, up, (cs, ss + m), req));
        let (_, recs) = convert_events(&rexmit);
        assert_eq!(src_ports(&recs), [40_000, 80, 40_000, 40_000]);
        assert_eq!(seq(&recs[3].pkt), 1 + 2 * n);
    }

    #[test]
    fn reused_tls_connection_object_gets_each_connections_addresses() {
        let other_client: Endpoint = (0x0A00_0002, 40_001);
        let tls = |dir, src, dst, data: &[u8]| event(EventType::TlsData, dir, src, dst, data);
        let (_, recs) = convert_events(&[
            tls(Direction::Egress, (0, 0), (0, 0), b"one"),
            tls(Direction::Ingress, SERVER, CLIENT, b"r1"),
            // Same SSL* pointer, next connection: first write before socket I/O.
            tls(Direction::Egress, (0, 0), (0, 0), b"two"),
            tls(Direction::Ingress, SERVER, other_client, b"r2"),
        ]);
        let src_port = |r: &Record| u16::from_be_bytes([r.pkt[20], r.pkt[21]]);
        assert_eq!(src_port(&recs[0]), 40_000);
        assert_eq!(src_port(&recs[2]), 40_001);
        assert_eq!(
            seq(&recs[2].pkt),
            1,
            "a new connection starts its own sequence"
        );
    }

    #[test]
    fn tls_plaintext_replaces_ciphertext_and_keeps_one_view() {
        let mut udp = event(
            EventType::TcPacket,
            Direction::Egress,
            CLIENT,
            (0x0A00_0003, 53),
            b"dns",
        );
        udp.ip_proto = IPPROTO_UDP;
        let cipher = event(
            EventType::TcPacket,
            Direction::Ingress,
            CLIENT,
            SERVER,
            b"\x17\x03\x03",
        );
        let tls = |pid, conn, dir, src, dst, data: &[u8]| {
            let mut e = event(EventType::TlsData, dir, src, dst, data);
            (e.pid, e.socket_cookie) = (pid, conn);
            e
        };
        // Client process 10: wrote the request (addresses not yet known),
        // read the response.
        let first_write = tls(10, 1, Direction::Egress, (0, 0), (0, 0), b"GET /");
        let read = tls(10, 1, Direction::Ingress, SERVER, CLIENT, b"HTTP/1.1 200");
        // Server process 20: the same exchange from the other end.
        let server_read = tls(20, 2, Direction::Ingress, CLIENT, SERVER, b"GET /");
        let server_write = tls(20, 2, Direction::Egress, SERVER, CLIENT, b"HTTP/1.1 200");
        // A client-only connection (its server is elsewhere).
        let remote: Endpoint = (0x0A00_0009, 443);
        let lone_write = tls(10, 3, Direction::Egress, (0, 0), (0, 0), b"POST /x");
        let lone_read = tls(10, 3, Direction::Ingress, remote, CLIENT, b"HTTP/1.1 201");

        let (_, recs) = convert_events(&[
            udp,
            cipher,
            first_write,
            read,
            server_read,
            server_write,
            lone_write,
            lone_read,
        ]);
        assert_eq!(
            recs.len(),
            5,
            "ciphertext and the client's duplicate view dropped"
        );
        assert_eq!(recs[0].pkt[9], IPPROTO_UDP);
        assert_eq!(&recs[0].pkt[28..], b"dns");
        // The server's view, oriented client -> server for the request.
        assert_eq!(&recs[1].pkt[12..16], &[10, 0, 0, 2]);
        assert_eq!(&recs[1].pkt[40..], b"GET /");
        assert_eq!(&recs[2].pkt[12..16], &[10, 0, 0, 1]);
        assert_eq!(&recs[2].pkt[40..], b"HTTP/1.1 200");
        // The early write uses the addresses learned later: client -> remote.
        let w = &recs[3].pkt;
        assert_eq!(&w[12..16], &[10, 0, 0, 2]);
        assert_eq!(&w[16..20], &[10, 0, 0, 9]);
        assert_eq!(u16::from_be_bytes([w[22], w[23]]), 443);
        assert_eq!(&w[40..], b"POST /x");
    }
}
