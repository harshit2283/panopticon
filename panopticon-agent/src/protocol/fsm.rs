#![allow(dead_code)]

//! FSM infrastructure for protocol parsers.
//!
//! Provides:
//! - `StreamBuffer` for per-direction reassembly
//! - `FsmResult` for FSM state transition results
//! - `ProtocolFsm` trait for FSM-based protocol parsing
//! - `ConnectionFsmManager` for concurrent FSM instance management

use std::time::Instant;

use bytes::BytesMut;
use dashmap::DashMap;

use super::{Direction, L7Message, ParseResult, Protocol, ProtocolParser, create_parser};

const DEFAULT_MAX_SIZE: usize = 256 * 1024;
const DEFAULT_MAX_CONNECTIONS: usize = 100_000;

/// Reassembly buffer backed by `BytesMut` for O(1) `consume()`.
/// `Vec<u8>::drain(..n)` is O(n) because it shifts remaining bytes.
/// `BytesMut::advance(n)` just moves an internal pointer.
pub struct StreamBuffer {
    buf: BytesMut,
    max_size: usize,
    /// Leading bytes a parser already searched for something not there
    /// (an end of headers): it resumes after them instead of from byte 0,
    /// so a message fed a byte at a time costs linear work, not quadratic
    /// (audit M4). Moves with `consume`, cleared with the bytes.
    scanned: usize,
}

impl StreamBuffer {
    pub fn new() -> Self {
        Self::with_max_size(DEFAULT_MAX_SIZE)
    }

    pub fn with_max_size(max_size: usize) -> Self {
        Self {
            buf: BytesMut::new(),
            max_size,
            scanned: 0,
        }
    }

    /// Bytes that still fit.
    pub fn room(&self) -> usize {
        self.max_size - self.buf.len()
    }

    /// See [`Self::set_scanned`].
    pub fn scanned(&self) -> usize {
        self.scanned.min(self.buf.len())
    }

    /// The first `n` bytes were searched and hold nothing the parser
    /// waits for.
    pub fn set_scanned(&mut self, n: usize) {
        self.scanned = n;
    }

    pub fn extend(&mut self, data: &[u8]) -> Result<(), ()> {
        if self.buf.len() + data.len() > self.max_size {
            return Err(());
        }
        self.buf.extend_from_slice(data);
        Ok(())
    }

    pub fn data(&self) -> &[u8] {
        &self.buf
    }

    pub fn consume(&mut self, n: usize) {
        assert!(
            n <= self.buf.len(),
            "consume({n}) exceeds buffer length {}",
            self.buf.len()
        );
        let _ = self.buf.split_to(n);
        self.scanned = self.scanned.saturating_sub(n);
    }

    pub fn clear(&mut self) {
        self.buf.clear();
        self.scanned = 0;
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
}

impl Default for StreamBuffer {
    fn default() -> Self {
        Self::new()
    }
}

/// Result from `ConnectionFsmManager::get_or_create()` indicating what happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateResult {
    /// A new connection entry was created.
    Created,
    /// The connection already existed; its timestamp was refreshed.
    AlreadyExists,
    /// A new entry was created after evicting this many of the least
    /// recently seen connections to stay within capacity.
    CreatedWithEviction(usize),
}

/// Fraction of the table evicted at once when it is full (1/N).
const EVICTION_BATCH_DIVISOR: usize = 16;

#[derive(Debug)]
pub enum FsmResult {
    WaitingForMore,
    MessageComplete(L7Message),
    Messages(Vec<L7Message>),
    Error(String),
    ConnectionClosed,
}

pub trait ProtocolFsm: Send {
    fn process_packet(&mut self, direction: Direction, data: &[u8], timestamp_ns: u64)
    -> FsmResult;

    fn current_state(&self) -> &'static str;

    fn protocol(&self) -> Protocol;

    fn protocol_version(&self) -> Option<&str> {
        None
    }

    fn reset_for_next_transaction(&mut self);

    /// See [`ProtocolParser::skip`]. `None` = cannot resync.
    fn skip(&mut self, _direction: Direction, _n: usize, _timestamp_ns: u64) -> Option<FsmResult> {
        None
    }

    /// See [`ProtocolParser::joined_late`].
    fn joined_late(&mut self) {}

    /// See [`ProtocolParser::tls_unproven_start`].
    fn tls_unproven_start(&mut self) {}

    /// See [`ProtocolParser::direction_from_role`].
    fn direction_from_role(&mut self) {}

    /// See [`ProtocolParser::directions_from_role`].
    #[cfg(test)]
    fn directions_from_role(&self) -> bool {
        false
    }

    /// See [`ProtocolParser::uncertain`].
    fn uncertain(&self) -> bool {
        false
    }
}

pub struct ProtocolFsmAdapter {
    parser: Box<dyn ProtocolParser>,
}

impl ProtocolFsmAdapter {
    pub fn new(protocol: Protocol, topics: &super::kafka::KafkaTopics) -> Self {
        Self {
            parser: create_parser(protocol, topics),
        }
    }
}

impl ProtocolFsm for ProtocolFsmAdapter {
    fn process_packet(
        &mut self,
        direction: Direction,
        data: &[u8],
        timestamp_ns: u64,
    ) -> FsmResult {
        match self.parser.feed(data, direction, timestamp_ns) {
            ParseResult::NeedMoreData => FsmResult::WaitingForMore,
            ParseResult::Messages(msgs) => {
                if msgs.len() == 1 {
                    FsmResult::MessageComplete(msgs.into_iter().next().unwrap())
                } else {
                    FsmResult::Messages(msgs)
                }
            }
            ParseResult::Error(e) => FsmResult::Error(e),
        }
    }

    fn current_state(&self) -> &'static str {
        self.parser.state_name()
    }

    fn protocol(&self) -> Protocol {
        self.parser.protocol()
    }

    fn protocol_version(&self) -> Option<&str> {
        self.parser.protocol_version()
    }

    fn reset_for_next_transaction(&mut self) {}

    fn skip(&mut self, direction: Direction, n: usize, timestamp_ns: u64) -> Option<FsmResult> {
        self.parser
            .skip(direction, n, timestamp_ns)
            .map(|r| match r {
                ParseResult::NeedMoreData => FsmResult::WaitingForMore,
                ParseResult::Messages(msgs) => FsmResult::Messages(msgs),
                ParseResult::Error(e) => FsmResult::Error(e),
            })
    }

    fn joined_late(&mut self) {
        self.parser.joined_late();
    }

    fn tls_unproven_start(&mut self) {
        self.parser.tls_unproven_start();
    }

    fn direction_from_role(&mut self) {
        self.parser.direction_from_role();
    }

    #[cfg(test)]
    fn directions_from_role(&self) -> bool {
        self.parser.directions_from_role()
    }

    fn uncertain(&self) -> bool {
        self.parser.uncertain()
    }
}

/// An `(IPv4 address, port)` pair as carried in `DataEvent`.
pub type Endpoint = (u32, u16);

/// How far a TCP segment's sequence number may run ahead of the next
/// expected byte (bytes the agent missed: ring buffer drops) and its
/// acknowledgment number may differ from the other side's stream, and the
/// segment still be taken as genuine: about the largest receive window Linux
/// opens by default (`tcp_rmem`). A blind (off-path) forger has to land both
/// numbers in range, like RFC 5961 asks of a receiver: about 1 in 2^17 per
/// guess. Clearing the ACK flag does not skip the second check: a segment
/// without ACK, SYN or RST is dropped, as Linux drops it. A segment
/// further ahead is still accepted once the receiver has acknowledged up
/// to it.
const TCP_WINDOW: u32 = 8 << 20;

/// The sequence-relevant fields of one captured TCP segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpSegment {
    pub seq: u32,
    /// The acknowledgment number, if the ACK flag is set.
    pub ack: Option<u32>,
    /// Payload length on the wire (`orig_len`, not the captured bytes).
    pub len: u32,
    pub syn: bool,
    pub fin: bool,
    pub rst: bool,
}

/// What to do with a captured TCP segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmentVerdict {
    /// Process it: first account for `gap` bytes that were never captured,
    /// then the payload from byte `trim` on (the bytes before `trim` were
    /// already processed). Its FIN / RST are genuine.
    Accept { gap: u32, trim: u32 },
    /// A retransmission of bytes already processed, or outside the window:
    /// ignore its payload and its flags.
    Drop,
}

/// Per-direction TCP sequence tracking for one connection. The capture sees
/// every segment of the socket: retransmissions (parsed twice, they
/// corrupted the stream: AMQP recall fell to 88-97% on RHEL 8), and forged
/// segments or RSTs the receiver would reject. Only bytes at the next
/// expected sequence number reach the parser, once each; a FIN counts only
/// in window and an RST only at the next expected byte (RFC 5961).
#[derive(Debug, Default, Clone, Copy)]
struct TcpTracker {
    /// Next expected sequence number from the client (0) / server (1).
    next: [Option<u32>; 2],
    /// Highest acknowledgment the other side sent for each side's data:
    /// bytes it confirms exist, even if the agent never saw them.
    acked: [Option<u32>; 2],
    /// A FIN of this side was accepted: its RST may also come at the
    /// FIN's own sequence number (one before `next`).
    fin: [bool; 2],
    /// A segment of this side was accepted: its handshake is over, so a
    /// SYN from it is not one of its stream (review H1).
    fed: [bool; 2],
}

/// `a - b` in sequence space (RFC 1982 serial arithmetic, so wraparound
/// at 2^32 is handled): positive when `a` is after `b`.
fn seq_diff(a: u32, b: u32) -> i32 {
    a.wrapping_sub(b) as i32
}

impl TcpTracker {
    fn admit(&mut self, side: usize, seg: TcpSegment) -> SegmentVerdict {
        // SYN takes one sequence number before the data, FIN one after.
        let data_seq = seg.seq.wrapping_add(seg.syn as u32);
        let span = seg.len + seg.fin as u32;
        let end = data_seq.wrapping_add(span);
        // Before any byte of this side was seen, what the peer acknowledged
        // is where its data must start.
        let expected = self.next[side].or(self.acked[side]);
        // The acknowledgment must be about where the other side's stream
        // is: it may lag by data in flight, or lead by data the agent
        // missed. Further ahead only on a segment exactly at the next byte
        // (after a long loss), which a blind forger cannot hit.
        // With the other side silent so far, what this side acknowledged
        // before is where that stream is.
        let ack_ok = match (seg.ack, self.next[1 - side].or(self.acked[1 - side])) {
            (Some(ack), Some(other)) => {
                let d = seq_diff(ack, other);
                d.unsigned_abs() < TCP_WINDOW || (d > 0 && expected == Some(data_seq))
            }
            _ => true,
        };
        // Past the handshake every segment carries ACK: Linux discards one
        // that has neither ACK, SYN nor RST before reading its bytes or
        // its FIN (`tcp_rcv_established`, `tcp_rcv_state_process`). Without
        // this a blind forger who clears ACK skips the acknowledgment check
        // and only has to land its sequence number in the window.
        let no_ack = seg.ack.is_none() && !seg.syn && !seg.rst;
        // Nor may a SYN skip it once a segment of this side was accepted:
        // Linux answers a SYN on an established socket with a challenge
        // ACK and reads nothing of it (RFC 5961 §4), and a forger setting
        // SYN with ACK clear would otherwise only have to land in the
        // window. A SYN before that (one carrying data, TCP Fast Open)
        // is the stream's start and goes through the window check; an
        // RST is judged as an RST below (Linux checks it first).
        // Nor a bare SYN (ACK clear) once the other side sent: no peer
        // opens after the other side's data, and it would place this
        // side's stream where a forger chose, for the connection's life.
        let late_syn =
            seg.syn && !seg.rst && (self.fed[side] || (seg.ack.is_none() && self.fed[1 - side]));
        let verdict = match expected {
            _ if !ack_ok || no_ack || late_syn => SegmentVerdict::Drop,
            None => SegmentVerdict::Accept { gap: 0, trim: 0 },
            // An RST is judged by its own sequence number, as the receiver
            // judges it: the raw `seq`, not moved past a SYN flag it carries
            // nor trimmed to where its bytes overlap the stream. It must be
            // the next byte; after this side's FIN also the FIN's own
            // number (Linux accepts that in its closing states); ahead of
            // it only where the peer acknowledged bytes the agent missed.
            // Anything else is stale or forged, whatever it carries.
            Some(next) if seg.rst => {
                let off = seq_diff(seg.seq, next);
                let acked_past = self.acked[side].is_some_and(|a| seq_diff(a, seg.seq) >= 0);
                if off == 0 || (off > 0 && acked_past) {
                    SegmentVerdict::Accept {
                        gap: off as u32,
                        trim: 0,
                    }
                } else if off == -1 && self.fin[side] {
                    // No byte follows a FIN: whatever it carries is not
                    // stream data.
                    SegmentVerdict::Accept {
                        gap: 0,
                        trim: seg.len,
                    }
                } else {
                    SegmentVerdict::Drop
                }
            }
            Some(next) => {
                let off = seq_diff(data_seq, next);
                let acked_past = self.acked[side].is_some_and(|a| seq_diff(a, data_seq) >= 0);
                let ahead_ok = (off as u32) < TCP_WINDOW || acked_past;
                if off < 0 {
                    let behind = off.unsigned_abs();
                    if behind >= span {
                        SegmentVerdict::Drop // already seen
                    } else {
                        SegmentVerdict::Accept {
                            gap: 0,
                            trim: behind,
                        }
                    }
                } else if ahead_ok {
                    SegmentVerdict::Accept {
                        gap: off as u32,
                        trim: 0,
                    }
                } else {
                    SegmentVerdict::Drop // out of window: forged or stale
                }
            }
        };
        if verdict != SegmentVerdict::Drop {
            self.fed[side] = true;
            self.fin[side] |= seg.fin;
            let next = self.next[side].unwrap_or(end);
            self.next[side] = Some(if seq_diff(end, next) > 0 { end } else { next });
            if let Some(ack) = seg.ack {
                let acked = &mut self.acked[1 - side];
                if acked.is_none_or(|a| seq_diff(ack, a) > 0) {
                    *acked = Some(ack);
                }
            }
        }
        verdict
    }
}

/// Where each side's stream starts (the sequence number of its first byte),
/// learnt from SYNs before the connection's parser exists.
#[derive(Debug, Clone, Copy)]
struct Origin {
    client: Option<(Endpoint, u32)>,
    server: Option<(Endpoint, u32)>,
    at: Instant,
}

/// Unified entry combining the FSM instance and last-seen timestamp.
struct ConnectionEntry {
    fsm: Box<dyn ProtocolFsm>,
    last_seen: Instant,
    /// The server side of the connection, when known. Used to turn capture
    /// direction (ingress/egress, which depends on which end the socket
    /// is) into the client→server / server→client direction parsers
    /// expect.
    server: Option<Endpoint>,
    /// FIN seen from the client / from the server.
    fin: [bool; 2],
    tcp: TcpTracker,
    /// Payload was fed to a parser of this entry, from the client (index
    /// 0, `Egress`) / from the server (1, `Ingress`).
    fed: [bool; 2],
    /// Bytes of the connection were lost, its start was proved missing (an
    /// unplaced TCP side, a gap the parser could not account for), or its
    /// parser latched (`ProtocolFsm::uncertain`: a preface that did not
    /// prove a connection start, an HPACK failure). Lives as long as the
    /// entry: a replacement parser is latched again (`joined_late`), and
    /// only a new entry starts without it.
    lost: bool,
    /// A TLS key ([`ConnectionFsmManager::start_tls`]): a replacement
    /// parser gets the TLS ruling again.
    tls: bool,
    /// `server` came from the kernel (the socket's role, or a SYN+ACK's
    /// sender), not from content
    /// ([`ConnectionFsmManager::direction_from_role`]): a replacement
    /// parser is told again.
    role: bool,
}

impl ConnectionEntry {
    /// Client→server is `Egress`, server→client is `Ingress`, regardless of
    /// which hook saw the packet (falls back to that when the server
    /// endpoint is unknown).
    fn direction_of(&self, src: Endpoint, capture_direction: Direction) -> Direction {
        match self.server {
            Some(server) if src == server => Direction::Ingress,
            Some(_) => Direction::Egress,
            None => capture_direction,
        }
    }
}

pub struct ConnectionFsmManager {
    connections: DashMap<u64, ConnectionEntry>,
    /// Stream origins of connections whose first payload has not arrived.
    origins: DashMap<u64, Origin>,
    max_connections: usize,
    /// The pipeline's Kafka topic ID maps: each Kafka parser reads its
    /// connection's broker endpoint's, then what all endpoint maps agree
    /// on ([`super::kafka::KafkaTopics::for_broker`]).
    topics: super::kafka::KafkaTopics,
}

impl ConnectionFsmManager {
    /// A manager with its own Kafka topic map (tests, standalone use).
    pub fn new(max_connections: usize) -> Self {
        Self::with_topics(max_connections, Default::default())
    }

    /// A manager whose Kafka parsers share `topics`, their pipeline's map.
    pub fn with_topics(max_connections: usize, topics: super::kafka::KafkaTopics) -> Self {
        Self {
            connections: DashMap::new(),
            origins: DashMap::new(),
            max_connections,
            topics,
        }
    }

    /// A TLS entry for `conn_id` was just created. Every TLS key starts
    /// latched (`lost`, [`ProtocolFsm::tls_unproven_start`]), OpenSSL and
    /// Go alike: a TLS record carries no stream position, so nothing in it
    /// shows that it is its connection's first, and a key first seen in
    /// the middle of a connection (the agent started after it, the entry
    /// was evicted, records were lost, a reused object address) can begin
    /// with bytes that look like a connection's start (an HTTP/2 client
    /// preface inside a DATA payload). Proving a clean start is a separate
    /// design (docs/adr/ADR-014-cgroup-skb-capture-scope.md).
    /// What the latch withholds is each parser's ruling: it is not
    /// evidence of a late join ([`ProtocolParser::tls_unproven_start`]).
    pub fn start_tls(&self, conn_id: u64) {
        if let Some(mut entry) = self.connections.get_mut(&conn_id) {
            entry.lost = true;
            entry.tls = true;
            entry.fsm.tls_unproven_start();
        }
    }

    /// `conn_id` was created from a record stamped with its socket's role
    /// (`cgroup_skb`: client or server), so its server endpoint is the
    /// kernel's (or the content's where that names a side) and the
    /// directions its parser is fed are the socket's:
    /// [`ProtocolFsm::direction_from_role`], now and for every parser that
    /// replaces it. Not for TLS uprobe records, whose direction is relative
    /// to the process.
    pub fn direction_from_role(&self, conn_id: u64) {
        if let Some(mut entry) = self.connections.get_mut(&conn_id)
            && entry.server.is_some()
        {
            entry.role = true;
            entry.fsm.direction_from_role();
        }
    }

    pub fn get_or_create(&self, conn_id: u64, protocol: Protocol) -> CreateResult {
        self.get_or_create_with_server(conn_id, protocol, None)
    }

    /// Like [`get_or_create`](Self::get_or_create), pinning the connection's
    /// server endpoint for [`process_packet_from`](Self::process_packet_from).
    pub fn get_or_create_with_server(
        &self,
        conn_id: u64,
        protocol: Protocol,
        server: Option<Endpoint>,
    ) -> CreateResult {
        if let Some(mut entry) = self.connections.get_mut(&conn_id) {
            entry.last_seen = Instant::now();
            return CreateResult::AlreadyExists;
        }

        let mut evicted = 0;

        // Log capacity warnings at threshold levels
        let current_len = self.connections.len();
        let threshold_80 = self.max_connections * 80 / 100;
        let threshold_95 = self.max_connections * 95 / 100;
        if current_len >= threshold_95 {
            tracing::warn!(
                current = current_len,
                max = self.max_connections,
                "Connection tracking at 95% capacity — evicting aggressively"
            );
        } else if current_len >= threshold_80 {
            tracing::warn!(
                current = current_len,
                max = self.max_connections,
                "Connection tracking at 80% capacity"
            );
        }

        if self.connections.len() >= self.max_connections {
            evicted = self.evict_oldest_batch();
        }

        let origin = self.origins.remove(&conn_id).map(|(_, o)| o);
        // The SYN+ACK's sender is the server, whatever the payload said.
        let server = origin.and_then(|o| o.server.map(|(ep, _)| ep)).or(server);
        let fsm: Box<dyn ProtocolFsm> = Box::new(ProtocolFsmAdapter::new(
            protocol,
            &self.topics.for_broker(server),
        ));
        let mut entry = ConnectionEntry {
            fsm,
            last_seen: Instant::now(),
            server,
            fin: [false; 2],
            tcp: TcpTracker::default(),
            fed: [false; 2],
            lost: false,
            tls: false,
            role: false,
        };
        if let Some(origin) = origin {
            if origin.server.is_some() {
                entry.role = true;
                entry.fsm.direction_from_role();
            }
            if let Some(server) = entry.server {
                for (ep, seq) in [origin.client, origin.server].into_iter().flatten() {
                    entry.tcp.next[(ep == server) as usize] = Some(seq);
                }
            }
        }
        self.connections.insert(conn_id, entry);

        if evicted > 0 {
            CreateResult::CreatedWithEviction(evicted)
        } else {
            CreateResult::Created
        }
    }

    /// Evict the least recently seen 1/EVICTION_BATCH_DIVISOR of the table.
    ///
    /// Finding the oldest entry takes a scan of the whole table; doing that
    /// for every new connection once full cost ~2.5ms per connection at the
    /// default 65,536 entries (a table full of idle UDP flows, e.g. DNS,
    /// capped a worker at ~400 new connections/s). One scan per batch keeps
    /// the cost amortized O(EVICTION_BATCH_DIVISOR) per insert.
    fn evict_oldest_batch(&self) -> usize {
        let target = (self.max_connections / EVICTION_BATCH_DIVISOR).max(1);
        let mut ages: Vec<(Instant, u64)> = self
            .connections
            .iter()
            .map(|e| (e.value().last_seen, *e.key()))
            .collect();
        if ages.len() > target {
            ages.select_nth_unstable_by_key(target - 1, |a| a.0);
            ages.truncate(target);
        }
        ages.iter()
            .filter(|(_, id)| self.connections.remove(id).is_some())
            .count()
    }

    /// Feed a packet in `direction`, used as given.
    pub fn process_packet(
        &self,
        conn_id: u64,
        direction: Direction,
        data: &[u8],
        timestamp_ns: u64,
    ) -> Option<FsmResult> {
        let mut entry = self.connections.get_mut(&conn_id)?;
        Some(self.feed(&mut entry, direction, data, timestamp_ns))
    }

    /// Feed a packet sent by `src`. If the connection's server endpoint is
    /// known, direction is derived from it (from server ⇒ `Ingress`,
    /// otherwise `Egress`); else `capture_direction` is used as-is.
    pub fn process_packet_from(
        &self,
        conn_id: u64,
        src: Endpoint,
        capture_direction: Direction,
        data: &[u8],
        timestamp_ns: u64,
    ) -> Option<FsmResult> {
        let mut entry = self.connections.get_mut(&conn_id)?;
        let direction = entry.direction_of(src, capture_direction);
        Some(self.feed(&mut entry, direction, data, timestamp_ns))
    }

    /// A fresh parser for `entry`, of its protocol, given what the entry
    /// knows of the connection: the TLS ruling (`tls`) and socket-role
    /// directions (`role`). The one place a connection's parser is
    /// replaced, so no replacement can drop either.
    fn replace_parser(&self, entry: &mut ConnectionEntry) {
        let protocol = entry.fsm.protocol();
        entry.fsm = Box::new(ProtocolFsmAdapter::new(
            protocol,
            &self.topics.for_broker(entry.server),
        ));
        if entry.tls {
            entry.fsm.tls_unproven_start();
        }
        if entry.role {
            entry.fsm.direction_from_role();
        }
    }

    fn feed(
        &self,
        entry: &mut ConnectionEntry,
        direction: Direction,
        data: &[u8],
        timestamp_ns: u64,
    ) -> FsmResult {
        entry.last_seen = Instant::now();
        // A client preface as its direction's first payload, with no loss
        // recorded, is the connection's start: the parser created for this
        // entry reads it (the server may have spoken first: RFC 9113 §3.4
        // lets its SETTINGS come before the client's preface). Anywhere
        // else a client preface means a new HTTP/2 connection may have
        // started; its frames and HPACK state must not be read as a
        // continuation of the old one, so the parser is replaced, latched:
        // the preface bytes can be the inside of a DATA payload. A new
        // connection reusing a TLS key gets a new entry only when the
        // library created a new object at that address (`EventType::TlsNew`:
        // `SSL_new`), never by its bytes; a reused Go `*tls.Conn` address
        // never does.
        let h2 = matches!(entry.fsm.protocol(), Protocol::Http2 | Protocol::Grpc);
        let preface = h2 && data.starts_with(super::detect::HTTP2_PREFACE);
        let side = match direction {
            Direction::Egress => 0,
            Direction::Ingress => 1,
        };
        let first = !entry.fed[side] && !entry.lost;
        if preface && !first && direction == Direction::Egress {
            self.replace_parser(entry);
            entry.fin = [false; 2];
            entry.fsm.joined_late();
        }
        entry.fed[side] = true;
        let result = entry.fsm.process_packet(direction, data, timestamp_ns);
        entry.lost |= entry.fsm.uncertain();
        result
    }

    /// Check a TCP segment sent by `src` against the connection's sequence
    /// state (see [`TcpTracker`]). `None` if the connection is not tracked.
    pub fn admit_segment(
        &self,
        conn_id: u64,
        src: Endpoint,
        capture_direction: Direction,
        seg: TcpSegment,
    ) -> Option<SegmentVerdict> {
        let mut entry = self.connections.get_mut(&conn_id)?;
        let side = match entry.direction_of(src, capture_direction) {
            Direction::Egress => 0,
            Direction::Ingress => 1,
        };
        // No origin for this side: its first byte was never located, so
        // the parser starts somewhere inside the stream.
        let unplaced = entry.tcp.next[side].is_none();
        let verdict = entry.tcp.admit(side, seg);
        if unplaced && verdict != SegmentVerdict::Drop {
            entry.lost = true;
            entry.fsm.joined_late();
        }
        Some(verdict)
    }

    /// What [`Self::admit_segment`] would answer for `seg` now, without
    /// recording it. `None` if the connection is not tracked.
    pub fn peek_segment(
        &self,
        conn_id: u64,
        src: Endpoint,
        capture_direction: Direction,
        seg: TcpSegment,
    ) -> Option<SegmentVerdict> {
        let entry = self.connections.get(&conn_id)?;
        let side = match entry.direction_of(src, capture_direction) {
            Direction::Egress => 0,
            Direction::Ingress => 1,
        };
        let mut tcp = entry.tcp;
        Some(tcp.admit(side, seg))
    }

    /// A SYN sent by `src` (`ack`: a SYN+ACK, from the server): that side's
    /// stream starts at `seq + 1`. A bare SYN for a tracked connection that
    /// sent a FIN starts a new connection on its key: the old one is closed
    /// (true). Without a FIN it is ignored: one forged SYN must not reset a
    /// live connection's state.
    pub fn note_syn(&self, conn_id: u64, src: Endpoint, ack: bool, seq: u32) -> bool {
        let reused = !ack
            && self
                .connections
                .get(&conn_id)
                .is_some_and(|e| e.fin[0] || e.fin[1]);
        let closed = reused && self.close_connection(conn_id);
        if self.connections.contains_key(&conn_id) {
            return closed; // a late SYN+ACK: the parser already started
        }
        let start = Some((src, seq.wrapping_add(1)));
        if let Some(mut o) = self.origins.get_mut(&conn_id) {
            if ack {
                o.server = start;
            } else {
                o.client = start;
            }
            o.at = Instant::now();
        } else if self.origins.len() < self.max_connections {
            // ponytail: a full table leaves later connections unproven (no
            // Redis reply text) until evict_idle; evict the oldest if it bites.
            let (client, server) = if ack { (None, start) } else { (start, None) };
            self.origins.insert(
                conn_id,
                Origin {
                    client,
                    server,
                    at: Instant::now(),
                },
            );
        }
        closed
    }

    /// `src`'s stream starts at sequence number `origin` (from the kernel's
    /// stream offset). Takes effect only before that side's first byte.
    pub fn note_origin(
        &self,
        conn_id: u64,
        src: Endpoint,
        capture_direction: Direction,
        origin: u32,
    ) {
        if let Some(mut entry) = self.connections.get_mut(&conn_id) {
            let side = match entry.direction_of(src, capture_direction) {
                Direction::Egress => 0,
                Direction::Ingress => 1,
            };
            if entry.tcp.next[side].is_none() {
                entry.tcp.next[side] = Some(origin);
            }
        }
    }

    /// The connection's parser did not see its stream from the start (see
    /// [`ProtocolFsm::joined_late`]). For good: `lost` is set, so a client
    /// preface later (even as the first payload) does not restart it clean.
    pub fn mark_joined_late(&self, conn_id: u64) {
        if let Some(mut entry) = self.connections.get_mut(&conn_id) {
            entry.lost = true;
            entry.fsm.joined_late();
        }
    }

    /// `n` bytes sent by `src` were not captured. Lets the parser account for
    /// them; if it cannot resync, the connection's parser is replaced with a
    /// fresh one so the gap costs one exchange instead of the whole
    /// connection. Returns any messages completed by the skip.
    pub fn skip_from(
        &self,
        conn_id: u64,
        src: Endpoint,
        capture_direction: Direction,
        n: usize,
        timestamp_ns: u64,
    ) -> Option<FsmResult> {
        let mut entry = self.connections.get_mut(&conn_id)?;
        let direction = entry.direction_of(src, capture_direction);
        let result = entry.fsm.skip(direction, n, timestamp_ns);
        if result.is_none() {
            self.replace_parser(&mut entry);
        }
        // Bytes were lost: whatever the parser does next starts mid-stream.
        // The exception: an HTTP/2 parser that accounted for the gap inside
        // a DATA frame (its HPACK state and framing are intact).
        let h2 = matches!(entry.fsm.protocol(), Protocol::Http2 | Protocol::Grpc);
        if result.is_none() || !h2 {
            entry.lost = true;
            entry.fsm.joined_late();
        }
        entry.lost |= entry.fsm.uncertain();
        result
    }

    /// Record a FIN sent by `src`. Returns true once both sides have sent
    /// one, i.e. the connection is finished and can be closed.
    pub fn note_fin(&self, conn_id: u64, src: Endpoint, capture_direction: Direction) -> bool {
        let Some(mut entry) = self.connections.get_mut(&conn_id) else {
            // Closing before any payload: its origin is not needed.
            self.origins.remove(&conn_id);
            return false;
        };
        let side = match entry.direction_of(src, capture_direction) {
            Direction::Egress => 0,
            Direction::Ingress => 1,
        };
        entry.fin[side] = true;
        entry.fin == [true; 2]
    }

    /// The connection's server endpoint, if it was determined at creation.
    pub fn server_of(&self, conn_id: u64) -> Option<Endpoint> {
        self.connections.get(&conn_id)?.server
    }

    /// Close a connection and return whether it existed.
    pub fn close_connection(&self, conn_id: u64) -> bool {
        self.origins.remove(&conn_id);
        self.connections.remove(&conn_id).is_some()
    }

    pub fn connection_state(&self, conn_id: u64) -> Option<&'static str> {
        self.connections
            .get(&conn_id)
            .map(|entry| entry.fsm.current_state())
    }

    pub fn evict_idle(&self, ttl: std::time::Duration) -> usize {
        let now = Instant::now();
        let expired: Vec<u64> = self
            .connections
            .iter()
            .filter(|entry| now.duration_since(entry.value().last_seen) > ttl)
            .map(|entry| *entry.key())
            .collect();

        let count = expired.len();
        for conn_id in expired {
            self.connections.remove(&conn_id);
        }
        self.origins.retain(|_, o| now.duration_since(o.at) <= ttl);
        count
    }

    pub fn len(&self) -> usize {
        self.connections.len()
    }

    pub fn is_empty(&self) -> bool {
        self.connections.is_empty()
    }

    pub fn contains(&self, conn_id: u64) -> bool {
        self.connections.contains_key(&conn_id)
    }
}

impl Default for ConnectionFsmManager {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_CONNECTIONS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A new OpenSSL object at a key (a `TlsNew` record, which closes the
    /// key's connection) gets a new entry, latched like every TLS key: a
    /// preface on it decodes no header, on the first object or the second.
    #[test]
    fn test_reused_connection_key_starts_latched() {
        fn frame(t: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
            let mut f = (payload.len() as u32).to_be_bytes()[1..].to_vec();
            f.push(t);
            f.push(flags);
            f.extend(stream.to_be_bytes());
            f.extend_from_slice(payload);
            f
        }
        let preface = |enc: &mut hpack::Encoder<'static>, path: &str| {
            let mut d = super::super::detect::HTTP2_PREFACE.to_vec();
            d.extend(frame(0x4, 0, 0, &[])); // SETTINGS
            let h = enc.encode(
                [(":method", "GET"), (":path", path), (":scheme", "https")]
                    .iter()
                    .map(|(k, v)| (k.as_bytes(), v.as_bytes())),
            );
            d.extend(frame(0x1, 0x4 | 0x1, 1, &h)); // HEADERS END_HEADERS|END_STREAM
            d
        };
        let response = |enc: &mut hpack::Encoder<'static>| {
            let h = enc.encode([(b":status".as_slice(), b"200".as_slice())]);
            frame(0x1, 0x4 | 0x1, 1, &h)
        };
        let paths = |r: Option<FsmResult>| match r {
            Some(FsmResult::Messages(m)) => m.into_iter().map(|m| m.path).collect::<Vec<_>>(),
            Some(FsmResult::MessageComplete(m)) => vec![m.path],
            _ => vec![],
        };
        let m = ConnectionFsmManager::new(16);
        let (client, server) = ((0, 1), (0, 2));
        // What the worker does for a TLS event (event_loop `feed_event`).
        let open = || {
            if !m.contains(9) {
                m.get_or_create_with_server(9, Protocol::Http2, Some(server));
                m.start_tls(9);
            }
        };
        // First connection: one exchange, then a new object at the same
        // address (a TlsNew record closes the key)...
        let (mut c1, mut s1) = (hpack::Encoder::new(), hpack::Encoder::new());
        open();
        m.process_packet_from(9, client, Direction::Egress, &preface(&mut c1, "/one"), 1);
        let first =
            paths(m.process_packet_from(9, server, Direction::Ingress, &response(&mut s1), 2));
        assert_eq!(first, vec![None]);
        assert!(m.close_connection(9));
        // ...and a new one gets the same key (reallocated SSL*).
        let (mut c2, mut s2) = (hpack::Encoder::new(), hpack::Encoder::new());
        open();
        m.process_packet_from(9, client, Direction::Egress, &preface(&mut c2, "/two"), 3);
        let second =
            paths(m.process_packet_from(9, server, Direction::Ingress, &response(&mut s2), 4));
        assert_eq!(second, vec![None]);
    }

    /// Codex R8 #3: `process_packet` uses the direction it is given, even on
    /// a connection whose server endpoint is known.
    #[test]
    fn test_process_packet_keeps_the_given_direction() {
        let m = ConnectionFsmManager::new(4);
        m.get_or_create_with_server(1, Protocol::Redis, Some((0x0A00_0001, 6379)));
        m.process_packet(1, Direction::Egress, b"*2\r\n$3\r\nGET\r\n$1\r\nk\r\n", 1);
        let out = m.process_packet(1, Direction::Ingress, b"$3\r\nbob\r\n", 2);
        let method = match &out {
            Some(FsmResult::MessageComplete(msg)) => msg.method.clone(),
            Some(FsmResult::Messages(ms)) => ms.first().and_then(|m| m.method.clone()),
            _ => None,
        };
        assert_eq!(method.as_deref(), Some("GET"), "{out:?}");
    }

    #[test]
    #[ignore = "timing probe, run by hand"]
    fn probe_insert_cost_at_capacity() {
        let cap = 65_536;
        let m = ConnectionFsmManager::new(cap);
        for id in 0..cap as u64 {
            m.get_or_create(id, Protocol::Dns);
        }
        let t = std::time::Instant::now();
        for id in 0..2_000u64 {
            m.get_or_create(1_000_000 + id, Protocol::Dns);
        }
        eprintln!(
            "PROBE insert at capacity: {:?} per new connection",
            t.elapsed() / 2_000
        );
    }

    fn seg(seq: u32, len: u32) -> TcpSegment {
        TcpSegment {
            seq,
            ack: None,
            len,
            syn: false,
            fin: false,
            rst: false,
        }
    }

    fn rst(seq: u32) -> TcpSegment {
        TcpSegment {
            rst: true,
            ..seg(seq, 0)
        }
    }

    const CLIENT: Endpoint = (0x0A00_0002, 51000);
    const SERVER: Endpoint = (0x0A00_0001, 80);

    fn tcp_manager() -> ConnectionFsmManager {
        let m = ConnectionFsmManager::new(16);
        m.get_or_create_with_server(1, Protocol::Http1, Some(SERVER));
        m
    }

    /// Admit `s` as the genuine peer would send it: a segment built
    /// without an acknowledgment gets the ACK of what the other side sent
    /// (or acknowledged) so far, filled in here, explicitly by name.
    /// Tests of forged or flag-less input use [`admit_raw`], which sends
    /// the segment as given.
    fn admit_acked(m: &ConnectionFsmManager, src: Endpoint, mut s: TcpSegment) -> SegmentVerdict {
        if s.ack.is_none() && !s.syn && !s.rst {
            let e = m.connections.get(&1).unwrap();
            let other = match e.direction_of(src, Direction::Ingress) {
                Direction::Egress => 1,
                Direction::Ingress => 0,
            };
            s.ack = Some(e.tcp.next[other].or(e.tcp.acked[other]).unwrap_or(0));
        }
        admit_raw(m, src, s)
    }

    fn admit_raw(m: &ConnectionFsmManager, src: Endpoint, s: TcpSegment) -> SegmentVerdict {
        m.admit_segment(1, src, Direction::Ingress, s).unwrap()
    }

    const ACCEPT: SegmentVerdict = SegmentVerdict::Accept { gap: 0, trim: 0 };

    #[test]
    fn tcp_retransmissions_are_dropped_and_overlaps_trimmed() {
        let m = tcp_manager();
        // The client acknowledges the server's first byte, 5,000,000.
        let first = TcpSegment {
            ack: Some(5_000_000),
            ..seg(1000, 100)
        };
        assert_eq!(admit_acked(&m, CLIENT, first), ACCEPT);
        assert_eq!(admit_acked(&m, CLIENT, seg(1100, 100)), ACCEPT);
        // Exact and partial retransmissions of bytes already parsed.
        assert_eq!(
            admit_acked(&m, CLIENT, seg(1000, 100)),
            SegmentVerdict::Drop
        );
        assert_eq!(admit_acked(&m, CLIENT, seg(1100, 50)), SegmentVerdict::Drop);
        // A coalesced retransmission that also carries new bytes: only the
        // new tail is parsed.
        assert_eq!(
            admit_acked(&m, CLIENT, seg(1150, 100)),
            SegmentVerdict::Accept { gap: 0, trim: 50 }
        );
        assert_eq!(admit_acked(&m, CLIENT, seg(1250, 10)), ACCEPT);
        // The other direction is tracked on its own.
        assert_eq!(admit_acked(&m, SERVER, seg(5_000_000, 10)), ACCEPT);
        assert_eq!(
            admit_acked(&m, SERVER, seg(5_000_000, 10)),
            SegmentVerdict::Drop
        );
        assert_eq!(
            m.admit_segment(99, CLIENT, Direction::Egress, seg(0, 1)),
            None
        );
    }

    #[test]
    fn tcp_sequence_wraparound() {
        let m = tcp_manager();
        assert_eq!(admit_acked(&m, CLIENT, seg(u32::MAX - 49, 100)), ACCEPT);
        assert_eq!(
            admit_acked(&m, CLIENT, seg(50, 10)),
            ACCEPT,
            "next byte after the wrap"
        );
        assert_eq!(
            admit_acked(&m, CLIENT, seg(u32::MAX - 49, 100)),
            SegmentVerdict::Drop
        );
        assert_eq!(
            admit_acked(&m, CLIENT, seg(u32::MAX - 9, 80)),
            SegmentVerdict::Accept { gap: 0, trim: 70 }
        );
    }

    #[test]
    fn tcp_forged_segments_out_of_window_are_dropped() {
        let m = tcp_manager();
        assert_eq!(admit_acked(&m, CLIENT, seg(1000, 100)), ACCEPT);
        // Missed bytes (ring drops) within the window: skipped as a gap.
        assert_eq!(
            admit_acked(&m, CLIENT, seg(1100 + 3000, 100)),
            SegmentVerdict::Accept { gap: 3000, trim: 0 }
        );
        // A forged segment far from the stream, ahead or behind.
        assert_eq!(
            admit_acked(&m, CLIENT, seg(1_000_000_000, 100)),
            SegmentVerdict::Drop
        );
        assert_eq!(
            admit_acked(&m, CLIENT, seg(4200 + TCP_WINDOW, 1)),
            SegmentVerdict::Drop
        );
        assert_eq!(
            admit_acked(&m, CLIENT, seg(4200u32.wrapping_sub(1 << 30), 100)),
            SegmentVerdict::Drop
        );
        // The stream goes on.
        assert_eq!(admit_acked(&m, CLIENT, seg(4200, 5)), ACCEPT);
    }

    #[test]
    fn tcp_rst_counts_only_in_window() {
        let m = tcp_manager();
        let mut req = seg(1000, 100);
        req.ack = Some(7_000_000); // the server's next byte
        assert_eq!(admit_acked(&m, CLIENT, req), ACCEPT);
        // The server never sent data: its RST is checked against the
        // client's acknowledgment. A spoofed one with a guessed sequence
        // number is out of window...
        assert_eq!(admit_acked(&m, SERVER, rst(123_456)), SegmentVerdict::Drop);
        assert_eq!(
            admit_acked(&m, SERVER, rst(6_999_999)),
            SegmentVerdict::Drop
        );
        // Inside the window but not at the next byte: still not honoured.
        assert_eq!(
            admit_acked(&m, SERVER, rst(7_000_010)),
            SegmentVerdict::Drop
        );
        // ...the real one, at the acknowledged sequence number, is.
        assert_eq!(admit_acked(&m, SERVER, rst(7_000_000)), ACCEPT);
        // A client RST behind the stream (stale) is dropped, also when its
        // payload reaches past the next byte (Codex: seq 1099, 2 bytes, at
        // 1100 expected): it is not trimmed into place.
        assert_eq!(admit_acked(&m, CLIENT, rst(1050)), SegmentVerdict::Drop);
        let overlap = TcpSegment {
            rst: true,
            ..seg(1099, 2)
        };
        assert_eq!(admit_acked(&m, CLIENT, overlap), SegmentVerdict::Drop);
        assert_eq!(admit_acked(&m, CLIENT, rst(1100)), ACCEPT);
    }

    /// Codex R12 #4: an RST is judged by its raw sequence number. A
    /// SYN+RST one byte behind with one byte of data (the SYN adjustment
    /// would place it at the next byte) is dropped.
    #[test]
    fn tcp_syn_rst_is_judged_by_its_raw_sequence_number() {
        let m = tcp_manager();
        assert_eq!(admit_acked(&m, CLIENT, seg(4000, 1000)), ACCEPT); // next 5000
        let syn_rst = TcpSegment {
            syn: true,
            rst: true,
            ..seg(4999, 1)
        };
        assert_eq!(admit_acked(&m, CLIENT, syn_rst), SegmentVerdict::Drop);
        assert_eq!(admit_acked(&m, CLIENT, rst(5000)), ACCEPT);
    }

    /// Codex R12 #4: after a side's FIN (which takes one sequence number),
    /// its RST at the FIN's own number is accepted, as Linux does in its
    /// closing states; one byte further behind is not, nor is an RST at
    /// that number without a FIN.
    #[test]
    fn tcp_rst_after_fin_may_reuse_the_fins_number() {
        let m = tcp_manager();
        let fin = TcpSegment {
            fin: true,
            ..seg(1000, 100)
        };
        assert_eq!(admit_acked(&m, CLIENT, fin), ACCEPT); // next 1101
        assert_eq!(admit_acked(&m, CLIENT, rst(1099)), SegmentVerdict::Drop);
        assert_eq!(admit_acked(&m, CLIENT, rst(1100)), ACCEPT);
        assert_eq!(admit_acked(&m, CLIENT, rst(1101)), ACCEPT);

        let m = tcp_manager();
        assert_eq!(admit_acked(&m, CLIENT, seg(1000, 100)), ACCEPT); // next 1100
        assert_eq!(admit_acked(&m, CLIENT, rst(1099)), SegmentVerdict::Drop);
    }

    #[test]
    fn tcp_acknowledgment_must_match_the_other_stream() {
        let m = tcp_manager();
        let with_ack = |seq, len, ack| TcpSegment {
            ack: Some(ack),
            ..seg(seq, len)
        };
        assert_eq!(admit_acked(&m, CLIENT, with_ack(1000, 100, 50_000)), ACCEPT);
        assert_eq!(admit_acked(&m, SERVER, with_ack(50_000, 10, 1100)), ACCEPT);
        // A forger whose sequence number landed in the window, but whose
        // acknowledgment is far from the server's stream, is rejected.
        assert_eq!(
            admit_acked(&m, CLIENT, with_ack(1600, 10, 50_010 + TCP_WINDOW)),
            SegmentVerdict::Drop
        );
        assert_eq!(
            admit_acked(
                &m,
                CLIENT,
                with_ack(1100, 10, 50_010u32.wrapping_sub(TCP_WINDOW))
            ),
            SegmentVerdict::Drop,
            "lagging that far is never genuine"
        );
        assert_eq!(admit_acked(&m, CLIENT, with_ack(1100, 10, 50_010)), ACCEPT);
    }

    /// Audit M1: once the handshake is done Linux discards a segment that
    /// carries neither ACK, SYN nor RST (`tcp_rcv_established`,
    /// `tcp_rcv_state_process`), so its bytes never reach the receiver. A
    /// blind forger who clears ACK must not get away with guessing the
    /// sequence number alone: data, a FIN or a bare segment at the next
    /// byte or inside the window is dropped. A RST without ACK is still
    /// judged by its sequence number, and a SYN (Fast Open data) needs no
    /// ACK.
    #[test]
    fn tcp_segment_without_ack_is_dropped() {
        let m = tcp_manager();
        let with_ack = |seq, len, ack| TcpSegment {
            ack: Some(ack),
            ..seg(seq, len)
        };
        assert_eq!(admit_acked(&m, CLIENT, with_ack(1000, 100, 50_000)), ACCEPT);
        assert_eq!(admit_acked(&m, SERVER, with_ack(50_000, 10, 1100)), ACCEPT);
        let no_ack = |seq, len| seg(seq, len);
        // In the window, ahead of the next byte (a gap the parser would
        // account for), and at the next byte.
        assert_eq!(
            admit_raw(&m, CLIENT, no_ack(1100 + 4096, 100)),
            SegmentVerdict::Drop
        );
        assert_eq!(
            admit_raw(&m, CLIENT, no_ack(1100, 100)),
            SegmentVerdict::Drop
        );
        let fin = TcpSegment {
            fin: true,
            ..no_ack(1100, 0)
        };
        assert_eq!(admit_raw(&m, CLIENT, fin), SegmentVerdict::Drop);
        // The stream is where it was: the genuine next segment fits.
        assert_eq!(admit_acked(&m, CLIENT, with_ack(1100, 10, 50_010)), ACCEPT);
        assert_eq!(admit_raw(&m, CLIENT, rst(1110)), ACCEPT);
    }

    /// Review H1: a SYN mid-connection, ACK clear, in the window (with
    /// data, at the next byte or ahead of it), is dropped: it would
    /// otherwise skip the acknowledgment check.
    #[test]
    fn tcp_syn_without_ack_mid_connection_is_dropped() {
        let m = tcp_manager();
        let with_ack = |seq, len, ack| TcpSegment {
            ack: Some(ack),
            ..seg(seq, len)
        };
        assert_eq!(admit_raw(&m, CLIENT, with_ack(1000, 100, 50_000)), ACCEPT);
        assert_eq!(admit_raw(&m, SERVER, with_ack(50_000, 10, 1100)), ACCEPT);
        for seq in [1099, 1100 + 4096] {
            let syn = TcpSegment {
                syn: true,
                ..seg(seq, 100)
            };
            assert_eq!(admit_raw(&m, CLIENT, syn), SegmentVerdict::Drop, "{seq}");
        }
        // With a far ACK too.
        let syn = TcpSegment {
            syn: true,
            ack: Some(50_010u32.wrapping_add(1 << 30)),
            ..seg(1099, 100)
        };
        assert_eq!(admit_raw(&m, CLIENT, syn), SegmentVerdict::Drop);
        assert_eq!(admit_raw(&m, CLIENT, with_ack(1100, 10, 50_010)), ACCEPT);
    }

    /// Re-review: a bare SYN (ACK clear) from the side that has not sent
    /// yet, once the other side has, is dropped: it would place that
    /// side's stream where a forger chose. A SYN+ACK there still counts.
    #[test]
    fn tcp_bare_syn_from_the_silent_side_is_dropped() {
        let m = tcp_manager();
        let with_ack = |seq, len, ack| TcpSegment {
            ack: Some(ack),
            ..seg(seq, len)
        };
        assert_eq!(admit_raw(&m, CLIENT, with_ack(1000, 100, 50_000)), ACCEPT);
        let bare = TcpSegment {
            syn: true,
            ..seg(49_999, 10)
        };
        assert_eq!(admit_raw(&m, SERVER, bare), SegmentVerdict::Drop);
        let syn_ack = TcpSegment {
            syn: true,
            ..with_ack(49_999, 10, 1100)
        };
        assert_eq!(admit_raw(&m, SERVER, syn_ack), ACCEPT);
    }

    /// Audit M1: with the other side silent so far, a segment's ACK is
    /// checked against what this side acknowledged before.
    #[test]
    fn tcp_ack_is_checked_against_earlier_acks_when_the_peer_is_silent() {
        let m = tcp_manager();
        let with_ack = |seq, len, ack| TcpSegment {
            ack: Some(ack),
            ..seg(seq, len)
        };
        assert_eq!(
            admit_acked(&m, CLIENT, with_ack(1000, 100, 7_000_000)),
            ACCEPT
        );
        // Ahead of the next byte, with an acknowledgment far ahead or far
        // behind: a guess, not the client.
        assert_eq!(
            admit_acked(&m, CLIENT, with_ack(1150, 10, 7_000_000 + 2 * TCP_WINDOW)),
            SegmentVerdict::Drop
        );
        assert_eq!(
            admit_acked(
                &m,
                CLIENT,
                with_ack(1100, 10, 7_000_000u32.wrapping_sub(2 * TCP_WINDOW))
            ),
            SegmentVerdict::Drop
        );
        assert_eq!(
            admit_acked(&m, CLIENT, with_ack(1100, 10, 7_000_000)),
            ACCEPT
        );
    }

    #[test]
    fn tcp_syn_and_fin_take_one_sequence_number() {
        let m = tcp_manager();
        // TCP Fast Open: data in the SYN starts at ISN + 1.
        let mut syn = seg(999, 10);
        syn.syn = true;
        assert_eq!(admit_acked(&m, CLIENT, syn), ACCEPT);
        assert_eq!(admit_acked(&m, CLIENT, seg(1010, 10)), ACCEPT);
        let mut fin = seg(1020, 0);
        fin.fin = true;
        assert_eq!(admit_acked(&m, CLIENT, fin), ACCEPT);
        assert_eq!(
            admit_acked(&m, CLIENT, fin),
            SegmentVerdict::Drop,
            "retransmitted FIN"
        );
    }

    #[test]
    fn tcp_loss_beyond_the_window_resyncs_on_the_peers_ack() {
        let m = tcp_manager();
        assert_eq!(admit_acked(&m, CLIENT, seg(1, 10)), ACCEPT);
        assert_eq!(admit_acked(&m, SERVER, seg(0, 100)), ACCEPT);
        // 20 MB of the server's data were lost: out of window...
        let far = 100 + 20_000_000;
        assert_eq!(admit_acked(&m, SERVER, seg(far, 100)), SegmentVerdict::Drop);
        // ...until the client, at its next byte, acknowledges past it. The
        // same acknowledgment on a guessed sequence number is rejected.
        let ack = |seq| TcpSegment {
            ack: Some(far + 100),
            ..seg(seq, 10)
        };
        assert_eq!(admit_acked(&m, CLIENT, ack(5000)), SegmentVerdict::Drop);
        assert_eq!(admit_acked(&m, CLIENT, ack(11)), ACCEPT);
        assert_eq!(
            admit_acked(&m, SERVER, seg(far + 100, 10)),
            SegmentVerdict::Accept { gap: far, trim: 0 }
        );
    }

    #[test]
    fn fin_from_both_sides_finishes_connection() {
        let m = ConnectionFsmManager::new(16);
        let client = (0x0A000002, 51000);
        let server = (0x0A000001, 80);
        m.get_or_create_with_server(7, Protocol::Http1, Some(server));
        // Half-close: the server may still answer.
        assert!(!m.note_fin(7, client, Direction::Ingress));
        assert!(!m.note_fin(7, client, Direction::Ingress), "repeat FIN");
        assert!(m.note_fin(7, server, Direction::Egress));
        assert!(
            !m.note_fin(99, client, Direction::Egress),
            "unknown connection"
        );
    }

    #[test]
    fn test_new_buffer_is_empty() {
        let buf = StreamBuffer::new();
        assert!(buf.is_empty());
        assert_eq!(buf.len(), 0);
        assert_eq!(buf.data(), &[] as &[u8]);
    }

    #[test]
    fn test_extend_and_data() {
        let mut buf = StreamBuffer::new();
        buf.extend(b"hello").unwrap();
        assert_eq!(buf.data(), b"hello");
        assert_eq!(buf.len(), 5);

        buf.extend(b" world").unwrap();
        assert_eq!(buf.data(), b"hello world");
        assert_eq!(buf.len(), 11);
    }

    #[test]
    fn test_consume_partial() {
        let mut buf = StreamBuffer::new();
        buf.extend(b"hello world").unwrap();

        buf.consume(6);
        assert_eq!(buf.data(), b"world");
        assert_eq!(buf.len(), 5);
    }

    #[test]
    fn test_consume_all() {
        let mut buf = StreamBuffer::new();
        buf.extend(b"hello").unwrap();

        buf.consume(5);
        assert!(buf.is_empty());
    }

    #[test]
    #[should_panic(expected = "consume(10) exceeds buffer length 5")]
    fn test_consume_overflow_panics() {
        let mut buf = StreamBuffer::new();
        buf.extend(b"hello").unwrap();
        buf.consume(10);
    }

    #[test]
    fn test_clear() {
        let mut buf = StreamBuffer::new();
        buf.extend(b"hello world").unwrap();
        buf.clear();
        assert!(buf.is_empty());
        assert_eq!(buf.len(), 0);
    }

    #[test]
    fn test_max_size_overflow_returns_err() {
        let mut buf = StreamBuffer::with_max_size(10);
        assert!(buf.extend(b"12345").is_ok());
        assert!(buf.extend(b"12345").is_ok());
        assert!(buf.extend(b"x").is_err());
        assert_eq!(buf.len(), 10);
        assert_eq!(buf.data(), b"1234512345");
    }

    #[test]
    fn test_max_size_exact_fit() {
        let mut buf = StreamBuffer::with_max_size(5);
        assert!(buf.extend(b"12345").is_ok());
        assert_eq!(buf.len(), 5);
        assert!(buf.extend(b"6").is_err());
    }

    #[test]
    fn test_extend_consume_extend_cycle() {
        let mut buf = StreamBuffer::with_max_size(10);
        buf.extend(b"12345678").unwrap();
        buf.consume(5);
        assert_eq!(buf.data(), b"678");
        buf.extend(b"abcdefg").unwrap();
        assert_eq!(buf.data(), b"678abcdefg");
        assert_eq!(buf.len(), 10);
    }

    #[test]
    fn test_default_max_size() {
        let buf = StreamBuffer::new();
        let mut large = StreamBuffer::with_max_size(DEFAULT_MAX_SIZE);
        let chunk = vec![0u8; 1024];
        for _ in 0..256 {
            large.extend(&chunk).unwrap();
        }
        assert_eq!(large.len(), 256 * 1024);
        assert!(large.extend(b"x").is_err());
        drop(buf);
    }

    // ── FsmResult Tests ─────────────────────────────────────────────────────

    #[test]
    fn test_fsm_result_waiting_for_more() {
        let result = FsmResult::WaitingForMore;
        match result {
            FsmResult::WaitingForMore => {}
            _ => panic!("Expected WaitingForMore"),
        }
    }

    #[test]
    fn test_fsm_result_message_complete() {
        let msg = L7Message::new(Protocol::Http1, Direction::Egress, 1000);
        let result = FsmResult::MessageComplete(msg);
        if let FsmResult::MessageComplete(m) = result {
            assert_eq!(m.protocol, Protocol::Http1);
        } else {
            panic!("Expected MessageComplete");
        }
    }

    #[test]
    fn test_fsm_result_messages() {
        let msg1 = L7Message::new(Protocol::Http1, Direction::Egress, 1000);
        let msg2 = L7Message::new(Protocol::Http1, Direction::Ingress, 2000);
        let result = FsmResult::Messages(vec![msg1, msg2]);
        if let FsmResult::Messages(msgs) = result {
            assert_eq!(msgs.len(), 2);
        } else {
            panic!("Expected Messages");
        }
    }

    #[test]
    fn test_fsm_result_error() {
        let result = FsmResult::Error("parse failed".to_string());
        if let FsmResult::Error(e) = result {
            assert_eq!(e, "parse failed");
        } else {
            panic!("Expected Error");
        }
    }

    #[test]
    fn test_fsm_result_connection_closed() {
        let result = FsmResult::ConnectionClosed;
        match result {
            FsmResult::ConnectionClosed => {}
            _ => panic!("Expected ConnectionClosed"),
        }
    }

    // ── ConnectionFsmManager Tests ───────────────────────────────────────────

    #[test]
    fn test_manager_new() {
        let manager = ConnectionFsmManager::new(1000);
        assert!(manager.is_empty());
        assert_eq!(manager.len(), 0);
    }

    #[test]
    fn test_manager_default() {
        let manager = ConnectionFsmManager::default();
        assert!(manager.is_empty());
        assert_eq!(manager.len(), 0);
    }

    #[test]
    fn test_manager_get_or_create_returns_created() {
        let manager = ConnectionFsmManager::new(1000);

        let result = manager.get_or_create(1, Protocol::Http1);

        assert_eq!(result, CreateResult::Created);
        assert!(manager.contains(1));
        assert_eq!(manager.len(), 1);
    }

    #[test]
    fn test_manager_get_or_create_same_conn_id() {
        let manager = ConnectionFsmManager::new(1000);

        manager.get_or_create(1, Protocol::Http1);
        let result = manager.get_or_create(1, Protocol::Redis);

        assert_eq!(result, CreateResult::AlreadyExists);
        assert_eq!(manager.len(), 1);
    }

    #[test]
    fn test_manager_multiple_connections() {
        let manager = ConnectionFsmManager::new(1000);

        manager.get_or_create(1, Protocol::Http1);
        manager.get_or_create(2, Protocol::Redis);
        manager.get_or_create(3, Protocol::Mysql);

        assert_eq!(manager.len(), 3);
        assert!(manager.contains(1));
        assert!(manager.contains(2));
        assert!(manager.contains(3));
    }

    #[test]
    fn test_manager_close_connection() {
        let manager = ConnectionFsmManager::new(1000);

        manager.get_or_create(1, Protocol::Http1);
        assert_eq!(manager.len(), 1);

        manager.close_connection(1);

        assert!(manager.is_empty());
        assert!(!manager.contains(1));
    }

    #[test]
    fn test_manager_close_nonexistent_connection() {
        let manager = ConnectionFsmManager::new(1000);

        manager.close_connection(999);

        assert!(manager.is_empty());
    }

    #[test]
    fn test_manager_connection_state() {
        let manager = ConnectionFsmManager::new(1000);

        manager.get_or_create(1, Protocol::Http1);

        let state = manager.connection_state(1);
        assert!(state.is_some());

        let state = manager.connection_state(999);
        assert!(state.is_none());
    }

    #[test]
    fn test_manager_process_packet_missing_connection() {
        let manager = ConnectionFsmManager::new(1000);

        let result = manager.process_packet(999, Direction::Egress, b"data", 1000);

        assert!(result.is_none());
    }

    #[test]
    fn test_manager_evict_idle_no_effect_on_recent() {
        let manager = ConnectionFsmManager::new(1000);

        manager.get_or_create(1, Protocol::Http1);
        manager.get_or_create(2, Protocol::Redis);

        assert_eq!(manager.len(), 2);

        manager.evict_idle(std::time::Duration::from_secs(3600));

        assert_eq!(manager.len(), 2);
    }

    #[test]
    fn test_manager_max_connections_eviction() {
        let manager = ConnectionFsmManager::new(2);

        manager.get_or_create(1, Protocol::Http1);
        manager.get_or_create(2, Protocol::Redis);

        assert_eq!(manager.len(), 2);

        let result = manager.get_or_create(3, Protocol::Mysql);

        assert_eq!(result, CreateResult::CreatedWithEviction(1));
        assert_eq!(manager.len(), 2);
        assert!(manager.contains(3));
    }

    #[test]
    fn test_eviction_removes_least_recently_seen_in_batches() {
        let cap = 64;
        let manager = ConnectionFsmManager::new(cap);
        for id in 0..cap as u64 {
            manager.get_or_create(id, Protocol::Dns);
        }
        // Touch the first half so the second half is older.
        std::thread::sleep(std::time::Duration::from_millis(2));
        for id in 0..32u64 {
            manager.process_packet(id, Direction::Egress, b"", 0);
        }
        let result = manager.get_or_create(1000, Protocol::Dns);
        assert_eq!(result, CreateResult::CreatedWithEviction(cap / 16));
        assert_eq!(manager.len(), cap - cap / 16 + 1);
        assert!(
            (0..32u64).all(|id| manager.contains(id)),
            "recent ones kept"
        );
        // The next inserts fit without another scan.
        for id in 0..(cap / 16 - 1) as u64 {
            assert_eq!(
                manager.get_or_create(2000 + id, Protocol::Dns),
                CreateResult::Created
            );
        }
    }

    // ── A TLS key first seen mid-connection (Codex #5) ───────────────────

    fn h2_frame(t: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let mut f = (payload.len() as u32).to_be_bytes()[1..].to_vec();
        f.extend([t, flags]);
        f.extend(stream.to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    /// A SYN+ACK names the server from the kernel, as a socket role does:
    /// the parser is told its directions are the socket's
    /// (`direction_from_role`), and so is a parser that replaces it after a
    /// gap. A server whose first bytes are a client preface then does not
    /// swap the sides: the client's request closes no stream.
    #[test]
    fn syn_ack_server_keeps_directions_through_a_replacement() {
        const CLIENT: Endpoint = (0x0A00_0002, 51000);
        const SERVER: Endpoint = (0x0A00_0001, 8080);
        let pri = super::super::detect::HTTP2_PREFACE;
        let settings = h2_frame(0x4, 0, 0, &[]);
        let req = h2_frame(0x1, 0x4 | 0x1, 1, &[0x83, 0x86, 0x84]);
        let completes = |m: &ConnectionFsmManager, src: Endpoint, d: &[u8]| {
            matches!(
                m.process_packet_from(1, src, Direction::Egress, d, 0),
                Some(FsmResult::MessageComplete(_) | FsmResult::Messages(_))
            )
        };
        let m = ConnectionFsmManager::new(4);
        m.note_syn(1, CLIENT, false, 100);
        m.note_syn(1, SERVER, true, 500);
        m.get_or_create(1, Protocol::Http2);
        assert!(m.connections.get(&1).unwrap().role);
        assert!(!completes(&m, CLIENT, &settings));
        assert!(!completes(&m, SERVER, pri));
        assert!(!completes(&m, CLIENT, &req), "sides not swapped");
        // A gap the parser cannot place replaces it; the new one is told too.
        assert!(m.skip_from(1, CLIENT, Direction::Egress, 3, 0).is_none());
        assert!(!completes(&m, CLIENT, &settings));
        assert!(!completes(&m, SERVER, pri));
        assert!(!completes(&m, CLIENT, &req), "replacement not swapped");
    }

    /// A client preface on `Egress` after other bytes replaces the parser
    /// (latched); on a role-pinned connection the replacement keeps its
    /// socket-role directions. Nothing it does after reading that preface
    /// shows the flag (no later preface can swap), so it is read directly:
    /// every replacement carries what the entry knows.
    #[test]
    fn preface_replacement_keeps_role_directions() {
        const CLIENT: Endpoint = (0x0A00_0002, 51000);
        const SERVER: Endpoint = (0x0A00_0001, 8080);
        let pri = super::super::detect::HTTP2_PREFACE;
        let m = ConnectionFsmManager::new(4);
        m.note_syn(1, CLIENT, false, 100);
        m.note_syn(1, SERVER, true, 500);
        m.get_or_create(1, Protocol::Grpc);
        let fsm_ptr = |m: &ConnectionFsmManager| {
            &*m.connections.get(&1).unwrap().fsm as *const dyn ProtocolFsm as *const u8
        };
        m.process_packet_from(1, CLIENT, Direction::Egress, &h2_frame(0x4, 0, 0, &[]), 0);
        let before = fsm_ptr(&m);
        m.process_packet_from(1, CLIENT, Direction::Egress, pri, 1);
        let entry = m.connections.get(&1).unwrap();
        assert!(entry.fsm.uncertain(), "replaced, latched");
        drop(entry);
        assert_ne!(fsm_ptr(&m), before, "the parser was replaced");
        assert!(m.connections.get(&1).unwrap().fsm.directions_from_role());
    }

    /// A Write that begins inside a DATA payload whose bytes are a client
    /// preface, SETTINGS and a HEADERS block (`GET` `/forged`), then a
    /// `:status 200` reply: what a key first seen mid-connection can get
    /// when a Write starts where Go's buffered writer cut a frame.
    fn forged_start() -> (Vec<u8>, Vec<u8>) {
        let mut w = super::super::detect::HTTP2_PREFACE.to_vec();
        w.extend(h2_frame(0x4, 0, 0, &[]));
        w.extend(h2_frame(
            0x1,
            0x4 | 0x1,
            1,
            &[0x82, 0x04, 7, b'/', b'f', b'o', b'r', b'g', b'e', b'd'],
        ));
        (w, h2_frame(0x1, 0x4 | 0x1, 1, &[0x88]))
    }

    /// The paths a key's parser exports for `forged_start`, fed as its
    /// first payloads after `start` ran on the new entry.
    fn first_paths(
        m: &ConnectionFsmManager,
        key: u64,
        start: impl FnOnce(&ConnectionFsmManager),
    ) -> Vec<Option<String>> {
        let (client, server) = ((0, 1), (0, 2));
        m.get_or_create_with_server(key, Protocol::Http2, Some(server));
        start(m);
        let (w, reply) = forged_start();
        m.process_packet_from(key, client, Direction::Egress, &w, 1);
        match m.process_packet_from(key, server, Direction::Ingress, &reply, 2) {
            Some(FsmResult::Messages(ms)) => ms.into_iter().map(|m| m.path).collect(),
            Some(FsmResult::MessageComplete(m)) => vec![m.path],
            _ => vec![],
        }
    }

    /// Every TLS key starts latched, whatever came before it (an OpenSSL
    /// `TlsNew` for the object included): a first record that looks like a
    /// client preface decodes nothing.
    #[test]
    fn test_every_tls_key_starts_latched() {
        let m = ConnectionFsmManager::new(16);
        let paths = first_paths(&m, 9, |m| m.start_tls(9));
        assert_eq!(paths, vec![None]);
        // The same bytes on a TCP connection seen from its start decode:
        // the latch, not the bytes, withholds them.
        let m = ConnectionFsmManager::new(16);
        let paths = first_paths(&m, 9, |_| {});
        assert_eq!(paths, vec![Some("/forged".to_string())]);
    }

    /// A parser replaced after a gap it could not account for keeps its
    /// key's TLS ruling (`ConnectionEntry::tls`). A DNS entry on a TLS key
    /// (detection never makes one, dns.rs module docs) parses nothing after
    /// the replacement; on a UDP flow (the control) the replacement, late,
    /// still reads a whole message.
    #[test]
    fn test_replacement_parser_keeps_the_tls_ruling() {
        let (client, server) = ((0, 1), (0, 2));
        let mut answer = vec![0x12, 0x34, 0x81, 0x00, 0, 1, 0, 1, 0, 0, 0, 0];
        answer.extend(b"\x06canary\x07example\x00\x00\x01\x00\x01");
        answer.extend([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 0, 7]);
        let run = |tls: bool| {
            let m = ConnectionFsmManager::new(16);
            m.get_or_create_with_server(9, Protocol::Dns, Some(server));
            if tls {
                m.start_tls(9);
            } else {
                m.mark_joined_late(9);
            }
            m.skip_from(9, client, Direction::Egress, 64, 1);
            let r = m.process_packet_from(9, server, Direction::Ingress, &answer, 2);
            format!("{r:?}")
        };
        let udp = run(false);
        assert!(udp.contains("canary.example"), "control: {udp}");
        let tls = run(true);
        assert!(!tls.contains("canary"), "{tls}");
    }
}
