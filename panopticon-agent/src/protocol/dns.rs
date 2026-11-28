#![allow(dead_code)]

//! DNS protocol parser (RFC 1035).
//!
//! Over UDP (port 53) each packet is a complete message. Over TCP (large
//! responses, zone transfers, resolvers that prefer it) every message is
//! prefixed with a 2-byte length (RFC 1035 §4.2.2) and is reassembled
//! across segments; the transport is recognised from the first message.
//!
//! One message is exported per query/response exchange, when the response
//! arrives: `method` "QUERY", `path` the query name, `status` the RCODE, the
//! `qtype` header, resolved records (A, AAAA, CNAME, SRV) in `payload_text`.
//! A response whose query was not seen is still exported, named from its
//! own question section.
//!
//! DNS cache integration uses Option A: resolved records are returned in
//! `L7Message.dns_answers` (name, IPv4, TTL), kept apart from `headers`.
//! The event loop extracts these and feeds `DnsCache::insert_observed()`.
//! Only an answer to a query seen on the same flow (same transaction ID and
//! question name), sent by the flow's server side to the side that asked,
//! carries them: an unsolicited or spoofed response, or one the querying
//! side sent itself, is exported as a message but names nothing (F8, F12,
//! audit M2). Of its A records, only those whose owner is the query name
//! or a CNAME target reached from it name the query (audit L5).
//!
//! Responses pair with queries by transaction ID and name, never by order.
//! A parser that did not see its flow from the start
//! ([`ProtocolParser::joined_late`], which the event loop also calls for
//! every new UDP flow, since a datagram carries no stream position):
//! - over UDP every datagram is a whole message, so there is no boundary to
//!   lose, but such a parser cannot tell a UDP flow from a TCP connection
//!   joined mid-stream that it took for UDP: it reads only datagrams whose
//!   sections account for every byte, and drops the rest;
//! - over TCP a length prefix found from there may lie inside a message,
//!   so for the rest of the connection messages keep the method and sizes
//!   only (no name, record, status or DNS answer).
//!
//! DNS is never parsed from TLS plaintext: DNS over TLS (port 853) is not
//! decoded, and a TLS key's learned port 53 says nothing about the bytes in
//! its records. Detection never picks DNS for a TLS key
//! (detect.rs `detect_tls_protocol`); should a DNS parser get one anyway,
//! [`ProtocolParser::tls_unproven_start`] makes it export nothing.

use std::collections::HashMap;

use super::fsm::StreamBuffer;
use super::{Direction, L7Message, ParseResult, Protocol, ProtocolParser};

// ── Constants ────────────────────────────────────────────────────────────

/// Maximum pending queries before evicting the oldest.
const MAX_PENDING_QUERIES: usize = 1024;

/// Maximum recursion depth for DNS name pointer decompression.
const MAX_NAME_RECURSION: usize = 10;

/// RFC 1035 §2.3.4: a name is at most 255 bytes on the wire, so at most 127
/// labels. Compression lets a peer point many records at one long run of
/// labels; these limits bound each expanded name.
const MAX_NAME_WIRE_LEN: usize = 255;
const MAX_LABELS: usize = 127;

/// Answer records decoded per response. With the name limits this bounds
/// the output of one message to roughly 64 * 300 bytes.
const MAX_ANSWERS: usize = 64;

// DNS record types
const TYPE_A: u16 = 1;
const TYPE_CNAME: u16 = 5;
const TYPE_AAAA: u16 = 28;
const TYPE_SRV: u16 = 33;

// DNS RCODE values
const RCODE_NOERROR: u16 = 0;

// ── Parser State ─────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq)]
enum State {
    /// Ready to process the next DNS packet.
    Idle,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Transport {
    Udp,
    /// Length-prefixed messages on a byte stream.
    Tcp,
}

/// A query waiting for its response.
struct PendingQuery {
    qname: String,
    qtype: u16,
    timestamp_ns: u64,
    size: u64,
}

/// DNS protocol parser.
pub struct DnsParser {
    state: State,
    /// Decided on the first message; `None` until then.
    transport: Option<Transport>,
    /// TCP reassembly, client→server and server→client.
    client_buf: StreamBuffer,
    server_buf: StreamBuffer,
    /// Maps transaction ID → the query.
    pending_queries: HashMap<u16, PendingQuery>,
    /// The flow was not seen from its start (see the module docs).
    late: bool,
    /// A TLS key: nothing is parsed or exported (see the module docs).
    tls: bool,
}

/// TCP if the first segment is a 2-byte length (sent on its own) or exactly
/// one length-prefixed message with one question. A UDP message matches
/// only if its transaction ID equals its length minus 2 and its QDCOUNT
/// field (the TCP reading's flags) is right too.
fn looks_like_tcp(data: &[u8]) -> bool {
    if data.len() == 2 {
        return true; // no UDP DNS message is this short
    }
    data.len() >= 14
        && u16::from_be_bytes([data[0], data[1]]) as usize + 2 == data.len()
        && u16::from_be_bytes([data[6], data[7]]) == 1
}

impl DnsParser {
    pub fn new() -> Self {
        Self {
            state: State::Idle,
            transport: None,
            client_buf: StreamBuffer::new(),
            server_buf: StreamBuffer::new(),
            pending_queries: HashMap::new(),
            late: false,
            tls: false,
        }
    }

    /// TCP messages of a late parser: the method and sizes only.
    fn scrub(&self, result: ParseResult) -> ParseResult {
        let ParseResult::Messages(mut msgs) = result else {
            return result;
        };
        if self.late && self.transport == Some(Transport::Tcp) {
            for m in &mut msgs {
                for f in [&mut m.path, &mut m.payload_text] {
                    if let Some(mut s) = f.take() {
                        zeroize::Zeroize::zeroize(&mut s);
                    }
                }
                m.headers.clear();
                m.dns_answers.clear();
                m.status = None;
                m.latency_ns = None;
            }
        }
        ParseResult::Messages(msgs)
    }

    /// One complete DNS message, sent client→server (`Egress`) or
    /// server→client (`Ingress`): the connection manager maps capture
    /// direction to these from the flow's server endpoint, whichever hook
    /// captured it. The QR bit says whether it is a query or a response.
    /// Only a query from the client side opens an exchange, and only a
    /// response from the server side can answer one (audit M2): a process
    /// that sends a query and then its own "answer" on the same socket
    /// names nothing.
    fn message(&mut self, data: &[u8], direction: Direction, timestamp_ns: u64) -> ParseResult {
        if data.len() < 12 {
            return ParseResult::Error("DNS packet too short".into());
        }
        let flags = u16::from_be_bytes([data[2], data[3]]);
        match ((flags >> 15) & 1 == 1, direction) {
            (true, _) => self.parse_response(data, direction == Direction::Ingress, timestamp_ns),
            (false, Direction::Egress) => self.parse_query(data, timestamp_ns),
            // A query from the server side asks the client nothing it
            // answers on this flow.
            (false, Direction::Ingress) => ParseResult::NeedMoreData,
        }
    }

    /// Record a query until its response arrives.
    fn parse_query(&mut self, data: &[u8], timestamp_ns: u64) -> ParseResult {
        let id = u16::from_be_bytes([data[0], data[1]]);
        let qdcount = u16::from_be_bytes([data[4], data[5]]);

        if qdcount == 0 {
            return ParseResult::NeedMoreData;
        }

        // Parse the first question
        let (qname, offset) = match parse_dns_name(data, 12) {
            Some(r) => r,
            None => return ParseResult::Error("DNS: failed to parse QNAME".into()),
        };

        if offset + 4 > data.len() {
            return ParseResult::Error("DNS: truncated question section".into());
        }

        let qtype = u16::from_be_bytes([data[offset], data[offset + 1]]);

        // Evict oldest if at capacity
        if self.pending_queries.len() >= MAX_PENDING_QUERIES
            && let Some(&oldest_id) = self
                .pending_queries
                .iter()
                .min_by_key(|(_, q)| q.timestamp_ns)
                .map(|(id, _)| id)
        {
            self.pending_queries.remove(&oldest_id);
        }

        self.pending_queries.insert(
            id,
            PendingQuery {
                qname,
                qtype,
                timestamp_ns,
                size: data.len() as u64,
            },
        );
        ParseResult::NeedMoreData
    }

    /// Parse a DNS response and export it with its query. `from_server`:
    /// it came from the flow's server side, so it may answer a query.
    fn parse_response(&mut self, data: &[u8], from_server: bool, timestamp_ns: u64) -> ParseResult {
        let id = u16::from_be_bytes([data[0], data[1]]);
        let flags = u16::from_be_bytes([data[2], data[3]]);
        let rcode = flags & 0x000F;
        let qdcount = u16::from_be_bytes([data[4], data[5]]) as usize;
        let ancount = u16::from_be_bytes([data[6], data[7]]) as usize;

        // Question section: the first question names the exchange if the
        // query was not seen.
        let mut offset = 12;
        let mut question: Option<(String, u16)> = None;
        for _ in 0..qdcount {
            let (name, new_offset) = match parse_dns_name(data, offset) {
                Some(r) => r,
                None => return ParseResult::Error("DNS: failed to parse question name".into()),
            };
            if new_offset + 4 > data.len() {
                return ParseResult::Error("DNS: truncated question section".into());
            }
            if question.is_none() {
                question = Some((
                    name,
                    u16::from_be_bytes([data[new_offset], data[new_offset + 1]]),
                ));
            }
            offset = new_offset + 4; // skip QTYPE + QCLASS
        }
        // The response must answer the query this flow sent: from the
        // server side, same ID and same question. Anything else (an
        // unsolicited or spoofed answer, one the querying side sent
        // itself, or one the agent joined too late to see asked) is still
        // exported, but must not name addresses in the DNS cache.
        let matched = from_server
            && question.as_ref().is_some_and(|(name, _)| {
                self.pending_queries
                    .get(&id)
                    .is_some_and(|p| p.qname.eq_ignore_ascii_case(name))
            });
        let pending = if matched {
            self.pending_queries.remove(&id)
        } else {
            None
        };
        let (qname, qtype) = match (&pending, question) {
            (Some(p), _) => (Some(p.qname.clone()), Some(p.qtype)),
            (None, Some((name, qtype))) => (Some(name), Some(qtype)),
            (None, None) => (None, None),
        };

        // Parse answer section
        let mut resolved_ips = Vec::new();
        let mut cname_targets = Vec::new();
        let mut srv_targets = Vec::new();
        let mut headers = Vec::new();
        let mut answers = Vec::new();
        if let Some(qtype) = qtype {
            headers.push(("qtype".into(), qtype_to_string(qtype).to_string()));
        }

        // Names that stand for the query name: itself, and each CNAME
        // target reached from it (audit L5). An A record names the query
        // only when its owner is one of them; any other owner in the
        // answer section is not what was asked.
        let mut chain: Vec<String> = qname.iter().cloned().collect();
        let in_chain =
            |chain: &[String], owner: &str| chain.iter().any(|n| n.eq_ignore_ascii_case(owner));
        for _ in 0..ancount.min(MAX_ANSWERS) {
            if offset >= data.len() {
                break;
            }

            let (owner, name_end) = match parse_dns_name(data, offset) {
                Some(r) => r,
                None => break,
            };
            offset = name_end;

            if offset + 10 > data.len() {
                break;
            }

            let rtype = u16::from_be_bytes([data[offset], data[offset + 1]]);
            // rclass at offset+2..offset+4 (unused)
            let ttl = u32::from_be_bytes([
                data[offset + 4],
                data[offset + 5],
                data[offset + 6],
                data[offset + 7],
            ]);
            let rdlength = u16::from_be_bytes([data[offset + 8], data[offset + 9]]) as usize;
            offset += 10;

            if offset + rdlength > data.len() {
                break;
            }

            let rdata = &data[offset..offset + rdlength];

            match rtype {
                TYPE_A if rdlength == 4 => {
                    let ip = u32::from_be_bytes([rdata[0], rdata[1], rdata[2], rdata[3]]);
                    resolved_ips.push(std::net::Ipv4Addr::from(ip).to_string());
                    if let Some(domain) = qname
                        .as_deref()
                        .filter(|d| matched && !d.is_empty() && in_chain(&chain, &owner))
                    {
                        answers.push(super::DnsAnswer {
                            name: domain.to_string(),
                            ip,
                            ttl_secs: ttl,
                        });
                    }
                }
                TYPE_AAAA if rdlength == 16 => {
                    let octets: [u8; 16] = rdata.try_into().unwrap();
                    resolved_ips.push(std::net::Ipv6Addr::from(octets).to_string());
                }
                TYPE_CNAME => {
                    if let Some((cname, _)) = parse_dns_name(data, offset) {
                        if in_chain(&chain, &owner) && !in_chain(&chain, &cname) {
                            chain.push(cname.clone());
                        }
                        cname_targets.push(cname);
                    }
                }
                TYPE_SRV if rdlength >= 6 => {
                    let priority = u16::from_be_bytes([rdata[0], rdata[1]]);
                    let weight = u16::from_be_bytes([rdata[2], rdata[3]]);
                    let port = u16::from_be_bytes([rdata[4], rdata[5]]);
                    if let Some((target, _)) = parse_dns_name(data, offset + 6) {
                        srv_targets.push(format!(
                            "{}:{} (pri={}, w={})",
                            target, port, priority, weight
                        ));
                    }
                }
                _ => {
                    // Unknown record type, skip
                }
            }

            offset += rdlength;
        }

        // Build L7Message
        let mut msg = L7Message::new(Protocol::Dns, Direction::Ingress, timestamp_ns);
        msg.method = Some("QUERY".into());
        msg.path = qname;
        msg.status = Some(rcode as u32);
        msg.response_size_bytes = data.len() as u64;
        msg.headers = headers;
        msg.dns_answers = answers;
        if let Some(p) = pending {
            msg.latency_ns = Some(timestamp_ns.saturating_sub(p.timestamp_ns));
            msg.request_size_bytes = p.size;
        }

        // Build payload_text from resolved records
        let mut parts = Vec::new();
        parts.extend(resolved_ips);
        parts.extend(cname_targets);
        parts.extend(srv_targets);
        if !parts.is_empty() {
            msg.payload_text = Some(parts.join(", "));
        }

        ParseResult::Messages(vec![msg])
    }

    /// Reassemble length-prefixed messages from a TCP stream.
    fn feed_tcp(&mut self, data: &[u8], direction: Direction, timestamp_ns: u64) -> ParseResult {
        let mut buf = std::mem::take(match direction {
            Direction::Egress => &mut self.client_buf,
            Direction::Ingress => &mut self.server_buf,
        });
        let mut out = Vec::new();
        let mut result = None;
        if buf.extend(data).is_err() {
            result = Some(ParseResult::Error("DNS TCP buffer overflow".into()));
        }
        while result.is_none() && buf.len() >= 2 {
            let d = buf.data();
            let len = u16::from_be_bytes([d[0], d[1]]) as usize;
            if d.len() < 2 + len {
                break;
            }
            match self.message(&d[2..2 + len], direction, timestamp_ns) {
                ParseResult::Messages(m) => out.extend(m),
                ParseResult::NeedMoreData => {}
                err @ ParseResult::Error(_) => result = Some(err),
            }
            buf.consume(2 + len);
        }
        match direction {
            Direction::Egress => self.client_buf = buf,
            Direction::Ingress => self.server_buf = buf,
        }
        match result {
            Some(err) => err,
            None if out.is_empty() => ParseResult::NeedMoreData,
            None => ParseResult::Messages(out),
        }
    }
}

impl ProtocolParser for DnsParser {
    fn feed(&mut self, data: &[u8], direction: Direction, timestamp_ns: u64) -> ParseResult {
        if self.tls {
            return ParseResult::NeedMoreData;
        }
        let transport = *self.transport.get_or_insert(if looks_like_tcp(data) {
            Transport::Tcp
        } else {
            Transport::Udp
        });
        let result = match transport {
            // A late parser's "datagram" may be a TCP segment from inside a
            // message: only one that is exactly a DNS message is read.
            Transport::Udp if self.late && !is_whole_message(data) => ParseResult::NeedMoreData,
            Transport::Udp => self.message(data, direction, timestamp_ns),
            Transport::Tcp => self.feed_tcp(data, direction, timestamp_ns),
        };
        self.scrub(result)
    }

    /// See the module docs: over UDP a message boundary cannot be lost;
    /// over TCP it can, for the rest of the connection.
    fn joined_late(&mut self) {
        self.late = true;
    }

    /// DNS is never read from TLS plaintext (module docs): drop what is
    /// buffered and parse nothing more on this connection.
    fn tls_unproven_start(&mut self) {
        self.tls = true;
        self.pending_queries.clear();
        self.client_buf = StreamBuffer::new();
        self.server_buf = StreamBuffer::new();
    }

    fn protocol(&self) -> Protocol {
        Protocol::Dns
    }

    fn state_name(&self) -> &'static str {
        match self.state {
            State::Idle => "idle",
        }
    }
}

/// Whether `data` is exactly one DNS message: a header, then questions
/// and resource records whose encodings account for every byte.
fn is_whole_message(data: &[u8]) -> bool {
    if data.len() < 12 {
        return false;
    }
    let count = |i: usize| u16::from_be_bytes([data[i], data[i + 1]]) as usize;
    let (qd, records) = (count(4), count(6) + count(8) + count(10));
    let mut at = 12;
    for _ in 0..qd {
        let Some((_, end)) = parse_dns_name(data, at) else {
            return false;
        };
        at = end + 4;
        if at > data.len() {
            return false;
        }
    }
    for _ in 0..records {
        let Some((_, end)) = parse_dns_name(data, at) else {
            return false;
        };
        if end + 10 > data.len() {
            return false;
        }
        at = end + 10 + u16::from_be_bytes([data[end + 8], data[end + 9]]) as usize;
        if at > data.len() {
            return false;
        }
    }
    at == data.len()
}

// ── DNS Name Parsing ─────────────────────────────────────────────────────

/// Parse a DNS name from `data` starting at `offset`.
/// Returns (name, offset_after_name) or None on error.
/// Handles label compression pointers (0xC0 prefix).
fn parse_dns_name(data: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut offset = start;
    let mut jumped = false;
    let mut end_offset = 0; // The position after the name in the original data
    let mut recursion = 0;
    let mut wire_len = 1; // the terminating root label

    loop {
        if offset >= data.len() {
            return None;
        }

        let len_byte = data[offset];

        if len_byte == 0 {
            // End of name
            if !jumped {
                end_offset = offset + 1;
            }
            break;
        }

        if (len_byte & 0xC0) == 0xC0 {
            // Compression pointer
            if offset + 1 >= data.len() {
                return None;
            }
            if !jumped {
                end_offset = offset + 2;
            }
            let pointer = ((len_byte as usize & 0x3F) << 8) | (data[offset + 1] as usize);
            // Only backward pointers: they reference names already written.
            if pointer >= offset {
                return None;
            }
            offset = pointer;
            jumped = true;
            recursion += 1;
            if recursion > MAX_NAME_RECURSION {
                return None;
            }
            continue;
        }
        if len_byte & 0xC0 != 0 {
            return None; // reserved label types (0x40, 0x80)
        }

        // Regular label
        let label_len = len_byte as usize;
        wire_len += 1 + label_len;
        if wire_len > MAX_NAME_WIRE_LEN || labels.len() >= MAX_LABELS {
            return None;
        }
        offset += 1;
        if offset + label_len > data.len() {
            return None;
        }
        let label = String::from_utf8_lossy(&data[offset..offset + label_len]).into_owned();
        labels.push(label);
        offset += label_len;
    }

    let name = if labels.is_empty() {
        ".".to_string()
    } else {
        labels.join(".")
    };

    Some((name, end_offset))
}

/// Convert a DNS query type to a human-readable string.
fn qtype_to_string(qtype: u16) -> &'static str {
    match qtype {
        TYPE_A => "A",
        TYPE_CNAME => "CNAME",
        TYPE_AAAA => "AAAA",
        TYPE_SRV => "SRV",
        15 => "MX",
        2 => "NS",
        6 => "SOA",
        16 => "TXT",
        12 => "PTR",
        255 => "ANY",
        _ => "OTHER",
    }
}

// ── Helper: Build DNS Packets for Tests ──────────────────────────────────

#[cfg(test)]
pub(crate) mod test_helpers {
    /// Encode a DNS name as a sequence of length-prefixed labels.
    pub fn encode_dns_name(name: &str) -> Vec<u8> {
        let mut buf = Vec::new();
        for label in name.split('.') {
            buf.push(label.len() as u8);
            buf.extend_from_slice(label.as_bytes());
        }
        buf.push(0); // terminator
        buf
    }

    /// Build a minimal DNS query packet.
    pub fn build_dns_query(id: u16, qname: &str, qtype: u16) -> Vec<u8> {
        let mut pkt = Vec::new();
        // Header
        pkt.extend_from_slice(&id.to_be_bytes()); // ID
        pkt.extend_from_slice(&0u16.to_be_bytes()); // Flags: standard query
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
        pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
        pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
        // Question
        pkt.extend_from_slice(&encode_dns_name(qname));
        pkt.extend_from_slice(&qtype.to_be_bytes()); // QTYPE
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
        pkt
    }

    /// Build a DNS response with answer records.
    /// Each answer is (name_bytes, rtype, ttl, rdata).
    pub fn build_dns_response(
        id: u16,
        rcode: u16,
        qname: &str,
        qtype: u16,
        answers: &[(&[u8], u16, u32, &[u8])],
    ) -> Vec<u8> {
        let mut pkt = Vec::new();
        // Header
        pkt.extend_from_slice(&id.to_be_bytes());
        let flags: u16 = 0x8000 | rcode; // QR=1 (response) + RCODE
        pkt.extend_from_slice(&flags.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
        pkt.extend_from_slice(&(answers.len() as u16).to_be_bytes()); // ANCOUNT
        pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
        // Question section
        pkt.extend_from_slice(&encode_dns_name(qname));
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
        // Answer section
        for (name_bytes, rtype, ttl, rdata) in answers {
            pkt.extend_from_slice(name_bytes);
            pkt.extend_from_slice(&rtype.to_be_bytes());
            pkt.extend_from_slice(&1u16.to_be_bytes()); // CLASS = IN
            pkt.extend_from_slice(&ttl.to_be_bytes());
            pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            pkt.extend_from_slice(rdata);
        }
        pkt
    }
}

#[cfg(test)]
mod tests {
    use super::test_helpers::*;
    use super::*;

    /// Codex R12 #1, the second line of defence: a DNS parser that is told
    /// its key is TLS (`tls_unproven_start`) parses nothing, whatever it
    /// buffered before or reads after.
    #[test]
    fn test_tls_key_parses_nothing() {
        let mut m = vec![0x12, 0x34, 0x81, 0x00, 0, 1, 0, 1, 0, 0, 0, 0];
        m.extend(b"\x06canary\x07example\x00\x00\x01\x00\x01");
        m.extend([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 0, 7]);
        let mut framed = (m.len() as u16).to_be_bytes().to_vec();
        framed.extend(&m);
        let mut query = framed.clone();
        query[4] = 0x01; // QR clear: the query

        let mut control = DnsParser::new();
        control.feed(&query, Direction::Egress, 1);
        assert!(matches!(
            control.feed(&framed, Direction::Ingress, 2),
            ParseResult::Messages(_)
        ));

        let mut p = DnsParser::new();
        p.feed(&query[..5], Direction::Egress, 1);
        p.tls_unproven_start();
        p.feed(&query[5..], Direction::Egress, 1);
        for data in [&framed[..], &m[..]] {
            assert!(matches!(
                p.feed(data, Direction::Ingress, 2),
                ParseResult::NeedMoreData
            ));
        }
    }

    /// F11: names are bounded at 255 wire bytes, pointers go backward only,
    /// and answers per message are capped.
    #[test]
    fn test_name_expansion_is_bounded() {
        let long = format!("{0}.{0}.{0}.{1}", "a".repeat(63), "b".repeat(60)); // 254 bytes
        let too_long = format!("{0}.{0}.{0}.{0}", "a".repeat(63)); // 257 bytes
        assert!(parse_dns_name(&encode_dns_name(&long), 0).is_some());
        assert!(parse_dns_name(&encode_dns_name(&too_long), 0).is_none());
        // A pointer to itself or forward is refused.
        assert!(parse_dns_name(&[0xC0, 0x00], 0).is_none());
        assert!(parse_dns_name(&[0xC0, 0x02, 0x00], 0).is_none());

        // 1000 CNAME answers all pointing at the 254-byte question name.
        let ptr: &[u8] = &[0xC0, 0x0C];
        let answers: Vec<(&[u8], u16, u32, &[u8])> =
            (0..1000).map(|_| (ptr, TYPE_CNAME, 60, ptr)).collect();
        let resp = build_dns_response(7, RCODE_NOERROR, &long, TYPE_CNAME, &answers);
        let ParseResult::Messages(msgs) = DnsParser::new().feed(&resp, Direction::Ingress, 1)
        else {
            panic!("expected a message");
        };
        let out = msgs[0].payload_text.as_deref().unwrap_or("").len();
        assert!(out <= MAX_ANSWERS * 300, "payload_text is {out} bytes");
    }

    #[test]
    fn test_parse_a_record_response() {
        let mut parser = DnsParser::new();

        // Send query
        let query = build_dns_query(0x1234, "nginx.default.svc.cluster.local", TYPE_A);
        parser.feed(&query, Direction::Egress, 1000);

        // Build response with A record: 10.0.0.1
        let name = encode_dns_name("nginx.default.svc.cluster.local");
        let rdata = [10u8, 0, 0, 1];
        let resp = build_dns_response(
            0x1234,
            RCODE_NOERROR,
            "nginx.default.svc.cluster.local",
            TYPE_A,
            &[(&name, TYPE_A, 300, &rdata)],
        );

        let result = parser.feed(&resp, Direction::Ingress, 2000);
        match result {
            ParseResult::Messages(msgs) => {
                assert_eq!(msgs.len(), 1);
                assert_eq!(msgs[0].method.as_deref(), Some("QUERY"));
                assert_eq!(
                    msgs[0].path.as_deref(),
                    Some("nginx.default.svc.cluster.local")
                );
                assert_eq!(msgs[0].status, Some(0));
                assert_eq!(msgs[0].latency_ns, Some(1000));
                assert!(msgs[0].payload_text.as_ref().unwrap().contains("10.0.0.1"));
                let a = &msgs[0].dns_answers;
                assert_eq!(a.len(), 1);
                assert_eq!(a[0].name, "nginx.default.svc.cluster.local");
            }
            other => panic!("expected Messages, got {other:?}"),
        }
    }

    fn a_records(result: ParseResult) -> Vec<String> {
        let ParseResult::Messages(msgs) = result else {
            panic!("expected a message, got {result:?}");
        };
        assert_eq!(msgs.len(), 1, "the response is still exported");
        msgs[0]
            .dns_answers
            .iter()
            .map(|a| format!("{}|{}|{}", a.name, a.ip, a.ttl_secs))
            .collect()
    }

    /// F8 / F12: only an answer to a query seen on this flow names an
    /// address; an unsolicited or mismatched one is exported, unnamed.
    #[test]
    fn test_only_answers_to_seen_queries_name_addresses() {
        let answer = |id, qname: &str| {
            let name = encode_dns_name(qname);
            build_dns_response(
                id,
                RCODE_NOERROR,
                qname,
                TYPE_A,
                &[(&name, TYPE_A, 60, &[203, 0, 113, 5])],
            )
        };
        // Unsolicited: no query at all.
        let mut p = DnsParser::new();
        assert!(
            a_records(p.feed(&answer(0x1111, "api.stripe.com"), Direction::Ingress, 1)).is_empty()
        );
        // Right ID, other question.
        p.feed(
            &build_dns_query(0x2222, "app.internal", TYPE_A),
            Direction::Egress,
            2,
        );
        assert!(
            a_records(p.feed(&answer(0x2222, "api.stripe.com"), Direction::Ingress, 3)).is_empty()
        );
        // Right question, other ID.
        assert!(
            a_records(p.feed(&answer(0x2223, "app.internal"), Direction::Ingress, 4)).is_empty()
        );
        // The real answer still matches: the forgeries did not consume the query.
        assert_eq!(
            a_records(p.feed(&answer(0x2222, "APP.internal"), Direction::Ingress, 5)),
            vec![format!(
                "app.internal|{}|60",
                u32::from_be_bytes([203, 0, 113, 5])
            )]
        );
        // A replayed answer to an already answered query names nothing.
        assert!(
            a_records(p.feed(&answer(0x2222, "app.internal"), Direction::Ingress, 6)).is_empty()
        );
    }

    #[test]
    fn test_parse_aaaa_response() {
        let mut parser = DnsParser::new();

        let query = build_dns_query(0x2222, "ipv6.example.com", TYPE_AAAA);
        parser.feed(&query, Direction::Egress, 1000);

        // AAAA record: ::1 (all zeros except last byte)
        let name = encode_dns_name("ipv6.example.com");
        let mut rdata = [0u8; 16];
        rdata[15] = 1; // ::1
        let resp = build_dns_response(
            0x2222,
            RCODE_NOERROR,
            "ipv6.example.com",
            TYPE_AAAA,
            &[(&name, TYPE_AAAA, 600, &rdata)],
        );

        let result = parser.feed(&resp, Direction::Ingress, 2000);
        match result {
            ParseResult::Messages(msgs) => {
                assert_eq!(msgs.len(), 1);
                assert_eq!(msgs[0].status, Some(0));
                // Should contain IPv6 address
                assert!(msgs[0].payload_text.is_some());
                // No A answer for AAAA
                assert!(msgs[0].dns_answers.is_empty());
            }
            other => panic!("expected Messages, got {other:?}"),
        }
    }

    #[test]
    fn test_parse_cname_chain() {
        let mut parser = DnsParser::new();

        let query = build_dns_query(0x3333, "www.example.com", TYPE_A);
        parser.feed(&query, Direction::Egress, 1000);

        // Response with CNAME → A
        let name1 = encode_dns_name("www.example.com");
        let cname_rdata = encode_dns_name("cdn.example.com");
        let name2 = encode_dns_name("cdn.example.com");
        let a_rdata = [93u8, 184, 216, 34]; // 93.184.216.34

        let resp = build_dns_response(
            0x3333,
            RCODE_NOERROR,
            "www.example.com",
            TYPE_A,
            &[
                (&name1, TYPE_CNAME, 3600, &cname_rdata),
                (&name2, TYPE_A, 300, &a_rdata),
            ],
        );

        let result = parser.feed(&resp, Direction::Ingress, 2000);
        match result {
            ParseResult::Messages(msgs) => {
                assert_eq!(msgs.len(), 1);
                let text = msgs[0].payload_text.as_ref().unwrap();
                assert!(text.contains("93.184.216.34"));
                assert!(text.contains("cdn.example.com"));
            }
            other => panic!("expected Messages, got {other:?}"),
        }
    }

    #[test]
    fn test_parse_nxdomain() {
        let mut parser = DnsParser::new();

        let query = build_dns_query(0x4444, "nonexistent.example.com", TYPE_A);
        parser.feed(&query, Direction::Egress, 1000);

        // NXDOMAIN response (RCODE=3), no answers
        let resp = build_dns_response(
            0x4444,
            3, // NXDOMAIN
            "nonexistent.example.com",
            TYPE_A,
            &[],
        );

        let result = parser.feed(&resp, Direction::Ingress, 2000);
        match result {
            ParseResult::Messages(msgs) => {
                assert_eq!(msgs.len(), 1);
                assert_eq!(msgs[0].status, Some(3)); // NXDOMAIN
                assert!(msgs[0].payload_text.is_none());
            }
            other => panic!("expected Messages, got {other:?}"),
        }
    }

    #[test]
    fn test_compressed_name_pointer() {
        // Build a packet where the answer uses a compression pointer to the question name
        let mut pkt = Vec::new();
        // Header
        pkt.extend_from_slice(&0x5555u16.to_be_bytes()); // ID
        pkt.extend_from_slice(&0x8000u16.to_be_bytes()); // Flags: response
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        pkt.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT
        pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

        // Question: "example.com" at offset 12
        let qname = encode_dns_name("example.com");
        pkt.extend_from_slice(&qname);
        pkt.extend_from_slice(&TYPE_A.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN

        // Answer: pointer to offset 12 (the question name)
        pkt.push(0xC0); // compression pointer
        pkt.push(12); // offset = 12
        pkt.extend_from_slice(&TYPE_A.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        pkt.extend_from_slice(&60u32.to_be_bytes()); // TTL
        pkt.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        pkt.extend_from_slice(&[1u8, 2, 3, 4]); // RDATA: 1.2.3.4

        let mut parser = DnsParser::new();
        // First send a query to set up pending
        let query = build_dns_query(0x5555, "example.com", TYPE_A);
        parser.feed(&query, Direction::Egress, 1000);

        let result = parser.feed(&pkt, Direction::Ingress, 2000);
        match result {
            ParseResult::Messages(msgs) => {
                assert_eq!(msgs.len(), 1);
                assert!(msgs[0].payload_text.as_ref().unwrap().contains("1.2.3.4"));
            }
            other => panic!("expected Messages, got {other:?}"),
        }
    }

    #[test]
    fn test_multi_answer_response() {
        let mut parser = DnsParser::new();

        let query = build_dns_query(0x6666, "multi.example.com", TYPE_A);
        parser.feed(&query, Direction::Egress, 1000);

        let name = encode_dns_name("multi.example.com");
        let resp = build_dns_response(
            0x6666,
            RCODE_NOERROR,
            "multi.example.com",
            TYPE_A,
            &[
                (&name, TYPE_A, 300, &[10u8, 0, 0, 1]),
                (&name, TYPE_A, 300, &[10u8, 0, 0, 2]),
                (&name, TYPE_A, 300, &[10u8, 0, 0, 3]),
            ],
        );

        let result = parser.feed(&resp, Direction::Ingress, 2000);
        match result {
            ParseResult::Messages(msgs) => {
                assert_eq!(msgs.len(), 1);
                let text = msgs[0].payload_text.as_ref().unwrap();
                assert!(text.contains("10.0.0.1"));
                assert!(text.contains("10.0.0.2"));
                assert!(text.contains("10.0.0.3"));
                assert_eq!(msgs[0].dns_answers.len(), 3);
            }
            other => panic!("expected Messages, got {other:?}"),
        }
    }

    #[test]
    fn test_query_response_latency_matching() {
        let mut parser = DnsParser::new();

        let query = build_dns_query(0x7777, "latency.test", TYPE_A);
        parser.feed(&query, Direction::Egress, 1_000_000);

        let name = encode_dns_name("latency.test");
        let resp = build_dns_response(
            0x7777,
            RCODE_NOERROR,
            "latency.test",
            TYPE_A,
            &[(&name, TYPE_A, 60, &[127u8, 0, 0, 1])],
        );

        let result = parser.feed(&resp, Direction::Ingress, 1_500_000);
        match result {
            ParseResult::Messages(msgs) => {
                assert_eq!(msgs[0].latency_ns, Some(500_000));
            }
            other => panic!("expected Messages, got {other:?}"),
        }
    }

    #[test]
    fn test_truncated_packet_error() {
        let mut parser = DnsParser::new();

        // Only 8 bytes — too short for DNS header (12 bytes)
        let data = [0u8; 8];
        let result = parser.feed(&data, Direction::Egress, 1000);
        assert!(matches!(result, ParseResult::Error(_)));
    }

    fn one(r: ParseResult) -> L7Message {
        match r {
            ParseResult::Messages(mut m) if m.len() == 1 => m.pop().unwrap(),
            other => panic!("expected one message, got {other:?}"),
        }
    }

    #[test]
    fn test_unknown_query_type_ignored() {
        let mut parser = DnsParser::new();

        let query = build_dns_query(0x8888, "mx.example.com", 15); // MX = 15
        parser.feed(&query, Direction::Egress, 1000);
        let resp = build_dns_response(0x8888, 0, "mx.example.com", 15, &[]);
        let msg = one(parser.feed(&resp, Direction::Ingress, 2000));
        assert_eq!(msg.method.as_deref(), Some("QUERY"));
        assert_eq!(msg.path.as_deref(), Some("mx.example.com"));
        assert!(
            msg.headers
                .contains(&("qtype".to_string(), "MX".to_string()))
        );
    }

    #[test]
    fn exchange_is_one_message_with_qtype_and_rcode() {
        let mut parser = DnsParser::new();
        let query = build_dns_query(0x0101, "nx-tok_1_.oracle.test", TYPE_A);
        assert!(
            matches!(
                parser.feed(&query, Direction::Egress, 1000),
                ParseResult::NeedMoreData
            ),
            "the query alone is not an exchange"
        );
        let resp = build_dns_response(0x0101, 3, "nx-tok_1_.oracle.test", TYPE_A, &[]);
        let msg = one(parser.feed(&resp, Direction::Ingress, 1500));
        assert_eq!(msg.method.as_deref(), Some("QUERY"));
        assert_eq!(msg.path.as_deref(), Some("nx-tok_1_.oracle.test"));
        assert_eq!(msg.status, Some(3));
        assert!(
            msg.headers
                .contains(&("qtype".to_string(), "A".to_string()))
        );
        assert_eq!(msg.request_size_bytes, query.len() as u64);
        assert_eq!(msg.latency_ns, Some(500));
    }

    /// Server-side capture: the query arrives on ingress and the answer
    /// leaves on egress. The connection manager maps both to the flow's
    /// client→server / server→client directions (from its server
    /// endpoint), so the exchange still pairs.
    #[test]
    fn query_captured_on_ingress_is_still_a_query() {
        use crate::protocol::fsm::{ConnectionFsmManager, FsmResult};
        let m = ConnectionFsmManager::new(4);
        let (cl, sv) = ((1, 40000), (2, 53));
        m.get_or_create_with_server(9, Protocol::Dns, Some(sv));
        let query = build_dns_query(0x0202, "svc.local", TYPE_A);
        assert!(matches!(
            m.process_packet_from(9, cl, Direction::Ingress, &query, 1000),
            Some(FsmResult::WaitingForMore)
        ));
        let resp = build_dns_response(0x0202, 0, "svc.local", TYPE_A, &[]);
        let Some(FsmResult::MessageComplete(msg)) =
            m.process_packet_from(9, sv, Direction::Egress, &resp, 2000)
        else {
            panic!("expected the exchange");
        };
        assert_eq!(msg.latency_ns, Some(1000));
    }

    #[test]
    fn response_without_query_named_from_question() {
        let mut parser = DnsParser::new();
        let resp = build_dns_response(0x0303, 2, "fail-tok_2_.oracle.test", TYPE_AAAA, &[]);
        let msg = one(parser.feed(&resp, Direction::Ingress, 2000));
        assert_eq!(msg.path.as_deref(), Some("fail-tok_2_.oracle.test"));
        assert_eq!(msg.status, Some(2));
        assert!(
            msg.headers
                .contains(&("qtype".to_string(), "AAAA".to_string()))
        );
    }

    #[test]
    fn aaaa_answer_in_canonical_form() {
        let mut parser = DnsParser::new();
        parser.feed(
            &build_dns_query(0x0404, "v6.test", TYPE_AAAA),
            Direction::Egress,
            1,
        );
        let name = encode_dns_name("v6.test");
        let mut rdata = [0u8; 16];
        rdata[0] = 0xfd;
        rdata[15] = 0x2a;
        let resp = build_dns_response(
            0x0404,
            0,
            "v6.test",
            TYPE_AAAA,
            &[(&name, TYPE_AAAA, 60, &rdata)],
        );
        let msg = one(parser.feed(&resp, Direction::Ingress, 2));
        assert_eq!(msg.payload_text.as_deref(), Some("fd00::2a"));
    }

    fn tcp(msg: &[u8]) -> Vec<u8> {
        let mut v = (msg.len() as u16).to_be_bytes().to_vec();
        v.extend_from_slice(msg);
        v
    }

    #[test]
    fn dns_over_tcp_length_prefixed_and_reassembled() {
        let mut parser = DnsParser::new();
        let query = tcp(&build_dns_query(0x0505, "a-tok_3_.oracle.test", TYPE_A));
        assert!(matches!(
            parser.feed(&query, Direction::Egress, 1000),
            ParseResult::NeedMoreData
        ));
        let name = encode_dns_name("a-tok_3_.oracle.test");
        let resp = tcp(&build_dns_response(
            0x0505,
            0,
            "a-tok_3_.oracle.test",
            TYPE_A,
            &[(&name, TYPE_A, 60, &[10, 0, 0, 3])],
        ));
        // Split across segments, the length prefix on its own.
        assert!(matches!(
            parser.feed(&resp[..2], Direction::Ingress, 2000),
            ParseResult::NeedMoreData
        ));
        assert!(matches!(
            parser.feed(&resp[2..20], Direction::Ingress, 2000),
            ParseResult::NeedMoreData
        ));
        let msg = one(parser.feed(&resp[20..], Direction::Ingress, 2000));
        assert_eq!(msg.path.as_deref(), Some("a-tok_3_.oracle.test"));
        assert_eq!(msg.status, Some(0));
        assert_eq!(msg.payload_text.as_deref(), Some("10.0.0.3"));
    }

    #[test]
    fn udp_response_is_not_mistaken_for_tcp() {
        // A UDP response with one answer: its ANCOUNT=1 sits where a TCP
        // reading's QDCOUNT would be.
        let mut parser = DnsParser::new();
        let name = encode_dns_name("x.test");
        let resp = build_dns_response(
            0x0606,
            0,
            "x.test",
            TYPE_A,
            &[(&name, TYPE_A, 60, &[1, 2, 3, 4])],
        );
        let msg = one(parser.feed(&resp, Direction::Ingress, 1));
        assert_eq!(msg.path.as_deref(), Some("x.test"));
    }

    #[test]
    fn test_parser_protocol() {
        let parser = DnsParser::new();
        assert_eq!(ProtocolParser::protocol(&parser), Protocol::Dns);
        assert_eq!(parser.state_name(), "idle");
    }

    // ── Late joins ───────────────────────────────────────────────────────

    const TYPE_TXT: u16 = 16;

    /// A TXT answer whose text holds a whole length-prefixed forged
    /// response naming a secret, over TCP; and the tail a parser joining
    /// at the forged prefix reads.
    fn txt_with_forged_response() -> (Vec<u8>, Vec<u8>) {
        let name = encode_dns_name("s3cret-tok.example");
        let forged = build_dns_response(
            0x0707,
            0,
            "s3cret-tok.example",
            TYPE_A,
            &[(&name, TYPE_A, 60, &[10, 6, 6, 6])],
        );
        let mut txt = vec![(forged.len() + 2) as u8];
        txt.extend_from_slice(&(forged.len() as u16).to_be_bytes());
        txt.extend_from_slice(&forged);
        let qname = encode_dns_name("cfg.example");
        let real = tcp(&build_dns_response(
            0x0101,
            0,
            "cfg.example",
            TYPE_TXT,
            &[(&qname, TYPE_TXT, 60, &txt)],
        ));
        let at = real
            .windows(forged.len())
            .position(|w| w == forged)
            .unwrap()
            - 2;
        let tail = real[at..].to_vec();
        (real, tail)
    }

    fn texts(r: ParseResult) -> Vec<L7Message> {
        match r {
            ParseResult::Messages(m) => m,
            _ => vec![],
        }
    }

    /// A TCP connection joined inside a message whose TXT text holds a
    /// length-prefixed forged response: nothing of it is exported with
    /// text, and it names no address.
    #[test]
    fn joined_late_tcp_inside_a_message_exports_no_forged_answer() {
        let (_, tail) = txt_with_forged_response();
        let mut p = DnsParser::new();
        p.joined_late();
        // The tail is exactly the forged prefix and message: read as TCP.
        let out = texts(p.feed(&tail, Direction::Ingress, 1));
        assert_eq!(p.transport, Some(Transport::Tcp));
        assert_eq!(out.len(), 1);
        for m in &out {
            assert_eq!((m.path.as_deref(), m.status), (None, None));
            assert!(m.dns_answers.is_empty() && m.payload_text.is_none());
            assert!(m.headers.is_empty());
        }
        // A segment that is not a whole message, taken for UDP: dropped.
        let mut p = DnsParser::new();
        p.joined_late();
        let mut segment = b"text".to_vec();
        segment.extend_from_slice(&tail[2..]);
        assert!(texts(p.feed(&segment, Direction::Ingress, 1)).is_empty());
        assert_eq!(p.transport, Some(Transport::Udp));
    }

    /// The same connection seen from its start exports the real TXT
    /// exchange, never the forged one.
    #[test]
    fn tcp_from_the_start_reads_the_real_message() {
        let (real, _) = txt_with_forged_response();
        let mut p = DnsParser::new();
        p.feed(
            &tcp(&build_dns_query(0x0101, "cfg.example", TYPE_TXT)),
            Direction::Egress,
            1,
        );
        let out = texts(p.feed(&real, Direction::Ingress, 2));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].path.as_deref(), Some("cfg.example"));
    }

    /// UDP: every datagram is a whole message, so a flow the event loop
    /// marks late (it does so for every new UDP flow) still pairs and
    /// names addresses, through the manager.
    #[test]
    fn late_udp_flow_still_exports_answers() {
        use crate::protocol::fsm::{ConnectionFsmManager, FsmResult};
        let m = ConnectionFsmManager::new(16);
        let (cl, sv) = ((1, 40000), (2, 53));
        m.get_or_create_with_server(9, Protocol::Dns, Some(sv));
        m.mark_joined_late(9);
        m.process_packet_from(
            9,
            cl,
            Direction::Egress,
            &build_dns_query(0x0909, "db.example", TYPE_A),
            1,
        );
        let name = encode_dns_name("db.example");
        let resp = build_dns_response(
            0x0909,
            0,
            "db.example",
            TYPE_A,
            &[(&name, TYPE_A, 60, &[10, 0, 0, 9])],
        );
        let out = match m.process_packet_from(9, sv, Direction::Ingress, &resp, 2) {
            Some(FsmResult::Messages(v)) => v,
            Some(FsmResult::MessageComplete(v)) => vec![v],
            _ => vec![],
        };
        assert_eq!(out[0].path.as_deref(), Some("db.example"));
        assert_eq!(out[0].dns_answers.len(), 1);
        assert!(out[0].latency_ns.is_some());
        // A datagram with trailing bytes is not a whole message: dropped.
        let mut bad = resp.clone();
        bad.extend_from_slice(b"junk");
        assert!(matches!(
            m.process_packet_from(9, sv, Direction::Ingress, &bad, 3),
            Some(FsmResult::WaitingForMore) | None
        ));
    }

    /// Audit M2: a process that sends a query and then, on the same
    /// socket, a "response" to it names nothing: an answer counts only
    /// when it comes from the server side of the flow (the parser's
    /// `Ingress`, as the connection manager maps it from the socket's
    /// server endpoint). The forged datagram leaves the query pending, so
    /// the real answer still names its address.
    #[test]
    fn answer_sent_by_the_querying_side_names_nothing() {
        use crate::protocol::fsm::{ConnectionFsmManager, FsmResult};
        let m = ConnectionFsmManager::new(16);
        let (cl, sv) = ((1, 40000), (2, 53));
        m.get_or_create_with_server(9, Protocol::Dns, Some(sv));
        m.mark_joined_late(9);
        let send =
            |src, data: &[u8], ts| match m.process_packet_from(9, src, Direction::Egress, data, ts)
            {
                Some(FsmResult::Messages(v)) => v,
                Some(FsmResult::MessageComplete(v)) => vec![v],
                _ => vec![],
            };
        let answer = |ip: [u8; 4]| {
            let name = encode_dns_name("payments-db.internal");
            build_dns_response(
                0x1234,
                0,
                "payments-db.internal",
                TYPE_A,
                &[(&name, TYPE_A, 60, &ip)],
            )
        };
        send(
            cl,
            &build_dns_query(0x1234, "payments-db.internal", TYPE_A),
            1,
        );
        let forged = send(cl, &answer([10, 0, 0, 66]), 2);
        assert!(
            forged.iter().all(|m| m.dns_answers.is_empty()),
            "{forged:?}"
        );
        let real = send(sv, &answer([10, 0, 0, 5]), 3);
        assert_eq!(real.len(), 1, "{real:?}");
        assert_eq!(
            real[0].dns_answers.iter().map(|a| a.ip).collect::<Vec<_>>(),
            vec![u32::from_be_bytes([10, 0, 0, 5])]
        );
        // A query arriving from the server side opens no exchange either.
        let mut p = DnsParser::new();
        p.feed(
            &build_dns_query(0x4321, "svc.local", TYPE_A),
            Direction::Ingress,
            1,
        );
        let name = encode_dns_name("svc.local");
        let resp = build_dns_response(
            0x4321,
            0,
            "svc.local",
            TYPE_A,
            &[(&name, TYPE_A, 60, &[10, 0, 0, 7])],
        );
        assert!(a_records(p.feed(&resp, Direction::Ingress, 2)).is_empty());
    }

    /// Audit L5: an A record is attributed to the query name only when its
    /// owner is that name or a CNAME target reached from it; an unrelated
    /// owner in the answer section names nothing.
    #[test]
    fn a_records_of_another_owner_are_not_attributed_to_the_query() {
        let mut p = DnsParser::new();
        p.feed(
            &build_dns_query(0x0505, "api.example.com", TYPE_A),
            Direction::Egress,
            1,
        );
        let q = encode_dns_name("api.example.com");
        let edge = encode_dns_name("edge.cdn.test");
        let other = encode_dns_name("unrelated.test");
        let resp = build_dns_response(
            0x0505,
            0,
            "api.example.com",
            TYPE_A,
            &[
                (&q, TYPE_CNAME, 60, &edge),
                (&edge, TYPE_A, 60, &[10, 0, 0, 1]),
                (&other, TYPE_A, 60, &[10, 0, 0, 9]),
                (&q, TYPE_A, 60, &[10, 0, 0, 2]),
            ],
        );
        assert_eq!(
            a_records(p.feed(&resp, Direction::Ingress, 2)),
            vec![
                format!("api.example.com|{}|60", u32::from_be_bytes([10, 0, 0, 1])),
                format!("api.example.com|{}|60", u32::from_be_bytes([10, 0, 0, 2])),
            ]
        );
    }
}
