#![allow(dead_code)]

//! Protocol parsing layer — FSM-based parsers that reassemble multi-packet
//! protocol transactions into structured `L7Message`s.
//!
//! Each connection gets a `Box<dyn ProtocolParser>` after protocol detection.
//! Parsers handle Keep-Alive reset internally (no separate reset method).

pub mod amqp;
mod credential_rules;
pub mod detect;
pub mod dns;
#[cfg(test)]
mod dup_tests;
pub mod fsm;
pub mod grpc;
pub mod http1;
pub mod http2;
pub mod kafka;
pub mod mysql;
pub mod postgres;
pub mod redis;
mod secrets;

pub use panopticon_common::Direction;

// ── Protocol Enum ────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    Http1,
    Http2,
    Grpc,
    Mysql,
    Postgres,
    Redis,
    Dns,
    Kafka,
    Amqp,
    Unknown,
}

impl std::fmt::Display for Protocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Protocol::Http1 => write!(f, "HTTP/1.1"),
            Protocol::Http2 => write!(f, "HTTP/2"),
            Protocol::Grpc => write!(f, "gRPC"),
            Protocol::Mysql => write!(f, "MySQL"),
            Protocol::Postgres => write!(f, "PostgreSQL"),
            Protocol::Redis => write!(f, "Redis"),
            Protocol::Dns => write!(f, "DNS"),
            Protocol::Kafka => write!(f, "Kafka"),
            Protocol::Amqp => write!(f, "AMQP"),
            Protocol::Unknown => write!(f, "Unknown"),
        }
    }
}

// ── L7Message ────────────────────────────────────────────────────────────

/// A fully parsed application-layer message, ready for PII scanning (Phase 5)
/// and service graph building (Phase 6).
///
/// Uses `String` (not `Cow<str>`) to avoid lifetime propagation through
/// async channels. The allocation cost is negligible compared to protocol parsing.
#[derive(Debug, Clone)]
pub struct L7Message {
    pub protocol: Protocol,
    pub direction: Direction,
    pub timestamp_ns: u64,
    /// Request→response delta, computed by the parser.
    pub latency_ns: Option<u64>,
    /// HTTP method, SQL command, Redis command.
    pub method: Option<String>,
    /// URI path, table name, Redis key.
    pub path: Option<String>,
    /// HTTP status code, MySQL/PG error code.
    pub status: Option<u32>,
    pub content_type: Option<String>,
    /// Decoded payload text for PII scanning (Phase 5). For HTTP this is the
    /// response body.
    pub payload_text: Option<String>,
    /// Decoded request body (e.g. HTTP POST/PUT payload, form data), when the
    /// protocol has one. Scanned and redacted like `payload_text`.
    pub request_text: Option<String>,
    /// Wire headers (HTTP, HTTP/2, gRPC metadata, AMQP/Kafka fields).
    pub headers: Vec<(String, String)>,
    /// DNS A answers, filled only by the DNS parser: kept apart from wire
    /// headers, which a peer controls.
    pub dns_answers: Vec<DnsAnswer>,
    pub request_size_bytes: u64,
    pub response_size_bytes: u64,
}

/// An A record answering a query seen on the same flow: feeds the DNS
/// cache that names services in the graph.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DnsAnswer {
    pub name: String,
    /// IPv4 address as a host-order integer, like `src_addr`.
    pub ip: u32,
    pub ttl_secs: u32,
}

impl L7Message {
    /// Create a new L7Message with required fields, optional fields set to None/empty.
    pub fn new(protocol: Protocol, direction: Direction, timestamp_ns: u64) -> Self {
        Self {
            protocol,
            direction,
            timestamp_ns,
            latency_ns: None,
            method: None,
            path: None,
            status: None,
            content_type: None,
            payload_text: None,
            request_text: None,
            headers: Vec::new(),
            dns_answers: Vec::new(),
            request_size_bytes: 0,
            response_size_bytes: 0,
        }
    }
}

/// `s` cut to at most `max` bytes, on a character boundary (slicing a
/// `&str` at an arbitrary byte index panics inside a multi-byte character).
pub fn truncate_utf8(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// What a masked credential value is replaced with, at the parser and in
/// the PII engine.
pub const REDACTED_CREDENTIAL: &str = "<REDACTED>";

// Installed by main's (Linux-only) startup and reload.
#[cfg(test)]
pub use credential_rules::LOADS as CREDENTIAL_RULE_LOADS;
#[cfg_attr(not(target_os = "linux"), allow(unused_imports))]
pub use credential_rules::{
    Builtin, CredentialRules, count_builtin, credential_matches, credential_rules,
    set_credential_rules,
};
pub use secrets::{
    Decision, FIELD_WITHHELD, FieldKind, decide, decide_as, has_credential_context,
    holds_credential_letters, is_credential_name, segmented_name_has_credential_word, sql_verb,
    withheld_statement,
};

// ponytail: process-wide switch so parsers need no config plumbing; fine
// while there is one agent per process. Set once at startup by
// `set_mask_credentials`; only ever flipped false -> true at runtime.
static MASK_CREDENTIALS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// Whether known credential forms (Redis AUTH, SQL credential statements,
/// credential headers, fields with credential context, `[credentials]`
/// patterns) are protected before any sink: best effort in the modes that
/// export fields (USER-GUIDE §5.3). `[privacy] mask_credentials`, default
/// true; false is only allowed in `full` mode.
pub fn mask_credentials_enabled() -> bool {
    MASK_CREDENTIALS.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn set_mask_credentials(on: bool) {
    MASK_CREDENTIALS.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// A SQL statement (query text and its bound values) as a parser exports
/// it: (method, text, bound values). With credential context and
/// `mask_credentials` on: only its verb as method and
/// `VERB <statement withheld>` as text, no bound value. The query is
/// wiped. A statement whose credential words are all bare names is
/// exported as written but without its bound values (nothing ties them
/// to a column).
pub fn export_statement(
    mut query: String,
    mut bound: Option<String>,
) -> (Option<String>, String, Option<String>) {
    let names_credential =
        mask_credentials_enabled() && secrets::has_any_sql_credential_context(&query);
    if names_credential && let Some(mut b) = bound.take() {
        zeroize::Zeroize::zeroize(&mut b);
    }
    if mask_credentials_enabled() && secrets::has_sql_credential_context(&query) {
        count_builtin();
        let shown = withheld_statement(&query);
        zeroize::Zeroize::zeroize(&mut query);
        if let Some(mut b) = bound {
            zeroize::Zeroize::zeroize(&mut b);
        }
        let verb = sql_verb(&shown).map(str::to_string);
        return (verb, shown, None);
    }
    let verb = sql_verb(&query).map(str::to_string);
    let shown = truncate_utf8(&query, 4096).to_string();
    (verb, shown, bound)
}

/// Protect `text` in place under `rules` (see [`decide`]; the built-in
/// rules only when `builtin`): credential values masked, or the field
/// replaced by [`FIELD_WITHHELD`].
pub fn protect_text_in(rules: &CredentialRules, text: &mut String, builtin: bool) {
    replace_with(text, decide(rules, text, builtin));
}

/// [`protect_text_in`], built-in rules on, for a field of a known kind
/// (an HTTP request path or a SQL statement may hold a bare name; see
/// [`decide_as`]).
pub fn protect_field_in(rules: &CredentialRules, text: &mut String, kind: FieldKind) {
    replace_with(text, decide_as(rules, text, true, kind));
}

fn replace_with(text: &mut String, decision: Decision) {
    if let Some(out) = decision.apply(text) {
        zeroize::Zeroize::zeroize(text);
        *text = out;
    }
}

// ── ParseResult ──────────────────────────────────────────────────────────

/// Result of feeding data to a protocol parser.
#[derive(Debug)]
pub enum ParseResult {
    /// Parser needs more data to produce a complete message.
    NeedMoreData,
    /// One or more complete L7 messages parsed.
    Messages(Vec<L7Message>),
    /// Unrecoverable parse error. Parser should be discarded.
    Error(String),
}

// ── ProtocolParser Trait ─────────────────────────────────────────────────

/// Trait for FSM-based protocol parsers.
///
/// Implementations must be `Send` (moved to worker tasks via `Box<dyn ProtocolParser>`).
/// The vtable dispatch cost (~2ns) is negligible vs the ~2µs per-event budget.
pub trait ProtocolParser: Send {
    /// Feed raw payload bytes to the parser.
    ///
    /// `direction` indicates whether data is from client (Egress) or server (Ingress).
    /// `timestamp_ns` is used for latency calculation (request→response delta).
    fn feed(&mut self, data: &[u8], direction: Direction, timestamp_ns: u64) -> ParseResult;

    /// The protocol this parser handles.
    fn protocol(&self) -> Protocol;

    /// Human-readable FSM state name (for debugging/logging).
    fn state_name(&self) -> &'static str;

    /// `n` bytes of the stream in `direction` were never captured (the packet
    /// or TLS buffer was larger than the capture cap, or ring records were
    /// lost). Account for them if the
    /// parser can stay in sync — e.g. by counting them against a known body
    /// length — and return the result. `None` means the parser cannot resync
    /// and must be replaced with a fresh one.
    fn skip(
        &mut self,
        _direction: Direction,
        _n: usize,
        _timestamp_ns: u64,
    ) -> Option<ParseResult> {
        None
    }

    /// Protocol version string, if detected (e.g., "8.0.32" for MySQL).
    fn protocol_version(&self) -> Option<&str> {
        None
    }

    /// Evidence that the parser did not see a direction of the stream from
    /// its first byte: a TCP side whose first byte was never placed
    /// (capture joined an open connection), or bytes lost that `skip`
    /// could not place. A parser that pairs replies with requests by order
    /// must stop trusting that pairing.
    fn joined_late(&mut self) {}

    /// A TLS key was seen for the first time. A TLS record carries no
    /// stream position, so nothing proves the key starts at its
    /// connection's first record, but nothing shows it does not either
    /// (unlike [`Self::joined_late`]). Each parser applies its TLS ruling
    /// (USER-GUIDE §5.3): HTTP/2, gRPC, Redis, AMQP, PostgreSQL and MySQL
    /// latch as for a late join; HTTP/1 withholds any request path with a
    /// credential word, Kafka names topic IDs in a connection-local map
    /// only, and DNS (never detected on a TLS key) parses nothing. The
    /// default does nothing.
    /// [`ConnectionFsmManager`](super::fsm::ConnectionFsmManager) applies
    /// it again to a parser that replaces the key's parser.
    fn tls_unproven_start(&mut self) {}

    /// The direction given to [`Self::feed`] comes from the kernel's
    /// socket role (client → server is `Egress`), not from the content:
    /// the peer's bytes must not re-decide which side is the client. Only
    /// process-relative directions (TLS uprobe records) leave it to the
    /// parser. HTTP/2 then reads a client preface only from `Egress`. The
    /// default does nothing.
    /// [`ConnectionFsmManager`](super::fsm::ConnectionFsmManager) applies
    /// it again to a parser that replaces the connection's parser.
    fn direction_from_role(&mut self) {}

    /// Whether [`Self::direction_from_role`] took effect (tests: no
    /// behaviour shows it once a preface has been read).
    #[cfg(test)]
    fn directions_from_role(&self) -> bool {
        false
    }

    /// The parser holds a latch that withholds what it can no longer
    /// read with certainty (HTTP/2: header state lost). The connection
    /// keeps it for its lifetime, past any parser replacement.
    fn uncertain(&self) -> bool {
        false
    }
}

// ── Parser state bounds (audit M5, M6) ───────────────────────────────────

/// Messages larger than a parser's stream buffer that were skipped by
/// their framing instead of ending the connection's parsing (audit M6).
static OVERSIZED_MESSAGES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// `panopticon_parser_oversized_messages_total`.
pub fn oversized_messages() -> u64 {
    OVERSIZED_MESSAGES.load(std::sync::atomic::Ordering::Relaxed)
}

pub(crate) fn count_oversized() {
    OVERSIZED_MESSAGES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// Bytes of parser state (queued requests, statement text, bodies and
/// headers being collected) all parsers of the process may hold, beside
/// their stream buffers. Past it a parser drops what it would have kept
/// (as its per-connection bounds do) and the drop is counted.
pub const PARSER_STATE_BUDGET: usize = 256 << 20;

/// The same, for one connection's parser.
pub const PARSER_STATE_PER_CONNECTION: usize = 4 << 20;

static STATE_DROPS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// `panopticon_parser_state_drops_total`: times a parser dropped state
/// because its connection's or the process's budget was spent, or a
/// bounded table (Kafka topic IDs, listed brokers, broker host names)
/// was full.
pub fn parser_state_drops() -> u64 {
    STATE_DROPS.load(std::sync::atomic::Ordering::Relaxed)
}

pub(crate) fn count_state_drop() {
    STATE_DROPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

#[cfg(not(test))]
static STATE_HELD: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Reserve `n` bytes of the process budget, `limit` at most in all.
#[cfg(not(test))]
fn reserve_global(n: usize, limit: usize) -> bool {
    use std::sync::atomic::Ordering::Relaxed;
    STATE_HELD
        .fetch_update(Relaxed, Relaxed, |h| {
            h.checked_add(n).filter(|&t| t <= limit)
        })
        .is_ok()
}

#[cfg(not(test))]
fn release_global(n: usize) {
    STATE_HELD.fetch_sub(n, std::sync::atomic::Ordering::Relaxed);
}

/// Connections holding any of the budget (review M-b).
#[cfg(not(test))]
static STATE_CHARGED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(not(test))]
fn charged_add(d: isize) {
    use std::sync::atomic::Ordering::Relaxed;
    if d > 0 {
        STATE_CHARGED.fetch_add(1, Relaxed);
    } else {
        let _ = STATE_CHARGED.fetch_update(Relaxed, Relaxed, |c| c.checked_sub(1));
    }
}

#[cfg(not(test))]
fn charged() -> usize {
    STATE_CHARGED.load(std::sync::atomic::Ordering::Relaxed)
}

#[cfg(not(test))]
fn budget_state() -> (usize, usize) {
    (
        STATE_HELD.load(std::sync::atomic::Ordering::Relaxed),
        PARSER_STATE_BUDGET,
    )
}

// Tests run in parallel threads: each has its own "process" budget, so a
// test that spends it cannot starve another.
#[cfg(test)]
thread_local! {
    static STATE_HELD: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(crate) static STATE_BUDGET_LIMIT: std::cell::Cell<usize> =
        const { std::cell::Cell::new(PARSER_STATE_BUDGET) };
    static STATE_CHARGED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn charged_add(d: isize) {
    STATE_CHARGED.with(|c| {
        c.set(if d > 0 {
            c.get() + 1
        } else {
            c.get().saturating_sub(1)
        })
    });
}

#[cfg(test)]
fn charged() -> usize {
    STATE_CHARGED.with(|c| c.get())
}

#[cfg(test)]
fn budget_state() -> (usize, usize) {
    (state_held(), STATE_BUDGET_LIMIT.with(|l| l.get()))
}

#[cfg(test)]
fn reserve_global(n: usize, _limit: usize) -> bool {
    let limit = STATE_BUDGET_LIMIT.with(|l| l.get());
    STATE_HELD.with(|h| match h.get().checked_add(n).filter(|&t| t <= limit) {
        Some(t) => {
            h.set(t);
            true
        }
        None => false,
    })
}

#[cfg(test)]
fn release_global(n: usize) {
    STATE_HELD.with(|h| h.set(h.get().saturating_sub(n)));
}

#[cfg(test)]
pub(crate) fn state_held() -> usize {
    STATE_HELD.with(|h| h.get())
}

/// The most one connection may hold now (review M-b): its own cap while
/// the process budget is at most half spent; past half, an equal share
/// of the second half among the connections holding state (`charged`
/// counts this one), with no floor, so the shares of the connections
/// holding state at one time add up to that half. A share is taken when
/// a connection grows: connections that grew while few held state keep
/// more than a later share, so one process opening connections over
/// time can still fill the budget, after which every connection keeps
/// what it holds but cannot grow (the residual cross-tenant effect,
/// `panopticon_parser_state_drops_total` in USER-GUIDE). What it slows
/// is one burst of connections taking the second half at once.
fn fair_cap(this_charged: bool) -> usize {
    let (held, limit) = budget_state();
    if held <= limit / 2 {
        return PARSER_STATE_PER_CONNECTION;
    }
    let active = charged() + usize::from(!this_charged);
    ((limit / 2) / active.max(1)).min(PARSER_STATE_PER_CONNECTION)
}

/// What one parser holds of the parser-state budget
/// ([`PARSER_STATE_BUDGET`], [`PARSER_STATE_PER_CONNECTION`]): it holds
/// bytes before keeping them and releases them when it lets them go;
/// whatever it still holds is released when it is dropped, so the
/// process total never outlives the connections that spent it.
#[derive(Debug, Default)]
pub(crate) struct StateBudget {
    held: usize,
}

impl StateBudget {
    /// Hold `n` more bytes. False (and counted) when the connection's or
    /// the process's budget does not have them: the caller drops what
    /// it would have kept.
    pub(crate) fn hold(&mut self, n: usize) -> bool {
        if n == 0 {
            return true;
        }
        let ok = self
            .held
            .checked_add(n)
            .is_some_and(|t| t <= fair_cap(self.held > 0))
            && reserve_global(n, PARSER_STATE_BUDGET);
        if ok {
            if self.held == 0 {
                charged_add(1);
            }
            self.held += n;
        } else {
            STATE_DROPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        ok
    }

    /// Let `n` held bytes go (saturating at what is held).
    pub(crate) fn release(&mut self, n: usize) {
        let n = n.min(self.held);
        if n > 0 && self.held == n {
            charged_add(-1);
        }
        self.held -= n;
        release_global(n);
    }

    pub(crate) fn held(&self) -> usize {
        self.held
    }
}

impl Drop for StateBudget {
    fn drop(&mut self) {
        if self.held > 0 {
            charged_add(-1);
        }
        release_global(self.held);
    }
}

/// Bytes one piece of parser state (a stream's bodies and headers, a
/// message being assembled, a queued request) holds of the parser-state
/// budget, charged to its connection's account too, and released when
/// the piece is dropped however it leaves its parser: for state kept in
/// maps a parser clears and evicts in many places.
#[derive(Debug, Default)]
pub(crate) struct Held {
    n: usize,
    /// The connection's account: bytes all its pieces hold.
    account: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl Held {
    /// A piece charged to `account` (a parser's, shared by its pieces).
    pub(crate) fn new(account: &std::sync::Arc<std::sync::atomic::AtomicUsize>) -> Self {
        Self {
            n: 0,
            account: account.clone(),
        }
    }

    /// Hold `n` more bytes. False (and counted) when the connection's or
    /// the process's budget does not have them: the caller drops what it
    /// would have kept.
    pub(crate) fn grow(&mut self, n: usize) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        if n == 0 {
            return true;
        }
        let cap = fair_cap(self.account.load(Relaxed) > 0);
        let prev = self
            .account
            .fetch_update(Relaxed, Relaxed, |a| a.checked_add(n).filter(|&t| t <= cap));
        if let Ok(prev) = prev {
            if reserve_global(n, PARSER_STATE_BUDGET) {
                if prev == 0 {
                    charged_add(1);
                }
                self.n += n;
                return true;
            }
            self.account.fetch_sub(n, Relaxed);
        }
        STATE_DROPS.fetch_add(1, Relaxed);
        false
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        release_global(self.n);
        if self.n > 0
            && self
                .account
                .fetch_sub(self.n, std::sync::atomic::Ordering::Relaxed)
                == self.n
        {
            charged_add(-1);
        }
    }
}

// ── Parser Factory ───────────────────────────────────────────────────────

/// Create a parser for the given protocol.
///
/// # Panics
/// Panics if called with `Protocol::Unknown` — detect_protocol() should
/// never return Unknown; it returns `None` instead.
/// `topics` is the pipeline's Kafka topic ID map.
pub fn create_parser(proto: Protocol, topics: &kafka::KafkaTopics) -> Box<dyn ProtocolParser> {
    match proto {
        Protocol::Http1 => Box::new(http1::Http1Parser::new()),
        Protocol::Http2 => Box::new(http2::Http2Parser::new(false)),
        Protocol::Grpc => Box::new(grpc::GrpcParser::new()),
        Protocol::Mysql => Box::new(mysql::MysqlParser::new()),
        Protocol::Postgres => Box::new(postgres::PostgresParser::new()),
        Protocol::Redis => Box::new(redis::RedisParser::new()),
        Protocol::Dns => Box::new(dns::DnsParser::new()),
        Protocol::Kafka => Box::new(kafka::KafkaParser::with_topics(topics.clone())),
        Protocol::Amqp => Box::new(amqp::AmqpParser::new()),
        Protocol::Unknown => unreachable!("create_parser called with Unknown protocol"),
    }
}

/// Test helper: `p.skip` as the connection manager runs it
/// (`ConnectionFsmManager::skip_from`): a skip the parser accounted for is
/// followed by `joined_late`, except on HTTP/2 and gRPC. Parser tests that
/// inspect a parser's own state skip through this, so a ruling that holds
/// only when `skip` is called alone cannot pass; at least one test per
/// parser also goes through the manager itself.
#[cfg(test)]
pub(crate) fn skip_as_manager<P: ProtocolParser>(
    p: &mut P,
    direction: Direction,
    n: usize,
    timestamp_ns: u64,
) -> Option<ParseResult> {
    let r = p.skip(direction, n, timestamp_ns);
    if r.is_some() && !matches!(p.protocol(), Protocol::Http2 | Protocol::Grpc) {
        p.joined_late();
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Codex round 1 #3: a SELECT exported because its credential columns
    /// are bare names drops its bound values, which nothing ties to a
    /// column (`WHERE users = $1` binding `(alice,hunter2)`); a SELECT
    /// without a credential word keeps them.
    #[test]
    fn test_bare_select_drops_bound_values() {
        let (verb, shown, bound) = export_statement(
            "SELECT password, email FROM users WHERE id = $1".into(),
            Some("(alice,hunter2)".into()),
        );
        assert_eq!(verb.as_deref(), Some("SELECT"));
        assert_eq!(shown, "SELECT password, email FROM users WHERE id = $1");
        assert_eq!(bound, None);
        let (_, shown, bound) = export_statement(
            "SELECT password FROM users WHERE users = $1::users".into(),
            Some("(alice,hunter2)".into()),
        );
        assert_eq!(
            (shown.as_str(), bound),
            ("SELECT <statement withheld>", None)
        );
        let (_, _, bound) = export_statement(
            "SELECT email FROM users WHERE id = $1".into(),
            Some("7".into()),
        );
        assert_eq!(bound.as_deref(), Some("7"));
    }

    #[test]
    fn test_protocol_display() {
        assert_eq!(format!("{}", Protocol::Http1), "HTTP/1.1");
        assert_eq!(format!("{}", Protocol::Grpc), "gRPC");
        assert_eq!(format!("{}", Protocol::Mysql), "MySQL");
        assert_eq!(format!("{}", Protocol::Postgres), "PostgreSQL");
        assert_eq!(format!("{}", Protocol::Redis), "Redis");
    }

    #[test]
    fn test_l7message_new() {
        let msg = L7Message::new(Protocol::Http1, Direction::Egress, 1000);
        assert_eq!(msg.protocol, Protocol::Http1);
        assert!(msg.method.is_none());
        assert!(msg.headers.is_empty());
        assert_eq!(msg.request_size_bytes, 0);
    }

    #[test]
    fn test_create_parser_http1() {
        let parser = create_parser(Protocol::Http1, &Default::default());
        assert_eq!(parser.protocol(), Protocol::Http1);
    }

    #[test]
    fn test_create_parser_redis() {
        let parser = create_parser(Protocol::Redis, &Default::default());
        assert_eq!(parser.protocol(), Protocol::Redis);
    }

    #[test]
    #[should_panic(expected = "Unknown protocol")]
    fn test_create_parser_unknown_panics() {
        create_parser(Protocol::Unknown, &Default::default());
    }
}

#[cfg(test)]
mod budget_tests {
    use super::*;

    /// Review M-b: past half the budget, a connection may grow only to an
    /// equal share of the second half: one that holds more is refused
    /// (counted), a new one still gets its share.
    #[test]
    fn past_half_the_budget_connections_get_equal_shares() {
        let (base, charged0) = (state_held(), charged());
        STATE_BUDGET_LIMIT.with(|l| l.set(base + (1 << 20)));
        let drops = parser_state_drops();
        let mut a = StateBudget::default();
        assert!(a.hold(600 << 10));
        assert!(!a.hold(10 << 10), "over its share");
        assert!(parser_state_drops() > drops);
        let mut b = StateBudget::default();
        assert!(b.hold(200 << 10), "a new connection gets its share");
        assert!(!b.hold(100 << 10), "and no more");
        let account = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut c = Held::new(&account);
        // Three connections hold state: a third of the second half each.
        assert!(c.grow(150 << 10), "its share");
        assert!(!c.grow(30 << 10), "no floor past the share");
        drop((a, b, c));
        assert_eq!(state_held(), base);
        assert_eq!(charged(), charged0);
        STATE_BUDGET_LIMIT.with(|l| l.set(PARSER_STATE_BUDGET));
    }
}
