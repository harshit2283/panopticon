#![allow(dead_code)]

//! Redis RESP protocol parser.
//!
//! RESP (Redis Serialization Protocol) is line-delimited with type prefixes:
//! - `+` Simple String
//! - `-` Error
//! - `:` Integer
//! - `$` Bulk String (length-prefixed)
//! - `*` Array (element count)
//!
//! Hand-written recursive descent — no `nom` needed for this simple format.

use std::collections::VecDeque;

use super::fsm::StreamBuffer;
use super::{Direction, L7Message, ParseResult, Protocol, ProtocolParser};

// ── Parser State ─────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq)]
enum State {
    /// Waiting for a command (client) or response (server).
    Idle,
    /// Parsing an in-progress value.
    Parsing,
}

/// Redis RESP protocol parser.
///
/// Replies carry no request id: each one answers the oldest pending
/// command. The parser follows what changes that correspondence:
/// subscription commands answered by one acknowledgement per channel
/// (pushes in RESP3, arrays in RESP2), published messages that answer
/// nothing, `EXEC` answering every command queued since `MULTI`. Protocol
/// and subscription state come only from the server's replies (`HELLO`'s
/// reply, acknowledgement counts, `+RESET`). Whatever it cannot prove — a
/// stream not seen from its first byte ([`ProtocolParser::joined_late`]), a
/// reply with no pending command, `MONITOR`'s stream, `UNSUBSCRIBE` with
/// no channel, `CLIENT REPLY OFF|SKIP` (no acknowledgement shows whether
/// the server took them), a malformed `CLIENT REPLY`, `MULTI`, `EXEC`,
/// `DISCARD` or `RESET`, an oversized transaction — ends matching for the
/// connection: every later reply is exported with no command. A reply's
/// own text is never exported, only its type and size ([`reply_shape`]).
/// `MONITOR`, `SYNC`, `PSYNC` and `REPLCONF` turn the connection into a
/// stream of commands or replication data that answers nothing, and a
/// request that is not an array cannot be paired with what the server
/// answers it with (inline lines): after any of these the connection
/// exports nothing more ([`RedisParser::go_silent`]).
pub struct RedisParser {
    state: State,
    client_buf: StreamBuffer,
    server_buf: StreamBuffer,
    /// Commands awaiting a reply, oldest first (pipelining).
    pending_queue: VecDeque<Pending>,
    /// Number of commands queued since `MULTI` (their replies arrive under
    /// `EXEC`).
    transaction: Option<usize>,
    /// Bytes of the commands in `transaction`.
    transaction_bytes: usize,
    /// RESP3 in use, as the server answered `HELLO` (or sent a push):
    /// subscription traffic is pushes.
    resp3: bool,
    /// The server acknowledged a subscription and its last count was not
    /// zero: in RESP2, `message` arrays answer no command.
    subscribed: bool,
    /// Correspondence lost for good: later replies carry no command.
    desync: bool,
    /// Nothing more is exported for this connection (monitor or
    /// replication stream, or a request that cannot be paired).
    silent: bool,
    /// Where the value at the front of the client (0) / server (1)
    /// buffer ends, found without building it (audit M4).
    scan: [RespScanner; 2],
    /// A value larger than the stream buffer being skipped on that side
    /// (audit M6): its bytes are scanned for its end, not kept.
    oversized: [Option<Oversized>; 2],
    /// What this connection's queued commands hold of the parser-state
    /// budget.
    account: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

/// What is known of a value too large to buffer.
enum Oversized {
    /// A command: its name, when its first element was in the buffer.
    Command(Option<String>),
    /// A reply: its type byte.
    Reply(u8),
}

/// A command awaiting its reply.
struct Pending {
    /// The command, credentials already masked.
    parts: Vec<String>,
    timestamp_ns: u64,
    expect: Expect,
    /// The command was larger than the stream buffer and skipped: only
    /// its name is known (`parts[0]`), so nothing but the name and the
    /// reply's shape is exported. Also when the parser-state budget could
    /// not hold its arguments.
    oversized: bool,
    /// Held of the parser-state budget while it waits (audit M5).
    held: super::Held,
}

enum Expect {
    /// One reply.
    Reply,
    /// One acknowledgement per channel still to come.
    Subscription(usize),
    /// `HELLO [protover]`: a successful reply switches to that protocol.
    Hello(Option<u8>),
    /// `RESET`: `+RESET` returns the connection to its initial state.
    Reset,
}

/// Queued commands (and their bytes) one transaction may hold before the
/// parser stops matching replies on the connection.
const MAX_TRANSACTION_COMMANDS: usize = 1024;
const MAX_TRANSACTION_BYTES: usize = 64 * 1024;

/// Commands awaiting replies past this mean the server is not answering
/// what we think it is: stop matching.
const MAX_PENDING: usize = 4096;

const SUBSCRIBE_COMMANDS: &[&str] = &[
    "SUBSCRIBE",
    "PSUBSCRIBE",
    "SSUBSCRIBE",
    "UNSUBSCRIBE",
    "PUNSUBSCRIBE",
    "SUNSUBSCRIBE",
];

impl RedisParser {
    pub fn new() -> Self {
        Self {
            state: State::Idle,
            client_buf: StreamBuffer::new(),
            server_buf: StreamBuffer::new(),
            pending_queue: VecDeque::new(),
            transaction: None,
            transaction_bytes: 0,
            resp3: false,
            subscribed: false,
            desync: false,
            silent: false,
            scan: Default::default(),
            oversized: [None, None],
            account: Default::default(),
        }
    }

    /// Queue a command awaiting its reply, held of the parser-state budget.
    /// Past it the command keeps its name only (`oversized`: neither key
    /// nor argument is exported), not charged: at most [`MAX_PENDING`]
    /// short names per connection, the queue's own bound. A name longer
    /// than a command name ends matching instead.
    fn queue(
        &mut self,
        mut parts: Vec<String>,
        timestamp_ns: u64,
        expect: Expect,
        oversized: bool,
    ) {
        let cost = |parts: &[String]| {
            std::mem::size_of::<Pending>() + parts.iter().map(String::len).sum::<usize>()
        };
        let mut held = super::Held::new(&self.account);
        let mut oversized = oversized;
        if !held.grow(cost(&parts)) {
            for p in &mut parts[1..] {
                zeroize::Zeroize::zeroize(p);
            }
            parts.truncate(1);
            oversized = true;
            if parts[0].len() > 64 {
                self.lose_correspondence();
                return;
            }
        }
        self.pending_queue.push_back(Pending {
            parts,
            timestamp_ns,
            expect,
            oversized,
            held,
        });
    }

    fn buf(&mut self, side: usize) -> &mut StreamBuffer {
        if side == 0 {
            &mut self.client_buf
        } else {
            &mut self.server_buf
        }
    }

    /// The value at the front of `side`'s buffer, once its last byte is
    /// there. Each byte is scanned once ([`RespScanner`]); the value is
    /// then parsed once.
    fn next_value(&mut self, side: usize) -> Result<Option<RespValue>, String> {
        let buf = if side == 0 {
            &mut self.client_buf
        } else {
            &mut self.server_buf
        };
        let scan = &mut self.scan[side];
        let from = scan.pos;
        let Some(len) = scan.advance(&buf.data()[from..])? else {
            return Ok(None);
        };
        match parse_resp_value(&buf.data()[..len]) {
            RespParse::Complete(value, n) if n == len => {
                buf.consume(len);
                Ok(Some(value))
            }
            RespParse::Error(e) => Err(e),
            _ => Err("RESP value ends where its scan did not".into()),
        }
    }

    /// Try to parse complete RESP values from the client buffer.
    fn try_parse_request(&mut self, timestamp_ns: u64) -> ParseResult {
        while !self.silent {
            match self.next_value(0) {
                Ok(Some(value)) => {
                    if !matches!(value, RespValue::Array(Some(_))) {
                        // `$4\r\nPING\r\n`, `$-1`, `_`, `%1`...: the server
                        // reads such bytes as inline commands, one per
                        // line, and its replies cannot be paired.
                        self.go_silent();
                        break;
                    }
                    let mut parts = flatten_to_strings(&value);
                    if super::mask_credentials_enabled() {
                        mask_credentials(&mut parts);
                    }
                    if !parts.is_empty() {
                        self.track_command(parts, timestamp_ns);
                    }
                    self.state = State::Idle;
                }
                Ok(None) => {
                    self.state = State::Parsing;
                    break;
                }
                Err(e) => return ParseResult::Error(e),
            }
        }
        ParseResult::NeedMoreData
    }

    /// Record what reply, if any, `parts` will get.
    fn track_command(&mut self, parts: Vec<String>, timestamp_ns: u64) {
        let cmd = parts[0].to_ascii_uppercase();
        let arg = |i: usize| parts.get(i).map(|a| a.to_ascii_uppercase());
        let mut expect = Expect::Reply;
        let queued_in_transaction = self.transaction.is_some()
            && !matches!(
                cmd.as_str(),
                "EXEC" | "DISCARD" | "MULTI" | "WATCH" | "RESET"
            );
        // Commands that change how replies line up, sent with arguments the
        // server would refuse: we cannot tell what it did.
        let malformed = match cmd.as_str() {
            "MULTI" | "EXEC" | "DISCARD" | "RESET" => parts.len() != 1,
            _ => false,
        };
        if malformed && !queued_in_transaction {
            self.lose_correspondence();
            return;
        }
        // A monitor or replication stream follows (also when queued: EXEC
        // would start it): nothing of it answers a command.
        if matches!(cmd.as_str(), "MONITOR" | "SYNC" | "PSYNC" | "REPLCONF") {
            self.go_silent();
            return;
        }
        match cmd.as_str() {
            // Inside MULTI a command is only queued (`+QUEUED`); its result
            // comes back in EXEC's array.
            // Run at EXEC, these change how later replies line up (or the
            // protocol) without a reply we can check: stop matching.
            c if queued_in_transaction
                && (matches!(c, "CLIENT" | "HELLO") || SUBSCRIBE_COMMANDS.contains(&c)) =>
            {
                self.lose_correspondence();
                return;
            }
            _ if queued_in_transaction => {
                self.transaction_bytes += parts.iter().map(String::len).sum::<usize>();
                let queued = self.transaction.get_or_insert(0);
                *queued += 1;
                if *queued > MAX_TRANSACTION_COMMANDS
                    || self.transaction_bytes > MAX_TRANSACTION_BYTES
                {
                    self.lose_correspondence();
                    return;
                }
            }
            "CLIENT" if arg(1).as_deref() == Some("REPLY") => {
                // OFF and SKIP are never acknowledged, so a refusal (ACL,
                // syntax) is invisible: stop matching. ON is answered.
                if !(parts.len() == 3 && arg(2).as_deref() == Some("ON")) {
                    self.lose_correspondence();
                    return;
                }
            }
            "HELLO" => {
                expect = Expect::Hello(match arg(1).as_deref() {
                    Some("2") => Some(2),
                    Some("3") => Some(3),
                    _ => None,
                })
            }
            "RESET" => {
                self.transaction = None;
                self.transaction_bytes = 0;
                expect = Expect::Reset;
            }
            "MULTI" => {
                self.transaction = Some(0);
                self.transaction_bytes = 0;
            }
            "DISCARD" => self.transaction = None,
            // One array answers the queued commands.
            "EXEC" => self.transaction = None,
            c if SUBSCRIBE_COMMANDS.contains(&c) => {
                // (P|S)UNSUBSCRIBE with no channel: one ack per current
                // subscription, a number we do not track.
                if parts.len() < 2 {
                    self.lose_correspondence();
                    return;
                }
                expect = Expect::Subscription(parts.len() - 1);
            }
            _ => {}
        }
        if self.desync {
            return;
        }
        if self.pending_queue.len() >= MAX_PENDING {
            self.lose_correspondence();
            return;
        }
        self.queue(parts, timestamp_ns, expect, false);
    }

    /// Export nothing more for this connection.
    fn go_silent(&mut self) {
        self.silent = true;
        self.lose_correspondence();
        self.client_buf.clear();
        self.server_buf.clear();
        self.scan = Default::default();
        self.oversized = [None, None];
    }

    fn lose_correspondence(&mut self) {
        self.desync = true;
        self.pending_queue.clear();
        self.transaction = None;
        self.transaction_bytes = 0;
    }

    /// Try to parse complete RESP values from the server buffer and produce L7Messages.
    fn try_parse_response(&mut self, timestamp_ns: u64) -> ParseResult {
        let mut messages = Vec::new();

        while !self.silent {
            match self.next_value(1) {
                Ok(Some(value)) => {
                    self.state = State::Idle;
                    if let Some(msg) = self.answer(value, timestamp_ns) {
                        messages.push(msg);
                    }
                }
                Ok(None) => {
                    self.state = State::Parsing;
                    break;
                }
                Err(e) => return ParseResult::Error(e),
            }
        }

        if !messages.is_empty() {
            ParseResult::Messages(messages)
        } else {
            ParseResult::NeedMoreData
        }
    }

    /// The message for one server value, if it answers a command.
    fn answer(&mut self, value: RespValue, timestamp_ns: u64) -> Option<L7Message> {
        if self.silent {
            return None;
        }
        let kind = subscription_kind(&value);
        if let RespValue::Push(_) = value {
            self.resp3 = true;
        }
        let ack = kind
            .as_deref()
            .is_some_and(|k| SUBSCRIBE_COMMANDS.iter().any(|c| c.eq_ignore_ascii_case(k)));
        let push = matches!(value, RespValue::Push(_));
        let published = kind
            .as_deref()
            .is_some_and(|k| matches!(k, "message" | "pmessage" | "smessage"));
        if let Some(Pending {
            parts,
            expect: Expect::Subscription(left),
            ..
        }) = self.pending_queue.front_mut()
            && (push || !self.resp3)
        {
            // Only the pending command's own acknowledgement counts: an
            // ordinary array of the same shape (a script's result) must not
            // change subscription state.
            if kind.as_deref() == Some(parts[0].to_ascii_lowercase().as_str()) {
                if let Some(count) = subscription_count(&value) {
                    // The server's own count of this connection's subscriptions.
                    self.subscribed = count > 0;
                }
                *left -= 1;
                if *left > 0 {
                    return None;
                }
            } else if push || (self.subscribed && published) {
                return None; // out-of-band, before the acknowledgement
            } else {
                // Not what the subscription command gets: ambiguous.
                self.lose_correspondence();
            }
        } else if push {
            // Out-of-band (published message, invalidation, server-side
            // unsubscribe): answers no command.
            if ack && let Some(count) = subscription_count(&value) {
                self.subscribed = count > 0;
            }
            return None;
        } else if self.subscribed
            && !self.resp3
            && (ack
                || kind
                    .as_deref()
                    .is_some_and(|k| matches!(k, "message" | "pmessage" | "smessage")))
        {
            // RESP2 published message or unsolicited ack.
            return None;
        }

        let mut msg = L7Message::new(Protocol::Redis, Direction::Ingress, timestamp_ns);
        msg.status = Some(matches!(value, RespValue::Error(_)) as u32);
        let pending = if self.desync {
            None
        } else {
            self.pending_queue.pop_front()
        };
        let Some(Pending {
            parts,
            timestamp_ns: req_ts,
            expect,
            oversized,
            ..
        }) = pending
        else {
            // No command known to answer: no text, not even its shape.
            return Some(msg);
        };
        msg.method = Some(parts[0].to_uppercase());
        msg.latency_ns = Some(timestamp_ns.saturating_sub(req_ts));
        // What the command does to the connection's state (its kind was
        // decided when it was queued, also for one kept by name only).
        match &expect {
            Expect::Subscription(_) if !ack && !matches!(value, RespValue::Error(_)) => {
                // Not the acknowledgement it should be: lost track.
                self.lose_correspondence();
                if !oversized {
                    self.fill_command(&mut msg, &parts);
                }
                return Some(msg);
            }
            Expect::Hello(Some(v)) if !matches!(value, RespValue::Error(_)) => {
                self.resp3 = *v == 3;
            }
            Expect::Reset if !matches!(value, RespValue::Error(_)) => {
                self.resp3 = false;
                self.subscribed = false;
            }
            _ => {}
        }
        if oversized {
            // Only its name was seen: neither its key nor any argument
            // (nor so any credential context in them).
            msg.payload_text = Some(reply_shape(&value));
            return Some(msg);
        }
        let withheld = self.fill_command(&mut msg, &parts);
        msg.payload_text = Some(if withheld {
            super::FIELD_WITHHELD.to_string()
        } else {
            reply_shape(&value)
        });
        Some(msg)
    }

    /// The command's key and arguments into `msg`, withheld (true) when
    /// they carry credential context.
    fn fill_command(&self, msg: &mut L7Message, parts: &[String]) -> bool {
        if parts.len() > 1 {
            msg.path = Some(parts[1].clone());
        }
        // Arguments after the key (SET value, HSET field/value
        // pairs, ...) carry the data written: scan it for PII.
        if parts.len() > 2 {
            msg.request_text = Some(parts[2..].join(" "));
        }
        // The command is one unit for credential protection (security scan
        // F4): field by field, `SET otp:<id> <code>` would withhold the key
        // and export the code beside it. With credential context anywhere in
        // the key or arguments, neither is exported, nor the reply's shape.
        let withheld = super::mask_credentials_enabled() && command_has_credential_context(parts);
        if withheld {
            super::count_builtin();
            for field in [&mut msg.path, &mut msg.request_text].into_iter().flatten() {
                zeroize::Zeroize::zeroize(field);
                *field = super::FIELD_WITHHELD.to_string();
            }
        }
        withheld
    }

    /// The value at the front of `side`'s full buffer does not fit: keep
    /// what is needed of it (a command's name, a reply's type), drop its
    /// buffered bytes and scan the rest for its end without keeping it.
    /// Counted ([`super::count_oversized`]).
    fn start_oversized(&mut self, side: usize) {
        super::count_oversized();
        let data = self.buf(side).data();
        let kind = data[0];
        let info = if side == 0 {
            if kind != b'*' {
                // Not an array: unpairable, as a complete one would be.
                self.go_silent();
                return;
            }
            let name = find_crlf(data).and_then(|eol| match parse_resp_value(&data[eol + 2..]) {
                RespParse::Complete(v, _) => resp_element_to_string(&v),
                _ => None,
            });
            Oversized::Command(name)
        } else {
            Oversized::Reply(kind)
        };
        self.buf(side).clear();
        self.oversized[side] = Some(info);
    }

    /// The skipped value ended: a command is queued by its name only
    /// ([`Pending::oversized`]); a reply answers its command with the
    /// shape `(oversized)`.
    fn finish_oversized(&mut self, side: usize, timestamp_ns: u64) -> Option<L7Message> {
        match self.oversized[side].take()? {
            Oversized::Command(name) => {
                let cmd = name.as_deref().map(str::to_ascii_uppercase);
                // A command that changes how replies line up needs its
                // arguments, and one queued in a transaction counts
                // toward its byte bound: neither can be followed.
                let changes_pairing = cmd.as_deref().is_none_or(|c| {
                    matches!(
                        c,
                        "MULTI" | "EXEC" | "DISCARD" | "RESET" | "HELLO" | "CLIENT"
                    ) || SUBSCRIBE_COMMANDS.contains(&c)
                });
                if matches!(
                    cmd.as_deref(),
                    Some("MONITOR" | "SYNC" | "PSYNC" | "REPLCONF")
                ) {
                    self.go_silent();
                } else if changes_pairing || self.transaction.is_some() {
                    self.lose_correspondence();
                } else if !self.desync {
                    if self.pending_queue.len() >= MAX_PENDING {
                        self.lose_correspondence();
                    } else {
                        let mut parts = vec![name.unwrap_or_default()];
                        if super::mask_credentials_enabled() {
                            mask_credentials(&mut parts);
                        }
                        self.queue(parts, timestamp_ns, Expect::Reply, true);
                    }
                }
                None
            }
            Oversized::Reply(kind) => {
                // A RESP2 array while subscribed may be a published
                // message, which answers nothing: cannot tell.
                if kind == b'*' && self.subscribed && !self.resp3 {
                    self.lose_correspondence();
                }
                let value = match kind {
                    b'>' => RespValue::Push(Vec::new()),
                    b'-' | b'!' => RespValue::Error(String::new()),
                    _ => RespValue::Scalar("oversized"),
                };
                let mut msg = self.answer(value, timestamp_ns)?;
                if kind == b'-' || kind == b'!' {
                    msg.payload_text = msg.payload_text.map(|_| "(oversized)".into());
                }
                Some(msg)
            }
        }
    }

    pub fn current_state(&self) -> &'static str {
        match self.state {
            State::Idle => "idle",
            State::Parsing => "parsing",
        }
    }

    pub fn reset_for_next_transaction(&mut self) {
        *self = Self::new();
    }
}

impl ProtocolParser for RedisParser {
    /// Replies pair with commands by order only: without the stream's
    /// start, the first reply may answer a command sent before capture.
    fn joined_late(&mut self) {
        self.lose_correspondence();
    }

    /// Over TLS this parser latches as for a late join (its ruling;
    /// [`ProtocolParser::tls_unproven_start`]).
    fn tls_unproven_start(&mut self) {
        self.joined_late();
    }

    /// A value larger than the stream buffer is skipped by its framing,
    /// not buffered (audit M6): see [`RedisParser::start_oversized`].
    fn feed(&mut self, data: &[u8], direction: Direction, timestamp_ns: u64) -> ParseResult {
        let side = (direction == Direction::Ingress) as usize;
        let mut data = data;
        let mut out = Vec::new();
        while !self.silent {
            if self.oversized[side].is_some() {
                match self.scan[side].advance(data) {
                    Err(e) => return ParseResult::Error(e),
                    Ok(None) => break,
                    Ok(Some(_)) => {
                        // The scanner consumed up to the value's end.
                        let used = data.len() - self.scan[side].unused;
                        data = &data[used..];
                        if let Some(msg) = self.finish_oversized(side, timestamp_ns) {
                            out.push(msg);
                        }
                    }
                }
            }
            let take = self.buf(side).room().min(data.len());
            let _ = self.buf(side).extend(&data[..take]);
            data = &data[take..];
            match if side == 0 {
                self.try_parse_request(timestamp_ns)
            } else {
                self.try_parse_response(timestamp_ns)
            } {
                ParseResult::Messages(m) => out.extend(m),
                ParseResult::NeedMoreData => {}
                err @ ParseResult::Error(_) => return err,
            }
            if data.is_empty() {
                break;
            }
            if self.buf(side).room() == 0 {
                // Full, and no value in it ends: the front one is larger
                // than the buffer.
                self.start_oversized(side);
            }
        }
        if out.is_empty() {
            ParseResult::NeedMoreData
        } else {
            ParseResult::Messages(out)
        }
    }

    fn protocol(&self) -> Protocol {
        Protocol::Redis
    }

    fn state_name(&self) -> &'static str {
        self.current_state()
    }
}

/// Replace the secrets a command carries with [`super::REDACTED_CREDENTIAL`]
/// before it is queued, so no sink, in any privacy mode, ever sees them (as
/// the AMQP and Kafka parsers drop their auth exchanges):
/// `AUTH [user] pw`, `HELLO … AUTH user pw`, `MIGRATE … AUTH pw | AUTH2 user pw`,
/// `CONFIG SET` / `SENTINEL SET` of a credential-named parameter
/// ([`super::is_credential_name`]) and the password rules
/// (`>pw`, `<pw`, `#hash`, `!hash`) of `ACL SETUSER`.
fn mask_credentials(parts: &mut [String]) {
    let mask = |s: &mut String| {
        zeroize::Zeroize::zeroize(s);
        *s = super::REDACTED_CREDENTIAL.to_string();
    };
    let Some(cmd) = parts.first().map(|c| c.to_ascii_uppercase()) else {
        return;
    };
    let arg_is = |parts: &[String], i: usize, names: &[&str]| {
        parts
            .get(i)
            .is_some_and(|a| names.iter().any(|n| a.eq_ignore_ascii_case(n)))
    };
    match cmd.as_str() {
        "AUTH" => parts[1..].iter_mut().for_each(mask),
        "HELLO" | "MIGRATE" => {
            let mut i = 1;
            while i < parts.len() {
                // HELLO's AUTH and MIGRATE's AUTH2 take user + password.
                let n = if arg_is(parts, i, &["AUTH2"])
                    || (cmd == "HELLO" && arg_is(parts, i, &["AUTH"]))
                {
                    2
                } else if arg_is(parts, i, &["AUTH"]) {
                    1
                } else {
                    0
                };
                let end = (i + 1 + n).min(parts.len());
                parts[i + 1..end].iter_mut().for_each(mask);
                i += 1 + n;
            }
        }
        // CONFIG SET name value ...; SENTINEL SET master name value ...
        "CONFIG" | "SENTINEL" if arg_is(parts, 1, &["SET"]) => {
            let mut i = if cmd == "CONFIG" { 2 } else { 3 };
            while i + 1 < parts.len() {
                if super::is_credential_name(&parts[i]) {
                    mask(&mut parts[i + 1]);
                }
                i += 2;
            }
        }
        "ACL" if arg_is(parts, 1, &["SETUSER"]) => parts
            .iter_mut()
            .skip(3)
            .filter(|r| r.starts_with(['>', '<', '#', '!']))
            .for_each(mask),
        _ => {}
    }
}

/// The built-in command names whose letters hold a credential word or
/// short name (`PING` holds `pin`, `KEYS` `key`): every one of Redis's
/// top-level commands (its `src/commands.def`), of the modules Redis 8
/// ships (JSON, Search, Time Series, Bloom, vector sets) and of KeyDB that
/// does, as the tests check. A built-in name missing here is withheld
/// with its command (an over-match), never exported more.
const BUILTIN_NAMES_WITH_CREDENTIAL_LETTERS: &[&str] = &[
    "AUTH",
    "KEYS",
    "HKEYS",
    "HOTKEYS",
    "RANDOMKEY",
    "PING",
    "JSON.OBJKEYS",
    "FT.DROPINDEX",
    "KEYDB.CRON",
    "KEYDB.HRENAME",
    "KEYDB.MEXISTS",
    "KEYDB.NHGET",
    "KEYDB.NHSET",
];

/// Whether any argument of a command (`parts[1..]`: key, names and values
/// alike, whatever the command, known or not) has credential context
/// ([`super::has_credential_context`], the arguments read together or one
/// by one) or names a credential read as segments
/// ([`super::segmented_name_has_credential_word`]). The command is
/// protected as one unit (USER-GUIDE §5.3): `SET otp:<id> <code>`,
/// `EVAL <script> 1 otp`, `XADD events * otp <code>`, `LMOVE src
/// user:1:otp LEFT RIGHT` and `JSON.GET u:1 $.pin` withhold key, arguments
/// and reply. No list of key positions per command: a value that only
/// mentions a credential word withholds its command too.
fn command_has_credential_context(parts: &[String]) -> bool {
    // The command name too: a module or custom command can name what it
    // stores (`OTP.SET`, `PIN.SET`, `SESSION.SET`, `SETOTP`). Built-in
    // command names are a closed set, so any other name holding a
    // credential word or short name anywhere, glued or not, counts
    // ([`super::holds_credential_letters`]). `AUTH`'s arguments are masked
    // by their own rule, and the built-in names that hold such letters
    // name no credential ([`BUILTIN_NAMES_WITH_CREDENTIAL_LETTERS`]).
    if let Some(name) = parts.first()
        && !["AUTH", "KEYS"]
            .iter()
            .any(|c| name.eq_ignore_ascii_case(c))
        && (super::segmented_name_has_credential_word(name)
            || super::has_credential_context(name)
            || super::holds_credential_letters(name)
                && !BUILTIN_NAMES_WITH_CREDENTIAL_LETTERS
                    .iter()
                    .any(|c| name.eq_ignore_ascii_case(c)))
    {
        return true;
    }
    let Some(args) = parts.get(1..).filter(|a| !a.is_empty()) else {
        return false;
    };
    if args
        .iter()
        .any(|a| super::segmented_name_has_credential_word(a) || super::has_credential_context(a))
    {
        return true;
    }
    let mut joined = args.join(" ");
    let found = super::has_credential_context(&joined);
    zeroize::Zeroize::zeroize(&mut joined);
    found
}

/// Status replies that are fixed protocol words, exported as such; any
/// other status text is exported as its type only.
const STATUS_WORDS: &[&str] = &[
    "OK", "PONG", "QUEUED", "RESET", "none", "string", "list", "set", "zset", "hash", "stream",
];

/// What is exported of a reply: its type and size or element count, never
/// its text (a value read, an error quoting arguments, another command's
/// arguments in `SLOWLOG GET` output). Statuses that are fixed protocol
/// words ([`STATUS_WORDS`]) are kept.
fn reply_shape(value: &RespValue) -> String {
    match value {
        RespValue::SimpleString(s) if STATUS_WORDS.contains(&s.as_str()) => s.clone(),
        RespValue::SimpleString(_) => "(status)".into(),
        RespValue::Error(_) => "(error)".into(),
        RespValue::Integer(_) => "(integer)".into(),
        RespValue::Scalar(kind) => format!("({kind})"),
        RespValue::BulkString(None) | RespValue::Array(None) => "(nil)".into(),
        RespValue::BulkString(Some(b)) => format!("(bulk, {} bytes)", b.len()),
        RespValue::Array(Some(v)) => format!("(array, {})", v.len()),
        RespValue::Set(v) => format!("(set, {})", v.len()),
        RespValue::Map(v) => format!("(map, {})", v.len() / 2),
        RespValue::Push(v) => format!("(push, {})", v.len()),
    }
}

/// The channel count closing a subscription acknowledgement.
fn subscription_count(value: &RespValue) -> Option<i64> {
    match value {
        RespValue::Array(Some(items)) | RespValue::Push(items) => match items.get(2)? {
            RespValue::Integer(n) => Some(*n),
            _ => None,
        },
        _ => None,
    }
}

/// The first element of an array or push, lowercased: `subscribe`,
/// `message`, ...
fn subscription_kind(value: &RespValue) -> Option<String> {
    match value {
        RespValue::Array(Some(items)) | RespValue::Push(items) => {
            resp_element_to_string(items.first()?).map(|k| k.to_ascii_lowercase())
        }
        _ => None,
    }
}

// ── RESP Value Types ─────────────────────────────────────────────────────

#[derive(Debug, Clone)]
enum RespValue {
    SimpleString(String),
    Error(String),
    Integer(i64),
    BulkString(Option<Vec<u8>>),   // None = null bulk string
    Array(Option<Vec<RespValue>>), // None = null array
    /// RESP3 map: keys and values alternating.
    Map(Vec<RespValue>),
    /// RESP3 set.
    Set(Vec<RespValue>),
    /// RESP3 boolean, double or big number: its kind (the value is not kept).
    Scalar(&'static str),
    /// RESP3 out-of-band push (pub/sub, client-side caching invalidation):
    /// not a reply to any pending command.
    Push(Vec<RespValue>),
}

enum RespParse {
    Complete(RespValue, usize), // value + bytes consumed
    Incomplete,
    Error(String),
}

/// Parse a single RESP value from the beginning of `data`.
/// Max nesting of RESP arrays. Parsing recurses per level and agent workers
/// run on small (2MB) tokio stacks; real commands/replies nest 1–3 deep.
const MAX_RESP_DEPTH: usize = 32;
/// Upper bound on elements pre-allocated for an array. The count is
/// peer-controlled: `Vec::with_capacity(huge)` aborts the whole process.
const MAX_PREALLOC_ELEMENTS: usize = 1024;

fn parse_resp_value(data: &[u8]) -> RespParse {
    parse_resp_value_at(data, 0)
}

fn parse_resp_value_at(data: &[u8], depth: usize) -> RespParse {
    if data.is_empty() {
        return RespParse::Incomplete;
    }

    match data[0] {
        b'+' => parse_simple_string(data),
        b'-' => parse_error(data),
        b':' => parse_integer(data),
        b'$' => parse_bulk_string(data),
        b'*' | b'%' | b'~' | b'>' | b'|' if depth >= MAX_RESP_DEPTH => {
            RespParse::Error(format!("RESP nesting deeper than {MAX_RESP_DEPTH}"))
        }
        b'*' => parse_array(data, depth),
        // ── RESP3 (negotiated with HELLO 3; default in current clients) ──
        b'_' => match find_crlf(data) {
            Some(pos) => RespParse::Complete(RespValue::BulkString(None), pos + 2),
            None => RespParse::Incomplete,
        },
        b'#' | b',' | b'(' => match find_crlf(data) {
            Some(pos) => RespParse::Complete(
                RespValue::Scalar(match data[0] {
                    b'#' => "boolean",
                    b',' => "double",
                    _ => "big number",
                }),
                pos + 2,
            ),
            None => RespParse::Incomplete,
        },
        b'!' => match parse_bulk_string(data) {
            RespParse::Complete(RespValue::BulkString(b), n) => RespParse::Complete(
                RespValue::Error(String::from_utf8_lossy(&b.unwrap_or_default()).into_owned()),
                n,
            ),
            other => other,
        },
        b'=' => match parse_bulk_string(data) {
            // verbatim string: "txt:" / "mkd:" format prefix
            RespParse::Complete(RespValue::BulkString(Some(b)), n) => RespParse::Complete(
                RespValue::BulkString(Some(b.get(4..).unwrap_or_default().to_vec())),
                n,
            ),
            other => other,
        },
        b'%' => parse_aggregate(data, depth, 2, RespValue::Map),
        b'~' => parse_aggregate(data, depth, 1, RespValue::Set),
        b'>' => parse_aggregate(data, depth, 1, RespValue::Push),
        b'|' => {
            // Attribute: metadata map that precedes the actual reply.
            match parse_aggregate(data, depth, 2, |v| RespValue::Array(Some(v))) {
                RespParse::Complete(_, attr_len) => {
                    match parse_resp_value_at(&data[attr_len..], depth + 1) {
                        RespParse::Complete(value, n) => RespParse::Complete(value, attr_len + n),
                        other => other,
                    }
                }
                other => other,
            }
        }
        _ => RespParse::Error("unknown RESP type byte".into()),
    }
}

// ── Finding a value's end (audit M4) ────────────────────────────────────

/// A signed or unsigned decimal read a byte at a time, as `str::parse`
/// reads it (an optional `+`, or `-` for a signed one, then digits).
#[derive(Debug, Default, Clone, Copy)]
struct Number {
    neg: bool,
    value: u64,
    digits: usize,
    started: bool,
    bad: bool,
}

impl Number {
    fn push(&mut self, b: u8) {
        if !self.started && (b == b'+' || b == b'-') {
            self.neg = b == b'-';
        } else if b.is_ascii_digit() {
            self.digits += 1;
            match self
                .value
                .checked_mul(10)
                .and_then(|v| v.checked_add((b - b'0') as u64))
            {
                Some(v) => self.value = v,
                None => self.bad = true,
            }
        } else {
            self.bad = true;
        }
        self.started = true;
    }

    /// As `parse::<i64>()`: `Some((negative, magnitude))`.
    fn signed(&self) -> Option<(bool, u64)> {
        let max = if self.neg { 1 << 63 } else { i64::MAX as u64 };
        (!self.bad && self.digits > 0 && self.value <= max).then_some((self.neg, self.value))
    }

    /// As `parse::<usize>()`.
    fn unsigned(&self) -> Option<u64> {
        (!self.bad && self.digits > 0 && !self.neg).then_some(self.value)
    }
}

#[derive(Debug, Default, Clone, Copy)]
enum ScanState {
    /// Expecting a type byte.
    #[default]
    Type,
    /// In the line after this type byte, up to its `\r\n`.
    Line(u8),
    /// Bulk bytes and their trailing two bytes left to pass.
    Skip(u64),
}

/// Values an open aggregate still holds; an attribute's entries
/// (`attr`) are followed by the value they annotate, in their place.
#[derive(Debug, Clone, Copy)]
struct Frame {
    left: u64,
    attr: bool,
}

/// Finds where one RESP value ends, a byte at a time and keeping no byte
/// of it: nesting as a stack of counts (at most [`MAX_RESP_DEPTH`]), a
/// bulk string's bytes passed by its length, a line's end found once. A
/// value fed in one-byte segments costs linear work, where re-parsing
/// the buffer on every feed cost quadratic (audit M4). It agrees with
/// [`parse_resp_value`] on where a value ends and on what it refuses.
#[derive(Debug, Default)]
struct RespScanner {
    /// Bytes of the current value scanned so far.
    pos: usize,
    /// Of the bytes given to the last [`Self::advance`] that ended a
    /// value, those after its end.
    unused: usize,
    stack: Vec<Frame>,
    state: ScanState,
    number: Number,
    /// The line's last byte was `\r`.
    cr: bool,
}

impl RespScanner {
    /// Scan `data`, the bytes that follow those already scanned. The
    /// value's length once it ends (the scanner then starts on the next).
    fn advance(&mut self, data: &[u8]) -> Result<Option<usize>, String> {
        let mut i = 0;
        while i < data.len() {
            match self.state {
                ScanState::Skip(n) => {
                    let take = (data.len() - i).min(usize::try_from(n).unwrap_or(usize::MAX));
                    i += take;
                    self.pos += take;
                    let left = n - take as u64;
                    if left > 0 {
                        self.state = ScanState::Skip(left);
                        continue;
                    }
                    self.state = ScanState::Type;
                    if self.value_done() {
                        return Ok(Some(self.end(data.len() - i)));
                    }
                }
                ScanState::Type => {
                    let t = data[i];
                    i += 1;
                    self.pos += 1;
                    match t {
                        b'+' | b'-' | b':' | b'_' | b'#' | b',' | b'(' | b'$' | b'=' | b'!' => {}
                        b'*' | b'%' | b'~' | b'>' | b'|' => {
                            if self.stack.len() >= MAX_RESP_DEPTH {
                                return Err(format!("RESP nesting deeper than {MAX_RESP_DEPTH}"));
                            }
                        }
                        _ => return Err("unknown RESP type byte".into()),
                    }
                    self.state = ScanState::Line(t);
                    self.number = Number::default();
                    self.cr = false;
                }
                ScanState::Line(t) => {
                    let b = data[i];
                    i += 1;
                    self.pos += 1;
                    if !(self.cr && b == b'\n') {
                        if self.cr {
                            self.number.push(b'\r'); // a lone `\r` is line content
                        }
                        self.cr = b == b'\r';
                        if !self.cr {
                            self.number.push(b);
                        }
                        continue;
                    }
                    self.state = ScanState::Type;
                    if self.line_done(t)? && self.value_done() {
                        return Ok(Some(self.end(data.len() - i)));
                    }
                }
            }
        }
        Ok(None)
    }

    fn end(&mut self, unused: usize) -> usize {
        self.unused = unused;
        std::mem::take(&mut self.pos)
    }

    /// The line after type byte `t` ended. True if that ends the value
    /// (a scalar, a null, an empty aggregate).
    fn line_done(&mut self, t: u8) -> Result<bool, String> {
        match t {
            b'$' | b'=' | b'!' => match self.number.signed() {
                Some((true, _)) => Ok(true),
                Some((false, len)) => {
                    self.state = ScanState::Skip(len + 2);
                    Ok(false)
                }
                None => Err("invalid bulk string length".into()),
            },
            b'*' => match self.number.signed() {
                Some((true, _)) | Some((false, 0)) => Ok(true),
                Some((false, n)) => {
                    self.stack.push(Frame {
                        left: n,
                        attr: false,
                    });
                    Ok(false)
                }
                None => Err("invalid array count".into()),
            },
            b'%' | b'~' | b'>' | b'|' => {
                let n = self
                    .number
                    .unsigned()
                    .ok_or_else(|| "invalid RESP3 count".to_string())?;
                let left = n.saturating_mul(if matches!(t, b'%' | b'|') { 2 } else { 1 });
                match (t, left) {
                    // An attribute's value follows it.
                    (b'|', 0) => self.stack.push(Frame {
                        left: 1,
                        attr: false,
                    }),
                    (b'|', _) => self.stack.push(Frame { left, attr: true }),
                    (_, 0) => return Ok(true),
                    _ => self.stack.push(Frame { left, attr: false }),
                }
                Ok(false)
            }
            _ => Ok(true),
        }
    }

    /// A value ended: count it in its aggregate. True if that ends the
    /// top-level value.
    fn value_done(&mut self) -> bool {
        loop {
            let Some(top) = self.stack.last_mut() else {
                return true;
            };
            top.left -= 1;
            if top.left > 0 {
                return false;
            }
            let attr = top.attr;
            self.stack.pop();
            if attr {
                // The annotated value comes next, in the attribute's place.
                self.stack.push(Frame {
                    left: 1,
                    attr: false,
                });
                return false;
            }
        }
    }
}

/// Find `\r\n` in data, returning the index of `\r`.
fn find_crlf(data: &[u8]) -> Option<usize> {
    data.windows(2).position(|w| w == b"\r\n")
}

/// Parse `+<string>\r\n`
fn parse_simple_string(data: &[u8]) -> RespParse {
    match find_crlf(data) {
        Some(pos) => {
            let s = String::from_utf8_lossy(&data[1..pos]).into_owned();
            RespParse::Complete(RespValue::SimpleString(s), pos + 2)
        }
        None => RespParse::Incomplete,
    }
}

/// Parse `-<error>\r\n`
fn parse_error(data: &[u8]) -> RespParse {
    match find_crlf(data) {
        Some(pos) => {
            let s = String::from_utf8_lossy(&data[1..pos]).into_owned();
            RespParse::Complete(RespValue::Error(s), pos + 2)
        }
        None => RespParse::Incomplete,
    }
}

/// Parse `:<integer>\r\n`
fn parse_integer(data: &[u8]) -> RespParse {
    match find_crlf(data) {
        Some(pos) => {
            let s = std::str::from_utf8(&data[1..pos]).unwrap_or("0");
            match s.parse::<i64>() {
                Ok(n) => RespParse::Complete(RespValue::Integer(n), pos + 2),
                Err(_) => RespParse::Error("invalid RESP integer".into()),
            }
        }
        None => RespParse::Incomplete,
    }
}

/// Parse `$<len>\r\n<data>\r\n` or `$-1\r\n` (null)
fn parse_bulk_string(data: &[u8]) -> RespParse {
    let crlf_pos = match find_crlf(data) {
        Some(pos) => pos,
        None => return RespParse::Incomplete,
    };

    let len_str = std::str::from_utf8(&data[1..crlf_pos]).unwrap_or("");
    let len: i64 = match len_str.parse() {
        Ok(n) => n,
        Err(_) => return RespParse::Error("invalid bulk string length".into()),
    };

    if len < 0 {
        // Null bulk string
        return RespParse::Complete(RespValue::BulkString(None), crlf_pos + 2);
    }

    let len = len as usize;
    let data_start = crlf_pos + 2;
    let data_end = data_start + len;
    let total = data_end + 2; // +2 for trailing \r\n

    if data.len() < total {
        return RespParse::Incomplete;
    }

    let bytes = data[data_start..data_end].to_vec();
    RespParse::Complete(RespValue::BulkString(Some(bytes)), total)
}

/// RESP3 aggregate: `<type><count>\r\n` followed by `count * per_entry`
/// values (2 per entry for maps and attributes, 1 for sets and pushes).
fn parse_aggregate(
    data: &[u8],
    depth: usize,
    per_entry: usize,
    wrap: impl FnOnce(Vec<RespValue>) -> RespValue,
) -> RespParse {
    let crlf_pos = match find_crlf(data) {
        Some(pos) => pos,
        None => return RespParse::Incomplete,
    };
    let count_str = std::str::from_utf8(&data[1..crlf_pos]).unwrap_or("");
    let count: usize = match count_str.parse() {
        Ok(n) => n,
        Err(_) => return RespParse::Error("invalid RESP3 count".into()),
    };
    let total = count.saturating_mul(per_entry);
    let mut offset = crlf_pos + 2;
    let mut elements = Vec::with_capacity(total.min(MAX_PREALLOC_ELEMENTS));
    for _ in 0..total {
        if offset >= data.len() {
            return RespParse::Incomplete;
        }
        match parse_resp_value_at(&data[offset..], depth + 1) {
            RespParse::Complete(value, consumed) => {
                elements.push(value);
                offset += consumed;
            }
            other => return other,
        }
    }
    RespParse::Complete(wrap(elements), offset)
}

/// Parse `*<count>\r\n<elements...>` or `*-1\r\n` (null)
fn parse_array(data: &[u8], depth: usize) -> RespParse {
    let crlf_pos = match find_crlf(data) {
        Some(pos) => pos,
        None => return RespParse::Incomplete,
    };

    let count_str = std::str::from_utf8(&data[1..crlf_pos]).unwrap_or("");
    let count: i64 = match count_str.parse() {
        Ok(n) => n,
        Err(_) => return RespParse::Error("invalid array count".into()),
    };

    if count < 0 {
        return RespParse::Complete(RespValue::Array(None), crlf_pos + 2);
    }

    let mut offset = crlf_pos + 2;
    // Grow as elements actually arrive; never trust the declared count.
    let mut elements = Vec::with_capacity((count as usize).min(MAX_PREALLOC_ELEMENTS));

    for _ in 0..count {
        if offset >= data.len() {
            return RespParse::Incomplete;
        }
        match parse_resp_value_at(&data[offset..], depth + 1) {
            RespParse::Complete(value, consumed) => {
                elements.push(value);
                offset += consumed;
            }
            RespParse::Incomplete => return RespParse::Incomplete,
            RespParse::Error(e) => return RespParse::Error(e),
        }
    }

    RespParse::Complete(RespValue::Array(Some(elements)), offset)
}

/// Extract string values from a RESP value (for command parsing).
fn flatten_to_strings(value: &RespValue) -> Vec<String> {
    match value {
        RespValue::Array(Some(elements)) => {
            elements.iter().filter_map(resp_element_to_string).collect()
        }
        _ => {
            if let Some(s) = resp_element_to_string(value) {
                vec![s]
            } else {
                vec![]
            }
        }
    }
}

fn resp_element_to_string(value: &RespValue) -> Option<String> {
    match value {
        RespValue::SimpleString(s) => Some(s.clone()),
        RespValue::BulkString(Some(bytes)) => Some(String::from_utf8_lossy(bytes).into_owned()),
        RespValue::Integer(n) => Some(n.to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_single_set_command() {
        let mut parser = RedisParser::new();

        // Client sends: *3\r\n$3\r\nSET\r\n$8\r\nuser:123\r\n$5\r\nhello\r\n
        // Note: "user:123" is 8 bytes, so the correct RESP length prefix is $8.
        let cmd = b"*3\r\n$3\r\nSET\r\n$8\r\nuser:123\r\n$5\r\nhello\r\n";
        let result = parser.feed(cmd, Direction::Egress, 1000);
        assert!(matches!(result, ParseResult::NeedMoreData));

        // Server responds: +OK\r\n
        let resp = b"+OK\r\n";
        let result = parser.feed(resp, Direction::Ingress, 2000);
        match result {
            ParseResult::Messages(msgs) => {
                assert_eq!(msgs.len(), 1);
                assert_eq!(msgs[0].method.as_deref(), Some("SET"));
                assert_eq!(msgs[0].path.as_deref(), Some("user:123"));
                assert_eq!(msgs[0].status, Some(0));
                assert_eq!(msgs[0].latency_ns, Some(1000));
            }
            other => panic!("expected Messages, got {other:?}"),
        }
    }

    #[test]
    fn test_get_missing_key_returns_null_bulk() {
        let mut parser = RedisParser::new();
        parser.feed(
            b"*2\r\n$3\r\nGET\r\n$8\r\no:tok_5_\r\n",
            Direction::Egress,
            1000,
        );
        match parser.feed(b"$-1\r\n", Direction::Ingress, 2000) {
            ParseResult::Messages(msgs) => {
                assert_eq!(msgs[0].method.as_deref(), Some("GET"));
                assert_eq!(msgs[0].path.as_deref(), Some("o:tok_5_"));
            }
            other => panic!("expected GET message for a null reply, got {other:?}"),
        }
    }

    #[test]
    fn test_resp3_replies() {
        // HELLO 3 map reply, RESP3 null, boolean, double, verbatim, blob error.
        let mut parser = RedisParser::new();
        let cmds = b"*2\r\n$5\r\nHELLO\r\n$1\r\n3\r\n\
            *2\r\n$3\r\nGET\r\n$4\r\nnone\r\n\
            *2\r\n$6\r\nEXISTS\r\n$1\r\nk\r\n\
            *2\r\n$5\r\nSCORE\r\n$1\r\nk\r\n\
            *2\r\n$4\r\nINFO\r\n$1\r\nk\r\n\
            *2\r\n$4\r\nFAIL\r\n$1\r\nk\r\n";
        parser.feed(cmds, Direction::Egress, 1000);
        let replies = b"%2\r\n$6\r\nserver\r\n$5\r\nredis\r\n$5\r\nproto\r\n:3\r\n\
            _\r\n\
            >2\r\n$10\r\ninvalidate\r\n*1\r\n$1\r\nk\r\n\
            #t\r\n\
            ,3.14\r\n\
            |1\r\n$3\r\nttl\r\n:5\r\n=9\r\ntxt:hello\r\n\
            !10\r\nERR boom!!\r\n";
        match parser.feed(replies, Direction::Ingress, 2000) {
            ParseResult::Messages(msgs) => {
                let got: Vec<_> = msgs
                    .iter()
                    .map(|m| {
                        (
                            m.method.clone().unwrap(),
                            m.status.unwrap(),
                            m.payload_text.clone(),
                        )
                    })
                    .collect();
                assert_eq!(got.len(), 6, "{got:?}"); // the push answers nothing
                assert_eq!(got[1], ("GET".into(), 0, Some("(nil)".into())));
                // Reply text is never exported: type and size only.
                assert_eq!(got[0].2.as_deref(), Some("(map, 2)"));
                assert_eq!(got[2].2.as_deref(), Some("(boolean)"));
                assert_eq!(got[3].2.as_deref(), Some("(double)"));
                assert_eq!(got[4].2.as_deref(), Some("(bulk, 5 bytes)"));
                assert_eq!(got[5].1, 1);
                assert_eq!(got[5].2.as_deref(), Some("(error)"));
            }
            other => panic!("expected RESP3 replies, got {other:?}"),
        }
    }

    #[test]
    fn test_set_value_is_request_text() {
        let mut parser = RedisParser::new();
        parser.feed(
            b"*3\r\n$3\r\nSET\r\n$4\r\nuser\r\n$17\r\nbob@example.com!!\r\n",
            Direction::Egress,
            1000,
        );
        match parser.feed(b"+OK\r\n", Direction::Ingress, 2000) {
            ParseResult::Messages(msgs) => {
                assert_eq!(msgs[0].request_text.as_deref(), Some("bob@example.com!!"));
            }
            other => panic!("expected SET message, got {other:?}"),
        }
    }

    fn resp(args: &[&str]) -> Vec<u8> {
        let mut out = format!("*{}\r\n", args.len()).into_bytes();
        for a in args {
            out.extend(format!("${}\r\n{a}\r\n", a.len()).bytes());
        }
        out
    }

    #[test]
    fn test_credentials_never_leave_the_parser() {
        let cases: &[&[&str]] = &[
            &["AUTH", "s3cretpw"],
            &["auth", "alice", "s3cretpw"],
            &[
                "HELLO", "3", "AUTH", "default", "s3cretpw", "SETNAME", "app",
            ],
            &[
                "MIGRATE", "h", "6379", "", "0", "5000", "AUTH", "s3cretpw", "KEYS", "k",
            ],
            &[
                "MIGRATE", "h", "6379", "", "0", "5000", "AUTH2", "u", "s3cretpw",
            ],
            &["CONFIG", "SET", "requirepass", "s3cretpw"],
            &["CONFIG", "SET", "tls-key-file-pass", "s3cretpw"],
            &["SENTINEL", "SET", "mymaster", "auth-pass", "s3cretpw"],
            &[
                "CONFIG",
                "SET",
                "maxmemory",
                "1gb",
                "masterauth",
                "s3cretpw",
            ],
            &["ACL", "SETUSER", "bob", "on", ">s3cretpw", "~*", "+@all"],
        ];
        for args in cases {
            let mut parser = RedisParser::new();
            parser.feed(&resp(args), Direction::Egress, 1);
            let ParseResult::Messages(msgs) = parser.feed(b"+OK\r\n", Direction::Ingress, 2) else {
                panic!("no message for {args:?}");
            };
            let m = &msgs[0];
            let all = format!("{:?} {:?} {:?}", m.method, m.path, m.request_text);
            assert!(!all.contains("s3cretpw"), "{args:?} leaked: {all}");
            // Masked, or withheld whole when the command has credential
            // context (`CONFIG SET requirepass …`).
            assert!(
                all.contains(crate::protocol::REDACTED_CREDENTIAL)
                    || all.contains(crate::protocol::FIELD_WITHHELD),
                "{all}"
            );
        }
        // Ordinary arguments stay readable.
        let mut parser = RedisParser::new();
        parser.feed(
            &resp(&["HELLO", "3", "SETNAME", "app"]),
            Direction::Egress,
            1,
        );
        let ParseResult::Messages(msgs) = parser.feed(b"+OK\r\n", Direction::Ingress, 2) else {
            panic!()
        };
        assert_eq!(msgs[0].request_text.as_deref(), Some("SETNAME app"));
    }

    /// Redis fields after the built-in rules (USER-GUIDE 5.3): no Redis
    /// argument or reply is a bare name, since with renamed commands and
    /// `CLIENT REPLY` a reply cannot be tied to its request. So
    /// `CONFIG GET requirepass`, its reply, `CONFIG SET`, and a value or
    /// reply that reads like a credential name (Codex rounds 1-3) are all
    /// withheld.
    #[test]
    fn test_config_get_credential_after_the_builtin_rules() {
        let withheld = Some(crate::protocol::FIELD_WITHHELD);
        let exchange = |args: &[&str], reply: &[u8]| {
            let mut parser = RedisParser::new();
            parser.feed(&resp(args), Direction::Egress, 1);
            let ParseResult::Messages(mut msgs) = parser.feed(reply, Direction::Ingress, 2) else {
                panic!("{args:?}")
            };
            crate::pii::mask_credentials(&mut msgs[0]);
            msgs.remove(0)
        };
        let m = exchange(
            &["CONFIG", "GET", "requirepass"],
            b"*2\r\n$11\r\nrequirepass\r\n$8\r\ns3cretpw\r\n",
        );
        assert_eq!(m.method.as_deref(), Some("CONFIG"));
        // The command is one unit: its subcommand goes with it.
        assert_eq!(m.path.as_deref(), withheld);
        assert_eq!(m.request_text.as_deref(), withheld);
        assert_eq!(m.payload_text.as_deref(), withheld);
        // Under `rename-command SET CONFIG`, a SET answered `+OK`.
        let m = exchange(&["CONFIG", "GET", "swordfish_password"], b"+OK\r\n");
        assert_eq!(m.request_text.as_deref(), withheld);
        let m = exchange(&["CONFIG", "SET", "requirepass", "s3cretpw"], b"+OK\r\n");
        assert_eq!(m.request_text.as_deref(), withheld);
        let m = exchange(
            &["SET", "user:alice:password", "swordfish_password"],
            b"+OK\r\n",
        );
        assert_eq!(m.request_text.as_deref(), withheld);
        let m = exchange(
            &["GET", "user:alice:password"],
            b"$18\r\nswordfish_password\r\n",
        );
        assert_eq!(m.payload_text.as_deref(), withheld);
        // Codex round 4 #2: values shaped like a bare HTTP path or an
        // allowlisted SELECT are Redis values, not a path or a statement.
        for value in ["/oauth/token", "SELECT password FROM users"] {
            let m = exchange(&["SET", "user:alice:password", value], b"+OK\r\n");
            assert_eq!(m.request_text.as_deref(), withheld, "{value}");
            let reply = format!("${}\r\n{value}\r\n", value.len());
            let m = exchange(&["GET", "user:alice:password"], reply.as_bytes());
            assert_eq!(m.payload_text.as_deref(), withheld, "{value}");
        }
    }

    /// Any argument names a credential when it contains a long-list word
    /// anywhere, or when one of its segments (split on any character that
    /// is not an ASCII letter or digit, and at a lower-to-upper case
    /// boundary) is a short name whole: `otp` alone as a key or field has
    /// no `otp=` or `otp:` around it in the free-text sense, while `mykey`,
    /// `spinner`, `author` and `otpcode` are one segment each.
    #[test]
    fn test_short_credential_names_in_keys_and_fields_withhold() {
        let cmd = |c: &[&str]| c.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        for c in [
            &["SET", "otp", "482913"][..],
            &["SET", "user:1:otp", "482913"],
            &["SET", "user.1.pin", "1234"],
            &["SET", "user_1_otp_code", "482913"],
            &["SET", "sess/alice-sid", "abc"],
            &["SET", "u:1:apikey", "abc"],
            &["SET", "u:1:client_assertion", "abc"],
            &["SET", "u:1:client-assertion", "abc"],
            &["SET", "session_token", "abc"],
            &["SET", "api-key", "abc"],
            &["SET", "u:1:refresh_tokens", "abc"],
            &["GET", "otp"],
            &["HSET", "u:1", "otp", "482913"],
            &["HSET", "u:1", "name", "bob", "pin", "1234"],
            &["HGET", "u:1", "pin"],
            &["HMGET", "u:1", "name", "otp"],
            &["MSET", "a", "1", "otp", "482913"],
            &["MGET", "a", "user:2:pin"],
            &["DEL", "a", "otp"],
            // Review: any separator, and a case boundary.
            &["SET", "u{1}otp", "1"],
            &["SET", "u|otp", "1"],
            &["SET", "u#otp", "1"],
            &["SET", "u,otp", "1"],
            &["SET", "u;pin", "1"],
            &["SET", "u otp", "1"],
            &["HSET", "u:1", "pinCode", "1234"],
            &["HSET", "u:1", "clientAssertion", "x"],
            &["SET", "masterUser", "x"],
            // Review (HIGH): every argument of every command, known or not.
            &["EVAL", "return redis.call('GET', KEYS[1])", "1", "otp"],
            &["FCALL", "setit", "1", "user:1:pin", "1234"],
            &["XADD", "events", "*", "otp", "482913"],
            &["SUNION", "a", "user:1:otp"],
            &["ZUNION", "1", "otp"],
            &["LMOVE", "incoming", "user:1:otp", "LEFT", "RIGHT"],
            &["BRPOPLPUSH", "src", "otp", "0"],
            &["SMOVE", "tmp", "user:1:otp", "482913"],
            &["JSON.SET", "u:1", "$.otp", "482913"],
            &["JSON.GET", "u:1", "$.pin"],
            &["SOMEMODULE.CMD", "x", "y", "otp"],
            // Review finding 4: the command name names what it stores.
            &["OTP.SET", "u:1", "482913"],
            &["PIN.SET", "u:1", "1234"],
            &["SESSION.SET", "u:1", "s3cr3t"],
            &["PASSWORD", "hunter2"],
            &["otp.set", "u:1", "482913"],
            &["PinSet", "u:1", "1234"],
            // A value that only mentions a credential word withholds too.
            &["MSET", "a", "otp-free", "b", "2"],
            &["SET", "note", "my api key"],
            // Review: plurals, an acronym before a word, digit boundaries.
            &["SET", "cache:keys", "3"],
            &["SET", ":1:django.contrib.sessions.cachexk3v9", "x"],
            &["HSET", "u:1", "pins", "1234"],
            &["SET", "u:1:otps", "1"],
            &["HSET", "u:1", "OTPCode", "1"],
            &["HSET", "u:1", "PINCode", "1"],
            &["SET", "otp2", "1"],
            // Redis arguments are read by segments as before (M5).
            &["HSET", "t", "sort_key", "1"],
        ] {
            assert!(command_has_credential_context(&cmd(c)), "{c:?}");
        }
        // No credential word (`2fa` is not one: the word list is the
        // masking's own), or a short name only inside a segment with no
        // boundary (`otpcode`, `Otpcode`).
        for c in [
            &["SET", "2fa:alice", "123456"][..],
            &["GET", "mykey"],
            &["SET", "ui:spinner", "on"],
            &["HSET", "book:1", "author", "Le Guin"],
            &["SET", "user_1_otpcode", "1"],
            &["SET", "user:1:name", "bob"],
            &["HSET", "u:1", "name", "pinto"],
            &["HSET", "u:1", "Otpcode", "1"],
            &["SUNION", "a", "b"],
            &["XADD", "events", "*", "kind", "click"],
            &["GET", "counter"],
            // AUTH's arguments have their own mask; KEYS names no secret.
            &["AUTH", "user", "x"],
            &["KEYS", "user:*"],
            // Arguments glued in one word are not segmented (`otpcode`).
            &["SET", "user:1:otpcode", "1"],
        ] {
            assert!(!command_has_credential_context(&cmd(c)), "{c:?}");
        }
    }

    /// M3: a command name that is not a built-in Redis command (a module
    /// or custom command) holding a credential name anywhere, glued or not,
    /// withholds the command; no built-in command name does.
    #[test]
    fn test_custom_command_names_holding_a_credential_name_withhold() {
        let cmd = |c: &[&str]| c.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        for name in [
            "SETOTP",
            "OTPSET",
            "PINSET",
            "SETPIN",
            "SESSIONSET",
            "MYAPP.SETPIN",
            "myapp.getotp",
            "SETJWT",
            "GETSID",
            "SIGSTORE",
            "SETPASS",
            "COOKIEGET",
            "MYKEYS",
        ] {
            assert!(
                command_has_credential_context(&cmd(&[name, "u:1", "1"])),
                "{name}"
            );
        }
        for name in BUILTIN_COMMANDS.iter().chain(MODULE_COMMANDS) {
            for name in [name.to_string(), name.to_ascii_lowercase()] {
                assert!(
                    !command_has_credential_context(&cmd(&[&name, "a", "b"])),
                    "{name}"
                );
            }
        }
    }

    /// Every top-level command of Redis (`src/commands.def`, `unstable`,
    /// 2026-11).
    const BUILTIN_COMMANDS: &[&str] = &[
        "ACL",
        "APPEND",
        "ARCOUNT",
        "ARDEL",
        "ARDELRANGE",
        "ARGET",
        "ARGETRANGE",
        "ARGREP",
        "ARINFO",
        "ARINSERT",
        "ARLASTITEMS",
        "ARLEN",
        "ARMGET",
        "ARMSET",
        "ARNEXT",
        "AROP",
        "ARRING",
        "ARSCAN",
        "ARSEEK",
        "ARSET",
        "ASKING",
        "AUTH",
        "BACKUP",
        "BGREWRITEAOF",
        "BGSAVE",
        "BITCONVERT",
        "BITCOUNT",
        "BITFIELD",
        "BITFIELD_RO",
        "BITOP",
        "BITPOS",
        "BITRANGEINTARRAY",
        "BITROAROP",
        "BLESS",
        "BLMOVE",
        "BLMOVEM",
        "BLMPOP",
        "BLPOP",
        "BRPOP",
        "BRPOPLPUSH",
        "BZMOVE",
        "BZMPOP",
        "BZPOPMAX",
        "BZPOPMIN",
        "CLIENT",
        "CLUSTER",
        "COMMAND",
        "CONFIG",
        "COPY",
        "DBSIZE",
        "DEBUG",
        "DECR",
        "DECRBY",
        "DEL",
        "DELEX",
        "DIGEST",
        "DISCARD",
        "DUMP",
        "ECHO",
        "EVAL",
        "EVAL_RO",
        "EVALSHA",
        "EVALSHA_RO",
        "EXEC",
        "EXISTS",
        "EXPIRE",
        "EXPIREAT",
        "EXPIRETIME",
        "FAILOVER",
        "FCALL",
        "FCALL_RO",
        "FLUSHALL",
        "FLUSHDB",
        "FUNCTION",
        "GEOADD",
        "GEODIST",
        "GEOHASH",
        "GEOPOS",
        "GEORADIUS",
        "GEORADIUS_RO",
        "GEORADIUSBYMEMBER",
        "GEORADIUSBYMEMBER_RO",
        "GEOSEARCH",
        "GEOSEARCHSTORE",
        "GET",
        "GETBIT",
        "GETDEL",
        "GETEX",
        "GETRANGE",
        "GETSET",
        "HDEL",
        "HELLO",
        "HEXISTS",
        "HEXPIRE",
        "HEXPIREAT",
        "HEXPIRETIME",
        "HGET",
        "HGETALL",
        "HGETDEL",
        "HGETEX",
        "HIMPORT",
        "HINCRBY",
        "HINCRBYFLOAT",
        "HKEYS",
        "HLEN",
        "HMGET",
        "HMSET",
        "HOTKEYS",
        "HPERSIST",
        "HPEXPIRE",
        "HPEXPIREAT",
        "HPEXPIRETIME",
        "HPTTL",
        "HRANDFIELD",
        "HSCAN",
        "HSET",
        "HSETEX",
        "HSETNX",
        "HSTRLEN",
        "HTTL",
        "HVALS",
        "INCR",
        "INCRBY",
        "INCRBYFLOAT",
        "INCREX",
        "INFO",
        "KEYS",
        "LASTSAVE",
        "LATENCY",
        "LCS",
        "LINDEX",
        "LINSERT",
        "LLEN",
        "LMOVE",
        "LMOVEM",
        "LMPOP",
        "LOLWUT",
        "LPOP",
        "LPOS",
        "LPUSH",
        "LPUSHX",
        "LRANGE",
        "LREM",
        "LSET",
        "LTRIM",
        "MEMORY",
        "MGET",
        "MIGRATE",
        "MODULE",
        "MONITOR",
        "MOVE",
        "MSET",
        "MSETEX",
        "MSETNX",
        "MULTI",
        "OBJECT",
        "PERSIST",
        "PEXPIRE",
        "PEXPIREAT",
        "PEXPIRETIME",
        "PFADD",
        "PFCOUNT",
        "PFDEBUG",
        "PFMERGE",
        "PFSELFTEST",
        "PING",
        "PSETEX",
        "PSUBSCRIBE",
        "PSYNC",
        "PTTL",
        "PUBLISH",
        "PUBSUB",
        "PUNSUBSCRIBE",
        "QUIT",
        "RANDOMKEY",
        "READONLY",
        "READWRITE",
        "RENAME",
        "RENAMENX",
        "REPLCONF",
        "REPLICAOF",
        "RESET",
        "RESTORE",
        "RESTORE-ASKING",
        "ROLE",
        "RPOP",
        "RPOPLPUSH",
        "RPUSH",
        "RPUSHX",
        "SADD",
        "SADDEX",
        "SAVE",
        "SCAN",
        "SCARD",
        "SCRIPT",
        "SDIFF",
        "SDIFFCARD",
        "SDIFFSTORE",
        "SELECT",
        "SENTINEL",
        "SET",
        "SETBIT",
        "SETEX",
        "SETNX",
        "SETRANGE",
        "SEXPIRE",
        "SEXPIREAT",
        "SEXPIRETIME",
        "SHUTDOWN",
        "SINTER",
        "SINTERCARD",
        "SINTERSTORE",
        "SISMEMBER",
        "SLAVEOF",
        "SLOWLOG",
        "SMEMBERS",
        "SMISMEMBER",
        "SMOVE",
        "SORT",
        "SORT_RO",
        "SPERSIST",
        "SPEXPIRE",
        "SPEXPIREAT",
        "SPEXPIRETIME",
        "SPOP",
        "SPTTL",
        "SPUBLISH",
        "SRANDMEMBER",
        "SREM",
        "SSCAN",
        "SSUBSCRIBE",
        "STRLEN",
        "STTL",
        "SUBSCRIBE",
        "SUBSTR",
        "SUNION",
        "SUNIONCARD",
        "SUNIONSTORE",
        "SUNSUBSCRIBE",
        "SWAPDB",
        "SYNC",
        "TIME",
        "TOUCH",
        "TRIMSLOTS",
        "TTL",
        "TYPE",
        "UNLINK",
        "UNSUBSCRIBE",
        "UNWATCH",
        "WAIT",
        "WAITAOF",
        "WATCH",
        "XACK",
        "XACKDEL",
        "XADD",
        "XAUTOCLAIM",
        "XCFGSET",
        "XCLAIM",
        "XDEL",
        "XDELEX",
        "XGROUP",
        "XIDMPRECORD",
        "XINFO",
        "XLEN",
        "XNACK",
        "XPENDING",
        "XRANGE",
        "XREAD",
        "XREADGROUP",
        "XREVRANGE",
        "XSETID",
        "XTRIM",
        "ZADD",
        "ZCARD",
        "ZCOUNT",
        "ZDIFF",
        "ZDIFFSTORE",
        "ZINCRBY",
        "ZINTER",
        "ZINTERCARD",
        "ZINTERSTORE",
        "ZLEXCOUNT",
        "ZMOVE",
        "ZMOVEMEMBER",
        "ZMPOP",
        "ZMSCORE",
        "ZPOPMAX",
        "ZPOPMIN",
        "ZRANDMEMBER",
        "ZRANGE",
        "ZRANGEBYLEX",
        "ZRANGEBYSCORE",
        "ZRANGESTORE",
        "ZRANK",
        "ZREM",
        "ZREMRANGEBYLEX",
        "ZREMRANGEBYRANK",
        "ZREMRANGEBYSCORE",
        "ZREVRANGE",
        "ZREVRANGEBYLEX",
        "ZREVRANGEBYSCORE",
        "ZREVRANK",
        "ZSCAN",
        "ZSCORE",
        "ZUNION",
        "ZUNIONSTORE",
    ];

    /// Commands of the modules shipped with Redis 8 (JSON, Search, Time
    /// Series, Bloom, vector sets) and of KeyDB.
    const MODULE_COMMANDS: &[&str] = &[
        "JSON.ARRAPPEND",
        "JSON.ARRINDEX",
        "JSON.ARRINSERT",
        "JSON.ARRLEN",
        "JSON.ARRPOP",
        "JSON.ARRTRIM",
        "JSON.CLEAR",
        "JSON.DEBUG",
        "JSON.DEL",
        "JSON.FORGET",
        "JSON.GET",
        "JSON.MERGE",
        "JSON.MGET",
        "JSON.MSET",
        "JSON.NUMINCRBY",
        "JSON.NUMMULTBY",
        "JSON.OBJKEYS",
        "JSON.OBJLEN",
        "JSON.RESP",
        "JSON.SET",
        "JSON.STRAPPEND",
        "JSON.STRLEN",
        "JSON.TOGGLE",
        "JSON.TYPE",
        "FT._LIST",
        "FT.AGGREGATE",
        "FT.ALIASADD",
        "FT.ALIASDEL",
        "FT.ALIASUPDATE",
        "FT.ALTER",
        "FT.CONFIG",
        "FT.CREATE",
        "FT.CURSOR",
        "FT.DICTADD",
        "FT.DICTDEL",
        "FT.DICTDUMP",
        "FT.DROPINDEX",
        "FT.EXPLAIN",
        "FT.EXPLAINCLI",
        "FT.HYBRID",
        "FT.INFO",
        "FT.PROFILE",
        "FT.SEARCH",
        "FT.SPELLCHECK",
        "FT.SUGADD",
        "FT.SUGDEL",
        "FT.SUGGET",
        "FT.SUGLEN",
        "FT.SYNDUMP",
        "FT.SYNUPDATE",
        "FT.TAGVALS",
        "TS.ADD",
        "TS.ALTER",
        "TS.CREATE",
        "TS.CREATERULE",
        "TS.DECRBY",
        "TS.DEL",
        "TS.DELETERULE",
        "TS.GET",
        "TS.INCRBY",
        "TS.INFO",
        "TS.MADD",
        "TS.MGET",
        "TS.MRANGE",
        "TS.MREVRANGE",
        "TS.QUERYINDEX",
        "TS.RANGE",
        "TS.REVRANGE",
        "BF.ADD",
        "BF.CARD",
        "BF.EXISTS",
        "BF.INFO",
        "BF.INSERT",
        "BF.LOADCHUNK",
        "BF.MADD",
        "BF.MEXISTS",
        "BF.RESERVE",
        "BF.SCANDUMP",
        "CF.ADD",
        "CF.ADDNX",
        "CF.COUNT",
        "CF.DEL",
        "CF.EXISTS",
        "CF.INFO",
        "CF.INSERT",
        "CF.INSERTNX",
        "CF.LOADCHUNK",
        "CF.MEXISTS",
        "CF.RESERVE",
        "CF.SCANDUMP",
        "CMS.INCRBY",
        "CMS.INFO",
        "CMS.INITBYDIM",
        "CMS.INITBYPROB",
        "CMS.MERGE",
        "CMS.QUERY",
        "TOPK.ADD",
        "TOPK.COUNT",
        "TOPK.INCRBY",
        "TOPK.INFO",
        "TOPK.LIST",
        "TOPK.QUERY",
        "TOPK.RESERVE",
        "TDIGEST.ADD",
        "TDIGEST.BYRANK",
        "TDIGEST.BYREVRANK",
        "TDIGEST.CDF",
        "TDIGEST.CREATE",
        "TDIGEST.INFO",
        "TDIGEST.MAX",
        "TDIGEST.MERGE",
        "TDIGEST.MIN",
        "TDIGEST.QUANTILE",
        "TDIGEST.RANK",
        "TDIGEST.RESET",
        "TDIGEST.REVRANK",
        "TDIGEST.TRIMMED_MEAN",
        "VADD",
        "VCARD",
        "VDIM",
        "VEMB",
        "VGETATTR",
        "VINFO",
        "VISMEMBER",
        "VLINKS",
        "VRANDMEMBER",
        "VREM",
        "VSETATTR",
        "VSIM",
        "VRANGE",
        "KEYDB.CRON",
        "KEYDB.HRENAME",
        "KEYDB.MEXISTS",
        "KEYDB.NHGET",
        "KEYDB.NHSET",
        "EXPIREMEMBER",
        "EXPIREMEMBERAT",
        "PEXPIREMEMBERAT",
    ];

    /// Security scan F4: a Redis command is one unit for credential
    /// protection. A credential-named key withholds the key, every
    /// argument and the reply's shape, so an opaque value stored or read
    /// under it (an OTP, a reset token) is never exported beside it.
    #[test]
    fn test_command_with_credential_context_is_withheld_whole() {
        let withheld = Some(crate::protocol::FIELD_WITHHELD);
        let exchange = |args: &[&str], reply: &[u8]| {
            let mut parser = RedisParser::new();
            parser.feed(&resp(args), Direction::Egress, 1);
            let ParseResult::Messages(mut msgs) = parser.feed(reply, Direction::Ingress, 2) else {
                panic!("{args:?}")
            };
            let raw = msgs[0].clone();
            crate::pii::mask_credentials(&mut msgs[0]);
            (raw, msgs.remove(0))
        };
        let opaque = "Zx81kQp4Lr9";
        for args in [
            &["SET", "otp:+15551234567", "482913", "EX", "300"][..],
            &["SET", "otp:alice", opaque],
            &["SETEX", "otp:alice", "300", "482913"],
            &["SET", "password_reset_token:alice", opaque],
            &["SETEX", "password_reset_token:alice", "3600", opaque],
            &["HSET", "user:1", "session_token", opaque],
            &["MSET", "a", "1", "otp:bob", "771204"],
        ] {
            // Already in the parser's output, and after the masking pass.
            let (raw, m) = exchange(args, b"+OK\r\n");
            for m in [&raw, &m] {
                assert_eq!(m.method.as_deref(), Some(args[0]), "{args:?}");
                assert_eq!(m.path.as_deref(), withheld, "{args:?}");
                assert_eq!(m.request_text.as_deref(), withheld, "{args:?}");
                assert_eq!(m.payload_text.as_deref(), withheld, "{args:?}");
                assert_eq!(m.status, Some(0));
            }
        }
        // Reads of such a key: the reply's shape too.
        for (args, reply) in [
            (&["GET", "otp:+15551234567"][..], &b"$6\r\n482913\r\n"[..]),
            (
                &["GET", "password_reset_token:alice"],
                b"$11\r\nZx81kQp4Lr9\r\n",
            ),
            (
                &["MGET", "a", "otp:bob"],
                b"*2\r\n$1\r\n1\r\n$6\r\n771204\r\n",
            ),
            (&["GETDEL", "otp:alice"], b"-ERR otp:alice 482913\r\n"),
        ] {
            let (raw, m) = exchange(args, reply);
            for m in [&raw, &m] {
                assert_eq!(m.path.as_deref(), withheld, "{args:?}");
                assert_eq!(m.payload_text.as_deref(), withheld, "{args:?}");
            }
        }
        // Inside a transaction: EXEC's reply is its shape only.
        let out = exchange_all(&[
            (&["MULTI"], b"+OK\r\n"),
            (&["GET", "otp:alice"], b"+QUEUED\r\n"),
            (&["GET", "k"], b"+QUEUED\r\n"),
            (&["EXEC"], b"*2\r\n$6\r\n482913\r\n$5\r\nvalue\r\n"),
        ]);
        assert_eq!(out[1].path.as_deref(), withheld);
        let exec = out[3].payload_text.as_deref().unwrap();
        assert_eq!(exec, "(array, 2)");
        // No credential context: exported as before.
        let (raw, _) = exchange(&["SET", "user:1", "hello"], b"+OK\r\n");
        assert_eq!(raw.path.as_deref(), Some("user:1"));
        assert_eq!(raw.request_text.as_deref(), Some("hello"));
        assert_eq!(raw.payload_text.as_deref(), Some("OK"));
    }

    /// Review (HIGH): commands whose credential-named argument is not the
    /// first (scripts, functions, streams, multi-key and module commands)
    /// withhold key, arguments and reply, alone and inside `EXEC`.
    #[test]
    fn test_credential_argument_anywhere_withholds_the_command() {
        let withheld = Some(crate::protocol::FIELD_WITHHELD);
        let cases: &[(&[&str], &[u8])] = &[
            (
                &["EVAL", "return redis.call('GET', KEYS[1])", "1", "otp"],
                b"$6\r\n482913\r\n",
            ),
            (&["FCALL", "setit", "1", "user:1:pin", "1234"], b"+OK\r\n"),
            (
                &["XADD", "events", "*", "otp", "482913"],
                b"$15\r\n1700000000000-0\r\n",
            ),
            (&["SUNION", "a", "user:1:otp"], b"*1\r\n$6\r\n482913\r\n"),
            (&["ZUNION", "1", "otp"], b"*1\r\n$6\r\n482913\r\n"),
            (
                &["LMOVE", "incoming", "user:1:otp", "LEFT", "RIGHT"],
                b"$6\r\n482913\r\n",
            ),
            (&["BRPOPLPUSH", "src", "otp", "0"], b"$6\r\n482913\r\n"),
            (&["SMOVE", "tmp", "user:1:otp", "482913"], b":1\r\n"),
            (&["JSON.SET", "u:1", "$.otp", "482913"], b"+OK\r\n"),
            (&["JSON.GET", "u:1", "$.pin"], b"$6\r\n[1234]\r\n"),
            // M3: a custom command name holding a credential name.
            (&["SETOTP", "u:1", "482913"], b"$6\r\n482913\r\n"),
            (&["MYAPP.SETPIN", "u:1", "1234"], b"+OK\r\n"),
        ];
        for (args, reply) in cases {
            let out = exchange_all(&[(args, reply)]);
            for m in &out {
                assert_eq!(m.method.as_deref(), Some(args[0]), "{args:?}");
                assert_eq!(m.path.as_deref(), withheld, "{args:?}");
                assert_eq!(m.request_text.as_deref(), withheld, "{args:?}");
                assert_eq!(m.payload_text.as_deref(), withheld, "{args:?}");
            }
            assert_eq!(out.len(), 1, "{args:?}");
            // Queued in a transaction: EXEC's reply is its shape only.
            let mut steps: Vec<(&[&str], &[u8])> = vec![(&["MULTI"], b"+OK\r\n")];
            steps.push((args, b"+QUEUED\r\n"));
            steps.push((&["GET", "k"], b"+QUEUED\r\n"));
            steps.push((&["EXEC"], b"*2\r\n$6\r\n482913\r\n$5\r\nvalue\r\n"));
            let out = exchange_all(&steps);
            let exec = out.last().unwrap().payload_text.as_deref().unwrap();
            assert_eq!(exec, "(array, 2)", "{args:?}");
            for m in &out {
                let all = format!("{:?} {:?} {:?}", m.path, m.request_text, m.payload_text);
                assert!(!all.contains("1234") && !all.contains("otp"), "{all}");
            }
        }
    }

    /// Review (HIGH): after `PSYNC`'s `+CONTINUE` the master propagates
    /// commands on the same connection; a later `REPLCONF ACK` must not
    /// take one as its reply. `SYNC`, `PSYNC`, `REPLCONF` and `MONITOR`
    /// end the connection's export, also when queued in `MULTI`.
    #[test]
    fn test_replication_and_monitor_streams_export_nothing() {
        let propagated = resp(&["SET", "user:1:otp", "839201"]);
        for start in [
            &["PSYNC", "8de1787ba490483314a4d30f1c628bc5025eb761", "1"][..],
            &["SYNC"],
            &["REPLCONF", "listening-port", "6380"],
            &["MONITOR"],
        ] {
            let mut parser = RedisParser::new();
            let mut out = Vec::new();
            let mut feed = |p: &mut RedisParser, d: &[u8], dir| {
                if let ParseResult::Messages(m) = p.feed(d, dir, 1) {
                    out.extend(m);
                }
            };
            feed(&mut parser, &resp(start), Direction::Egress);
            feed(&mut parser, b"+CONTINUE\r\n", Direction::Ingress);
            feed(
                &mut parser,
                &resp(&["REPLCONF", "ACK", "100"]),
                Direction::Egress,
            );
            feed(&mut parser, &propagated, Direction::Ingress);
            feed(&mut parser, &resp(&["GET", "k"]), Direction::Egress);
            feed(&mut parser, b"$6\r\n839201\r\n", Direction::Ingress);
            assert!(out.is_empty(), "{start:?}: {out:?}");
        }
        let out = exchange_all(&[
            (&["MULTI"], b"+OK\r\n"),
            (&["MONITOR"], b"+QUEUED\r\n"),
            (&["EXEC"], b"*1\r\n+OK\r\n"),
            (&["GET", "k"], b"$6\r\n839201\r\n"),
        ]);
        assert_eq!(out.len(), 1, "only MULTI's reply: {out:?}");
    }

    /// Review (MED): reply text is never exported, whatever the command:
    /// `HVALS` (values with no names to match), `SLOWLOG GET` (other
    /// commands' arguments), errors quoting arguments.
    #[test]
    fn test_reply_text_is_never_exported() {
        let cases: &[(&[&str], &[u8], &str)] = &[
            (&["HVALS", "user:1"], b"*2\r\n$3\r\nbob\r\n$9\r\nHunter2pw\r\n", "(array, 2)"),
            (
                &["SLOWLOG", "GET", "1"],
                b"*1\r\n*6\r\n:14\r\n:1309448221\r\n:15\r\n*3\r\n$3\r\nSET\r\n$3\r\nk:1\r\n$9\r\nHunter2pw\r\n\
                  $15\r\n127.0.0.1:58217\r\n$0\r\n\r\n",
                "(array, 1)",
            ),
            (&["GET", "k"], b"$9\r\nHunter2pw\r\n", "(bulk, 9 bytes)"),
            (&["INCR", "k"], b":815\r\n", "(integer)"),
            (&["SET", "k", "v"], b"-ERR Hunter2pw is not valid\r\n", "(error)"),
            (&["CLIENT", "INFO"], b"+id=3 addr=1.2.3.4:5 name=Hunter2pw\r\n", "(status)"),
            (&["PING"], b"+PONG\r\n", "PONG"),
            (&["TYPE", "k"], b"+string\r\n", "string"),
            (&["SMEMBERS", "k"], b"~1\r\n$9\r\nHunter2pw\r\n", "(set, 1)"),
            (&["GET", "nope"], b"$-1\r\n", "(nil)"),
        ];
        for (args, reply, shape) in cases {
            let out = exchange_all(&[(args, reply)]);
            assert_eq!(out.len(), 1, "{args:?}");
            assert_eq!(out[0].payload_text.as_deref(), Some(*shape), "{args:?}");
            let all = format!("{:?}", out[0]);
            assert!(
                !all.contains("Hunter2pw") && !all.contains("1.2.3.4"),
                "{all}"
            );
        }
    }

    /// Review (LOW): a top-level request value that is not an array is
    /// read by the server as inline lines, so its replies cannot be
    /// paired: nothing more is exported for the connection.
    #[test]
    fn test_non_array_request_ends_export() {
        for first in [
            &b"$4\r\nPING\r\n"[..],
            b"$-1\r\n",
            b"_\r\n",
            b"%1\r\n$1\r\na\r\n$1\r\nb\r\n",
            b"+PING\r\n",
        ] {
            let mut parser = RedisParser::new();
            parser.feed(first, Direction::Egress, 1);
            parser.feed(&resp(&["GET", "k"]), Direction::Egress, 2);
            let r = parser.feed(b"+PONG\r\n$6\r\n839201\r\n", Direction::Ingress, 3);
            assert!(matches!(r, ParseResult::NeedMoreData), "{first:?}: {r:?}");
        }
    }

    /// Feed client commands and server bytes in order; every message.
    fn exchange_all(steps: &[(&[&str], &[u8])]) -> Vec<L7Message> {
        let mut parser = RedisParser::new();
        let mut out = Vec::new();
        for (cmd, reply) in steps {
            parser.feed(&resp(cmd), Direction::Egress, 1);
            if let ParseResult::Messages(msgs) = parser.feed(reply, Direction::Ingress, 2) {
                out.extend(msgs);
            }
        }
        out
    }

    /// Replies that carry a secret: `CONFIG GET` values of secret
    /// parameters, and the hashes or passwords of `ACL LIST|GETUSER|GENPASS`.
    #[test]
    fn test_credential_replies_never_leave_the_parser() {
        let cases: &[(&[&str], &[u8])] = &[
            (
                &["CONFIG", "GET", "requirepass"],
                b"*2\r\n$11\r\nrequirepass\r\n$8\r\ns3cretpw\r\n",
            ),
            (
                &["config", "get", "*"],
                b"*6\r\n$9\r\nmaxmemory\r\n$3\r\n1gb\r\n$10\r\nmasterauth\r\n$8\r\ns3cretpw\r\n\
                  $17\r\ntls-key-file-pass\r\n$8\r\ns3cretpw\r\n",
            ),
            // RESP3 map reply.
            (
                &["CONFIG", "GET", "masterauth"],
                b"%1\r\n$10\r\nmasterauth\r\n$8\r\ns3cretpw\r\n",
            ),
            (
                &["ACL", "LIST"],
                b"*1\r\n$33\r\nuser bob on #s3cretpw ~* &* +@all\r\n",
            ),
            (
                &["ACL", "GETUSER", "bob"],
                b"*4\r\n$5\r\nflags\r\n*1\r\n$2\r\non\r\n$9\r\npasswords\r\n*1\r\n$8\r\ns3cretpw\r\n",
            ),
            (&["ACL", "GENPASS"], b"$8\r\ns3cretpw\r\n"),
        ];
        for (args, reply) in cases {
            let mut parser = RedisParser::new();
            parser.feed(&resp(args), Direction::Egress, 1);
            let ParseResult::Messages(msgs) = parser.feed(reply, Direction::Ingress, 2) else {
                panic!("no message for {args:?}");
            };
            let text = msgs[0].payload_text.clone().unwrap_or_default();
            assert!(!text.contains("s3cretpw"), "{args:?} leaked: {text}");
            // The reply's shape only, or withheld whole with a command
            // that has credential context (`CONFIG GET masterauth`).
            assert!(
                text.starts_with('(') || text == crate::protocol::FIELD_WITHHELD,
                "{text}"
            );
        }
        let mut parser = RedisParser::new();
        parser.feed(&resp(&["CONFIG", "GET", "*"]), Direction::Egress, 1);
        let ParseResult::Messages(msgs) = parser.feed(cases[1].1, Direction::Ingress, 2) else {
            panic!()
        };
        assert_eq!(msgs[0].payload_text.as_deref(), Some("(array, 6)"));
    }

    /// Feed client commands and server bytes in order; return every
    /// exported reply `payload_text` (None when not exported).
    fn exchange(steps: &[(&[&str], &[u8])]) -> Vec<Option<String>> {
        let mut parser = RedisParser::new();
        let mut out = Vec::new();
        for (cmd, reply) in steps {
            if !cmd.is_empty() {
                parser.feed(&resp(cmd), Direction::Egress, 1);
            }
            if !reply.is_empty()
                && let ParseResult::Messages(msgs) = parser.feed(reply, Direction::Ingress, 2)
            {
                out.extend(msgs.into_iter().map(|m| m.payload_text));
            }
        }
        out
    }

    fn leaks_secret(out: &[Option<String>]) -> bool {
        leaks(out)
    }

    fn leaks(out: &[Option<String>]) -> bool {
        out.iter().flatten().any(|t| t.contains("s3cretpw"))
    }

    /// Results of credential commands queued in MULTI arrive under EXEC:
    /// only the array's shape is exported.
    #[test]
    fn test_exec_results_export_their_shape_only() {
        let out = exchange(&[
            (&["MULTI"], b"+OK\r\n"),
            (&["CONFIG", "GET", "requirepass"], b"+QUEUED\r\n"),
            (&["ACL", "GENPASS"], b"+QUEUED\r\n"),
            (&["GET", "k"], b"+QUEUED\r\n"),
            (
                &["EXEC"],
                b"*3\r\n*2\r\n$11\r\nrequirepass\r\n$8\r\ns3cretpw\r\n$8\r\ns3cretpw\r\n$5\r\nvalue\r\n",
            ),
            (&["ACL", "GENPASS"], b"$8\r\ns3cretpw\r\n"),
        ]);
        assert!(!leaks(&out), "{out:?}");
        assert_eq!(out[4].as_deref(), Some("(array, 3)"), "{out:?}");
        // EXEC whose MULTI came before capture started: its shape only.
        let out = exchange(&[(&["EXEC"], b"*1\r\n$8\r\ns3cretpw\r\n")]);
        assert_eq!(out, vec![Some("(array, 1)".to_string())]);
        // A subscription command inside MULTI is only queued.
        let out = exchange(&[
            (&["MULTI"], b"+OK\r\n"),
            (&["SUBSCRIBE", "a", "b"], b"+QUEUED\r\n"),
            (&["ACL", "GENPASS"], b"+QUEUED\r\n"),
            (
                &["EXEC"],
                b"*2\r\n*3\r\n$9\r\nsubscribe\r\n$1\r\na\r\n:1\r\n$8\r\ns3cretpw\r\n",
            ),
            (&["ACL", "GENPASS"], b"$8\r\ns3cretpw\r\n"),
        ]);
        assert!(!leaks(&out), "{out:?}");
        // DISCARD drops the transaction: a later EXEC-less reply is plain.
        let out = exchange(&[
            (&["MULTI"], b"+OK\r\n"),
            (&["ACL", "GENPASS"], b"+QUEUED\r\n"),
            (&["DISCARD"], b"+OK\r\n"),
            (&["GET", "k"], b"$5\r\nvalue\r\n"),
        ]);
        assert_eq!(out[3].as_deref(), Some("(bulk, 5 bytes)"));
    }

    /// Replies stay matched to their commands through RESP3 subscription
    /// pushes, RESP2 subscription acks and messages, and CLIENT REPLY.
    #[test]
    fn test_reply_correspondence_survives_subscriptions_and_client_reply() {
        let genpass: (&[&str], &[u8]) = (&["ACL", "GENPASS"], b"$8\r\ns3cretpw\r\n");
        // RESP3: the acks are pushes.
        let out = exchange(&[
            (&["HELLO", "3"], b"%1\r\n$6\r\nserver\r\n$5\r\nredis\r\n"),
            (
                &["SUBSCRIBE", "ch"],
                b">3\r\n$9\r\nsubscribe\r\n$2\r\nch\r\n:1\r\n",
            ),
            genpass,
        ]);
        assert!(!leaks(&out), "{out:?}");
        // RESP2: one array ack per channel, then messages, then unsubscribe.
        let out = exchange(&[
            (
                &["SUBSCRIBE", "a", "b"],
                b"*3\r\n$9\r\nsubscribe\r\n$1\r\na\r\n:1\r\n*3\r\n$9\r\nsubscribe\r\n$1\r\nb\r\n:2\r\n",
            ),
            (&[], b"*3\r\n$7\r\nmessage\r\n$1\r\na\r\n$2\r\nhi\r\n"),
            (
                &["UNSUBSCRIBE", "a", "b"],
                b"*3\r\n$11\r\nunsubscribe\r\n$1\r\na\r\n:1\r\n*3\r\n$11\r\nunsubscribe\r\n$1\r\nb\r\n:0\r\n",
            ),
            genpass,
        ]);
        assert!(!leaks(&out), "{out:?}");
        // CLIENT REPLY SKIP / OFF: those commands get no reply.
        for steps in [
            &[
                (&["CLIENT", "REPLY", "SKIP"][..], &b""[..]),
                (&["PING"], b""),
                genpass,
            ][..],
            &[
                (&["CLIENT", "REPLY", "OFF"], b""),
                (&["PING"], b""),
                (&["CLIENT", "REPLY", "ON"], b"+OK\r\n"),
                genpass,
            ],
        ] {
            let out = exchange(steps);
            assert!(!leaks(&out), "{out:?}");
        }
    }

    /// Codex round 3: protocol state taken from requests the server may
    /// have refused, and unbounded transaction history.
    #[test]
    fn test_state_comes_from_server_replies() {
        let genpass: (&[&str], &[u8]) = (&["ACL", "GENPASS"], b"$8\r\ns3cretpw\r\n");
        let mut leaks = Vec::new();
        for (what, steps) in [
            (
                "unsubscribe to zero, then a list holding \"message\"",
                vec![
                    (
                        &["SUBSCRIBE", "a"][..],
                        &b"*3\r\n$9\r\nsubscribe\r\n$1\r\na\r\n:1\r\n"[..],
                    ),
                    (
                        &["UNSUBSCRIBE", "a"],
                        b"*3\r\n$11\r\nunsubscribe\r\n$1\r\na\r\n:0\r\n",
                    ),
                    (
                        &["LRANGE", "l", "0", "-1"],
                        b"*3\r\n$7\r\nmessage\r\n$1\r\nx\r\n$1\r\ny\r\n",
                    ),
                    genpass,
                ],
            ),
            (
                "HELLO 2 after HELLO 3",
                vec![
                    (&["HELLO", "3"][..], &b"%1\r\n$5\r\nproto\r\n:3\r\n"[..]),
                    (&["HELLO", "2"], b"*2\r\n$5\r\nproto\r\n:2\r\n"),
                    (
                        &["SUBSCRIBE", "a"],
                        b"*3\r\n$9\r\nsubscribe\r\n$1\r\na\r\n:1\r\n",
                    ),
                    (&[], b"*3\r\n$7\r\nmessage\r\n$1\r\na\r\n$2\r\nhi\r\n"),
                    (
                        &["UNSUBSCRIBE", "a"],
                        b"*3\r\n$11\r\nunsubscribe\r\n$1\r\na\r\n:0\r\n",
                    ),
                    genpass,
                    (&["GET", "k"], b"$1\r\nv\r\n"),
                ],
            ),
        ] {
            let out = exchange(&steps);
            if leaks_secret(&out) {
                leaks.push(format!("{what}: {out:?}"));
            }
        }
        // Pipelined: every command is sent before the first reply arrives.
        for (what, cmds, replies) in [
            (
                "CLIENT REPLY OFF with an extra argument is refused",
                &[
                    &["CLIENT", "REPLY", "OFF", "extra"][..],
                    &["ACL", "GENPASS"],
                    &["CLIENT", "REPLY", "ON"],
                    &["GET", "k"],
                ][..],
                &b"-ERR syntax error\r\n$8\r\ns3cretpw\r\n+OK\r\n$1\r\nv\r\n"[..],
            ),
            (
                "CLIENT REPLY SKIP with an extra argument is refused",
                &[
                    &["CLIENT", "REPLY", "SKIP", "extra"][..],
                    &["ACL", "GENPASS"],
                    &["GET", "k"],
                    &["GET", "j"],
                ][..],
                &b"-ERR syntax error\r\n$8\r\ns3cretpw\r\n$1\r\nv\r\n$1\r\nw\r\n"[..],
            ),
            (
                // Codex round 4: a script's array shaped like an ack.
                "EVAL returning {'subscribe','x',1}",
                &[
                    &["EVAL", "return {'subscribe','x',1}", "0"][..],
                    &["ACL", "GENPASS"],
                    &["GET", "k"],
                ][..],
                &b"*3\r\n$9\r\nsubscribe\r\n$1\r\nx\r\n:1\r\n$8\r\ns3cretpw\r\n$1\r\nv\r\n"[..],
            ),
            (
                "a reply to SUBSCRIBE that is not its acknowledgement",
                &[&["SUBSCRIBE", "a"][..], &["ACL", "GENPASS"], &["GET", "k"]][..],
                &b"*3\r\n$7\r\nmessage\r\n$1\r\na\r\n:1\r\n$8\r\ns3cretpw\r\n$1\r\nv\r\n"[..],
            ),
        ] {
            let mut parser = RedisParser::new();
            for c in cmds {
                parser.feed(&resp(c), Direction::Egress, 1);
            }
            let out: Vec<Option<String>> = match parser.feed(replies, Direction::Ingress, 2) {
                ParseResult::Messages(m) => m.into_iter().map(|m| m.payload_text).collect(),
                _ => vec![],
            };
            if leaks_secret(&out) {
                leaks.push(format!("{what}: {out:?}"));
            }
        }
        assert!(leaks.is_empty(), "{leaks:#?}");
    }

    /// MULTI keeps a bounded history of queued commands.
    #[test]
    fn test_transaction_history_is_bounded() {
        let mut parser = RedisParser::new();
        parser.feed(&resp(&["MULTI"]), Direction::Egress, 1);
        parser.feed(b"+OK\r\n", Direction::Ingress, 2);
        for i in 0..5000 {
            parser.feed(&resp(&["SET", &format!("k{i}"), "v"]), Direction::Egress, 3);
            parser.feed(b"+QUEUED\r\n", Direction::Ingress, 4);
        }
        let kept = parser.transaction.unwrap_or(0);
        assert!(kept <= 1024, "{kept} queued commands kept");
    }

    /// A reply with no known command (capture joined mid-stream) exports
    /// no text; after MONITOR nothing is exported; a matched reply exports
    /// its shape only (a hash with a password field).
    #[test]
    fn test_unmatched_replies_fail_closed() {
        let out = exchange(&[(&[], b"$8\r\ns3cretpw\r\n")]);
        assert_eq!(out, vec![None]);
        let out = exchange(&[
            (&["MONITOR"], b"+OK\r\n"),
            (
                &[],
                b"+1339518083.107412 [0 127.0.0.1:60866] \"GET\" \"s3cretpw\"\r\n",
            ),
        ]);
        assert!(out.is_empty(), "{out:?}");
        let out = exchange(&[(
            &["HGETALL", "user:1"],
            b"*4\r\n$4\r\nname\r\n$3\r\nbob\r\n$8\r\npassword\r\n$8\r\ns3cretpw\r\n",
        )]);
        assert!(!leaks(&out), "{out:?}");
        assert_eq!(out[0].as_deref(), Some("(array, 4)"));
    }

    #[test]
    fn test_parse_errors_do_not_quote_input() {
        for bad in [
            &b":12-34-5678\r\n"[..],
            b"$12-34-5678\r\n",
            b"*12-34-5678\r\n",
            b"%12-34-5678\r\n",
        ] {
            let mut parser = RedisParser::new();
            match parser.feed(bad, Direction::Ingress, 1) {
                ParseResult::Error(e) => assert!(!e.contains("12-34"), "{e}"),
                other => panic!("expected an error, got {other:?}"),
            }
        }
    }

    #[test]
    fn test_huge_array_count_does_not_abort() {
        // Found by fuzzing: a peer-declared count was passed straight to
        // Vec::with_capacity, aborting the whole agent process.
        let mut parser = RedisParser::new();
        let _ = parser.feed(b"*99999999999999\r\n$3\r\nGET\r\n", Direction::Egress, 1000);
        let _ = parser.feed(b"*9223372036854775807\r\n", Direction::Ingress, 2000);
    }

    #[test]
    fn test_deep_nesting_is_rejected_without_stack_overflow() {
        // 100k nested arrays would recurse 100k frames; workers run on small
        // stacks, so run on a 256KB thread to prove the depth limit holds.
        let handle = std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(|| {
                let nested = b"*1\r\n".repeat(100_000);
                assert!(matches!(parse_resp_value(&nested), RespParse::Error(_)));
            })
            .unwrap();
        handle
            .join()
            .expect("deep RESP nesting must not overflow the stack");
    }

    #[test]
    fn test_get_command() {
        let mut parser = RedisParser::new();

        let cmd = b"*2\r\n$3\r\nGET\r\n$5\r\nmykey\r\n";
        parser.feed(cmd, Direction::Egress, 1000);

        let resp = b"$5\r\nhello\r\n";
        let result = parser.feed(resp, Direction::Ingress, 2000);
        match result {
            ParseResult::Messages(msgs) => {
                assert_eq!(msgs.len(), 1);
                assert_eq!(msgs[0].method.as_deref(), Some("GET"));
                assert_eq!(msgs[0].path.as_deref(), Some("mykey"));
                assert_eq!(msgs[0].payload_text.as_deref(), Some("(bulk, 5 bytes)"));
            }
            other => panic!("expected Messages, got {other:?}"),
        }
    }

    #[test]
    fn test_multi_packet_bulk_string() {
        let mut parser = RedisParser::new();

        // Send GET command
        let cmd = b"*2\r\n$3\r\nGET\r\n$3\r\nfoo\r\n";
        parser.feed(cmd, Direction::Egress, 1000);

        // Server response split across three packets ("helloworld" = 10 bytes).
        // $10\r\n declares a 10-byte bulk string: "hell"(4) + "oworl"(5) + "d"(1) = "helloworld".
        let resp1 = b"$10\r\nhell";
        let result = parser.feed(resp1, Direction::Ingress, 2000);
        assert!(matches!(result, ParseResult::NeedMoreData));

        let resp2 = b"oworl";
        let result = parser.feed(resp2, Direction::Ingress, 2000);
        assert!(matches!(result, ParseResult::NeedMoreData));

        let resp3 = b"d\r\n";
        let result = parser.feed(resp3, Direction::Ingress, 3000);
        match result {
            ParseResult::Messages(msgs) => {
                assert_eq!(msgs.len(), 1);
                assert_eq!(msgs[0].payload_text.as_deref(), Some("(bulk, 10 bytes)"));
            }
            other => panic!("expected Messages, got {other:?}"),
        }
    }

    #[test]
    fn test_error_response() {
        let mut parser = RedisParser::new();

        let cmd = b"*1\r\n$4\r\nINFO\r\n";
        parser.feed(cmd, Direction::Egress, 1000);

        let resp = b"-ERR unknown command 'INFO'\r\n";
        let result = parser.feed(resp, Direction::Ingress, 2000);
        match result {
            ParseResult::Messages(msgs) => {
                assert_eq!(msgs.len(), 1);
                assert_eq!(msgs[0].status, Some(1));
                assert_eq!(msgs[0].payload_text.as_deref(), Some("(error)"));
            }
            other => panic!("expected Messages, got {other:?}"),
        }
    }

    #[test]
    fn test_pipeline() {
        let mut parser = RedisParser::new();

        // Client sends two commands back-to-back (pipeline) at the same timestamp
        let cmd =
            b"*3\r\n$3\r\nSET\r\n$1\r\na\r\n$1\r\n1\r\n*3\r\n$3\r\nSET\r\n$1\r\nb\r\n$1\r\n2\r\n";
        parser.feed(cmd, Direction::Egress, 1000);

        // Server responds with two +OK — must produce exactly 2 messages, in order
        let resp = b"+OK\r\n+OK\r\n";
        let result = parser.feed(resp, Direction::Ingress, 2000);
        match result {
            ParseResult::Messages(msgs) => {
                assert_eq!(
                    msgs.len(),
                    2,
                    "pipelined requests must each produce a message"
                );
                assert_eq!(msgs[0].method.as_deref(), Some("SET"));
                assert_eq!(msgs[0].path.as_deref(), Some("a"));
                assert_eq!(msgs[0].latency_ns, Some(1000));
                assert_eq!(msgs[1].method.as_deref(), Some("SET"));
                assert_eq!(msgs[1].path.as_deref(), Some("b"));
                assert_eq!(msgs[1].latency_ns, Some(1000));
            }
            other => panic!("expected Messages, got {other:?}"),
        }
    }

    #[test]
    fn test_null_bulk_string() {
        let mut parser = RedisParser::new();

        let cmd = b"*2\r\n$3\r\nGET\r\n$11\r\nnonexistent\r\n";
        parser.feed(cmd, Direction::Egress, 1000);

        let resp = b"$-1\r\n";
        let result = parser.feed(resp, Direction::Ingress, 2000);
        match result {
            ParseResult::Messages(msgs) => {
                assert_eq!(msgs.len(), 1);
                assert_eq!(msgs[0].payload_text.as_deref(), Some("(nil)"));
            }
            other => panic!("expected Messages, got {other:?}"),
        }
    }

    #[test]
    fn test_integer_response() {
        let mut parser = RedisParser::new();

        let cmd = b"*2\r\n$4\r\nINCR\r\n$7\r\ncounter\r\n";
        parser.feed(cmd, Direction::Egress, 1000);

        let resp = b":42\r\n";
        let result = parser.feed(resp, Direction::Ingress, 2000);
        match result {
            ParseResult::Messages(msgs) => {
                assert_eq!(msgs.len(), 1);
                assert_eq!(msgs[0].method.as_deref(), Some("INCR"));
                assert_eq!(msgs[0].path.as_deref(), Some("counter"));
            }
            other => panic!("expected Messages, got {other:?}"),
        }
    }

    #[test]
    fn test_parser_protocol() {
        let parser = RedisParser::new();
        assert_eq!(ProtocolParser::protocol(&parser), Protocol::Redis);
        assert_eq!(parser.state_name(), "idle");
    }

    #[test]
    fn test_current_state() {
        let mut parser = RedisParser::new();
        assert_eq!(parser.current_state(), "idle");

        parser.state = State::Parsing;
        assert_eq!(parser.current_state(), "parsing");
    }

    #[test]
    fn test_reset_for_next_transaction() {
        let mut parser = RedisParser::new();

        parser.feed(&resp(&["MULTI"]), Direction::Egress, 1);
        parser.feed(&resp(&["CLIENT", "REPLY", "OFF"]), Direction::Egress, 1);
        assert!(parser.desync);
        parser.client_buf.extend(b"data").unwrap();
        parser.server_buf.extend(b"response").unwrap();
        parser.state = State::Parsing;

        parser.reset_for_next_transaction();

        assert!(parser.client_buf.is_empty());
        assert!(parser.server_buf.is_empty());
        assert!(parser.pending_queue.is_empty());
        assert!(parser.transaction.is_none() && !parser.desync);
        assert_eq!(parser.state, State::Idle);
    }

    /// Audit M4: a value fed one byte per segment is scanned once, not
    /// re-parsed from its first byte on every feed (which made a 140 KB
    /// command cost ~10^9 element parses). Time-boxed: linear work takes
    /// milliseconds here, the quadratic re-parse minutes.
    #[test]
    fn one_byte_segments_cost_linear_work() {
        let n = 20_000;
        let mut cmd = format!("*{}\r\n$4\r\nMSET\r\n", n + 1).into_bytes();
        for _ in 0..n {
            cmd.extend_from_slice(b"$1\r\na\r\n");
        }
        let mut p = RedisParser::new();
        let t = std::time::Instant::now();
        for b in &cmd {
            assert!(matches!(
                p.feed(std::slice::from_ref(b), Direction::Egress, 1),
                ParseResult::NeedMoreData
            ));
        }
        assert_eq!(p.pending_queue.len(), 1, "the command was read whole");
        assert!(
            t.elapsed() < std::time::Duration::from_secs(5),
            "{:?} for {} one-byte feeds",
            t.elapsed(),
            cmd.len()
        );
        // A long simple-string reply line, one byte at a time.
        let mut reply = b"+".to_vec();
        reply.extend(std::iter::repeat_n(b'x', 200_000));
        reply.extend_from_slice(b"\r\n");
        let t = std::time::Instant::now();
        let mut out = vec![];
        for b in &reply {
            if let ParseResult::Messages(m) = p.feed(std::slice::from_ref(b), Direction::Ingress, 2)
            {
                out.extend(m);
            }
        }
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].method.as_deref(), Some("MSET"));
        assert!(
            t.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            t.elapsed()
        );
    }

    /// The scanner ends every value where `parse_resp_value` does, and
    /// never earlier: on every prefix of a corpus of RESP2 and RESP3
    /// values (nested, null, empty, attributes, verbatim, blob errors), and
    /// it refuses what the parser refuses.
    #[test]
    fn scanner_agrees_with_the_parser() {
        let corpus: &[&[u8]] = &[
            b"+OK\r\n",
            b"-ERR x\r\n",
            b":-12\r\n",
            b"$0\r\n\r\n",
            b"$-1\r\n",
            b"*-1\r\n",
            b"*0\r\n",
            b"$5\r\na\r\nbc\r\n",
            b"+a\rb\r\n",
            b"*2\r\n$3\r\nGET\r\n*1\r\n:+5\r\n",
            b"%2\r\n$6\r\nserver\r\n$5\r\nredis\r\n$5\r\nproto\r\n:3\r\n",
            b"_\r\n",
            b">2\r\n$10\r\ninvalidate\r\n*1\r\n$1\r\nk\r\n",
            b"#t\r\n",
            b",3.14\r\n",
            b"|1\r\n$3\r\nttl\r\n:5\r\n=9\r\ntxt:hello\r\n",
            b"|0\r\n+x\r\n",
            b"*2\r\n|1\r\n+a\r\n+b\r\n+v\r\n:1\r\n",
            b"!10\r\nERR boom!!\r\n",
            b"~0\r\n",
            b"*1\r\n*1\r\n*1\r\n$+2\r\nab\r\n",
        ];
        for v in corpus {
            let RespParse::Complete(_, n) = parse_resp_value(v) else {
                panic!("{}", String::from_utf8_lossy(v));
            };
            assert_eq!(n, v.len(), "{}", String::from_utf8_lossy(v));
            for k in 0..v.len() {
                let mut s = RespScanner::default();
                assert_eq!(s.advance(&v[..k]), Ok(None), "{k} of {:?}", v);
                assert_eq!(s.advance(&v[k..]), Ok(Some(v.len())), "{k} of {:?}", v);
                // Byte at a time.
                let mut s = RespScanner::default();
                let ends: Vec<_> = v.iter().map(|b| s.advance(&[*b]).unwrap()).collect();
                assert_eq!(ends.last(), Some(&Some(v.len())));
                assert!(ends[..v.len() - 1].iter().all(Option::is_none));
            }
            // Two values back to back: the first ends exactly.
            let mut two = v.to_vec();
            two.extend_from_slice(b"+x\r\n");
            let mut s = RespScanner::default();
            assert_eq!(s.advance(&two), Ok(Some(v.len())));
            assert_eq!(s.unused, 4);
        }
        for bad in [
            &b"?x\r\n"[..],
            b"$x\r\n",
            b"*1x\r\n",
            b"%-1\r\n",
            b"$99999999999999999999\r\n",
        ] {
            assert!(matches!(parse_resp_value(bad), RespParse::Error(_)));
            assert!(RespScanner::default().advance(bad).is_err(), "{bad:?}");
        }
        let deep = "*1\r\n".repeat(MAX_RESP_DEPTH + 1);
        assert!(matches!(
            parse_resp_value(deep.as_bytes()),
            RespParse::Error(_)
        ));
        assert!(RespScanner::default().advance(deep.as_bytes()).is_err());
    }

    /// Fed a byte at a time or whole, a stream of commands and replies is
    /// read the same.
    #[test]
    fn one_byte_segments_read_the_same_as_whole() {
        let mut cmds = Vec::new();
        for c in [
            &["HELLO", "3"][..],
            &["SET", "k", "v"],
            &["GET", "k"],
            &["MGET", "a", "b"],
            &["HGETALL", "h"],
        ] {
            cmds.extend(resp(c));
        }
        let replies: &[u8] = b"%1\r\n$5\r\nproto\r\n:3\r\n+OK\r\n$1\r\nv\r\n\
            *2\r\n$1\r\n1\r\n_\r\n|1\r\n+a\r\n+b\r\n%1\r\n+f\r\n+v\r\n";
        let run = |step: usize| {
            let mut p = RedisParser::new();
            let mut out = vec![];
            for (d, dir) in [
                (&cmds[..], Direction::Egress),
                (replies, Direction::Ingress),
            ] {
                for c in d.chunks(step) {
                    if let ParseResult::Messages(m) = p.feed(c, dir, 1) {
                        out.extend(m);
                    }
                }
            }
            format!("{out:?}")
        };
        let whole = run(usize::MAX);
        assert!(whole.contains("HGETALL"), "{whole}");
        assert_eq!(run(1), whole);
        assert_eq!(run(3), whole);
    }

    /// Audit M5: queued commands are held of the parser-state budget, at
    /// most `PARSER_STATE_PER_CONNECTION` per connection. Past it a
    /// command keeps its name only (no key or argument) and still pairs;
    /// the drops are counted and everything is released with the parser.
    #[test]
    fn queued_commands_are_bounded_per_connection() {
        let before = crate::protocol::state_held();
        let drops = crate::protocol::parser_state_drops();
        let mut p = RedisParser::new();
        let v = "v".repeat(2048);
        let n = 3000; // ~6 MB of arguments: more than one connection may hold
        let mut cmds = Vec::new();
        for i in 0..n {
            cmds.extend(resp(&["SET", &format!("k{i}"), &v]));
        }
        feed_chunks(&mut p, &cmds, Direction::Egress);
        assert_eq!(p.pending_queue.len(), n);
        assert!(
            p.account.load(std::sync::atomic::Ordering::Relaxed)
                <= crate::protocol::PARSER_STATE_PER_CONNECTION
        );
        assert!(crate::protocol::parser_state_drops() > drops);
        let out = feed_chunks(&mut p, &b"+OK\r\n".repeat(n), Direction::Ingress);
        assert_eq!(out.len(), n);
        assert_eq!(out[0].path.as_deref(), Some("k0"));
        let last = &out[n - 1];
        assert_eq!(
            (last.method.as_deref(), last.path.as_deref()),
            (Some("SET"), None)
        );
        assert!(last.request_text.is_none());
        drop(p);
        assert_eq!(crate::protocol::state_held(), before);
    }

    /// Review: a HELLO kept by its name only (the budget refused its
    /// arguments) still switches the connection to RESP3 when answered.
    #[test]
    fn hello_kept_by_name_still_switches_protocol() {
        let limit = crate::protocol::state_held() + 1;
        crate::protocol::STATE_BUDGET_LIMIT.with(|l| l.set(limit));
        let mut p = RedisParser::new();
        feed_chunks(&mut p, &resp(&["HELLO", "3"]), Direction::Egress);
        crate::protocol::STATE_BUDGET_LIMIT
            .with(|l| l.set(crate::protocol::PARSER_STATE_BUDGET));
        assert!(p.pending_queue.front().is_some_and(|c| c.oversized));
        let out = feed_chunks(&mut p, b"%1\r\n+proto\r\n:3\r\n", Direction::Ingress);
        assert_eq!(out.len(), 1, "{out:?}");
        assert!(p.resp3);
    }

    /// The brief: a connection joined late keeps no correspondence through
    /// an oversized value skipped by its framing: its replies name no
    /// command, and nothing of the commands or replies leaves.
    #[test]
    fn joined_late_then_oversized_exports_no_command_text() {
        let mut p = RedisParser::new();
        p.joined_late();
        let big = "canary-arg ".repeat(30_000);
        let mut cmds = resp(&["SET", "canary-key", &big]);
        cmds.extend(resp(&["GET", "canary-two"]));
        feed_chunks(&mut p, &cmds, Direction::Egress);
        let mut replies = format!("$300000\r\n{}\r\n", "x".repeat(300_000)).into_bytes();
        replies.extend_from_slice(b"+OK\r\n");
        let out = feed_chunks(&mut p, &replies, Direction::Ingress);
        assert!(p.desync);
        let all = format!("{out:?}");
        assert!(!all.contains("canary") && !all.contains("xxxx"), "{all}");
        assert!(
            out.iter()
                .all(|m| m.method.is_none() && m.path.is_none() && m.request_text.is_none()),
            "{all}"
        );
    }

    fn feed_chunks(p: &mut RedisParser, data: &[u8], dir: Direction) -> Vec<L7Message> {
        let mut out = vec![];
        for c in data.chunks(16 * 1024) {
            match p.feed(c, dir, 1) {
                ParseResult::Messages(m) => out.extend(m),
                ParseResult::NeedMoreData => {}
                ParseResult::Error(e) => panic!("error: {e}"),
            }
        }
        out
    }

    /// Audit M6: a reply larger than the 256 KiB stream buffer (a `GET`
    /// of a large value) is skipped by its length and still answers its
    /// command; replies after it pair as before.
    #[test]
    fn oversized_reply_is_skipped_and_pairing_holds() {
        let mut p = RedisParser::new();
        let mut cmds = resp(&["GET", "big"]);
        cmds.extend(resp(&["GET", "small"]));
        feed_chunks(&mut p, &cmds, Direction::Egress);
        let mut replies = format!("$300000\r\n{}\r\n", "x".repeat(300_000)).into_bytes();
        replies.extend_from_slice(b"$2\r\nok\r\n");
        let out = feed_chunks(&mut p, &replies, Direction::Ingress);
        let got: Vec<_> = out
            .iter()
            .map(|m| (m.path.as_deref(), m.payload_text.as_deref()))
            .collect();
        assert_eq!(
            got,
            vec![
                (Some("big"), Some("(oversized)")),
                (Some("small"), Some("(bulk, 2 bytes)"))
            ]
        );
        assert!(!p.desync);
    }

    /// Audit M6: a command larger than the buffer (`SET k <300 KB>`) is
    /// skipped; its record keeps the command name only (no key or
    /// argument: what made it large is not seen, so neither is any
    /// credential context in it), and the next command pairs.
    #[test]
    fn oversized_command_keeps_its_name_only() {
        let mut p = RedisParser::new();
        let big = "v".repeat(300_000);
        let mut cmds = resp(&["SET", "user:1", &big]);
        cmds.extend(resp(&["GET", "small"]));
        feed_chunks(&mut p, &cmds, Direction::Egress);
        let out = feed_chunks(&mut p, b"+OK\r\n$2\r\nok\r\n", Direction::Ingress);
        let got: Vec<_> = out
            .iter()
            .map(|m| {
                (
                    m.method.as_deref(),
                    m.path.as_deref(),
                    m.request_text.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            got,
            vec![
                (Some("SET"), None, None),
                (Some("GET"), Some("small"), None)
            ]
        );
        assert!(!format!("{out:?}").contains("vvvv"));
    }
}
