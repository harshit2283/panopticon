#![allow(dead_code)]

//! Kafka binary protocol parser (port 9092).
//!
//! Kafka frames are a 4-byte big-endian size followed by a request or
//! response. Requests carry `api_key`, `api_version`, `correlation_id` and
//! `client_id`; responses echo the `correlation_id`. Since KIP-482, "flexible"
//! API versions use request header v2 / response header v1 (tagged fields)
//! and compact (varint-length) strings, arrays and bytes in the body — the
//! versions current clients (librdkafka 2.x, the Java client) negotiate.
//!
//! One message is exported per request/response exchange, when the response
//! arrives (Produce with `acks=0` gets no response and is exported on the
//! request). For Produce, Fetch and Metadata the body is decoded for:
//! - `path`: the topic(s) — for Fetch v13+ (topic IDs only) names are
//!   resolved from IDs seen in Metadata responses of the same broker
//!   endpoint, else by the name all endpoints' Metadata agree on
//!   ([`KafkaTopics`]);
//! - `status`: the first non-zero error code (top-level, topic or partition);
//! - `request_text` / `payload_text`: record keys and values of produced /
//!   fetched record batches (uncompressed batches only), for PII scanning.
//!
//! Frames larger than [`FRAME_PREFIX_CAP`] and frames with capture gaps are
//! decoded from the bytes that were seen; the rest of the frame is counted
//! and dropped, so the stream stays in sync.
//!
//! Responses are paired by correlation ID, never by order, so a request
//! that gets no response (acks=0 Produce) cannot shift later pairs. A
//! connection joined mid-stream, a correlation ID reused while pending, or
//! SaslHandshake v0 (bare SASL token frames follow) makes the connection
//! unsynced for good (`KafkaParser::unsynced`).

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use super::fsm::{Endpoint, StreamBuffer};
use super::{Direction, L7Message, ParseResult, Protocol, ProtocolParser};

// ── Constants ────────────────────────────────────────────────────────────

/// Maximum pending requests before dropping oldest.
const MAX_PENDING_REQUESTS: usize = 256;

/// Maximum message size we'll accept (128 MB; Kafka's default socket request
/// limit is 100 MB).
const MAX_MESSAGE_SIZE: i32 = 128 * 1024 * 1024;

/// Frames larger than this are decoded from their first `FRAME_PREFIX_CAP`
/// bytes; the remainder is skipped instead of buffered.
const FRAME_PREFIX_CAP: usize = 64 * 1024;

/// Upper bound on the record text collected from one frame.
const MAX_RECORD_TEXT: usize = 64 * 1024;

/// Topics listed in `path` before it is cut short.
const MAX_PATH_TOPICS: usize = 8;

/// Topic-ID → name entries remembered in one map ([`KafkaTopics`]).
const MAX_TOPIC_IDS: usize = 16 * 1024;

/// Topic-ID → name entries remembered in all of a pipeline's maps.
const MAX_TOPIC_IDS_TOTAL: usize = 64 * 1024;

/// Broker endpoints a pipeline keeps a topic-ID map for.
const MAX_BROKERS: usize = 1024;

/// Distinct topic IDs one Kafka body looks up by name; later ones are
/// exported as hex without a lookup (a Fetch names at most
/// [`MAX_PATH_TOPICS`] in its path, and its record topics).
const MAX_ID_LOOKUPS: usize = 64;

// ── Kafka API Keys ───────────────────────────────────────────────────────

fn api_key_name(key: i16) -> String {
    let name = match key {
        0 => "Produce",
        1 => "Fetch",
        2 => "ListOffsets",
        3 => "Metadata",
        4 => "LeaderAndIsr",
        5 => "StopReplica",
        6 => "UpdateMetadata",
        7 => "ControlledShutdown",
        8 => "OffsetCommit",
        9 => "OffsetFetch",
        10 => "FindCoordinator",
        11 => "JoinGroup",
        12 => "Heartbeat",
        13 => "LeaveGroup",
        14 => "SyncGroup",
        15 => "DescribeGroups",
        16 => "ListGroups",
        17 => "SaslHandshake",
        18 => "ApiVersions",
        19 => "CreateTopics",
        20 => "DeleteTopics",
        21 => "DeleteRecords",
        22 => "InitProducerId",
        23 => "OffsetForLeaderEpoch",
        24 => "AddPartitionsToTxn",
        25 => "AddOffsetsToTxn",
        26 => "EndTxn",
        27 => "WriteTxnMarkers",
        28 => "TxnOffsetCommit",
        29 => "DescribeAcls",
        30 => "CreateAcls",
        31 => "DeleteAcls",
        32 => "DescribeConfigs",
        33 => "AlterConfigs",
        34 => "AlterReplicaLogDirs",
        35 => "DescribeLogDirs",
        36 => "SaslAuthenticate",
        37 => "CreatePartitions",
        38 => "CreateDelegationToken",
        39 => "RenewDelegationToken",
        40 => "ExpireDelegationToken",
        41 => "DescribeDelegationToken",
        42 => "DeleteGroups",
        43 => "ElectLeaders",
        44 => "IncrementalAlterConfigs",
        45 => "AlterPartitionReassignments",
        46 => "ListPartitionReassignments",
        47 => "OffsetDelete",
        48 => "DescribeClientQuotas",
        49 => "AlterClientQuotas",
        50 => "DescribeUserScramCredentials",
        51 => "AlterUserScramCredentials",
        55 => "DescribeQuorum",
        56 => "AlterPartition",
        57 => "UpdateFeatures",
        58 => "Envelope",
        60 => "DescribeCluster",
        61 => "DescribeProducers",
        64 => "UnregisterBroker",
        65 => "DescribeTransactions",
        66 => "ListTransactions",
        67 => "AllocateProducerIds",
        68 => "ConsumerGroupHeartbeat",
        69 => "ConsumerGroupDescribe",
        71 => "GetTelemetrySubscriptions",
        72 => "PushTelemetry",
        74 => "ListClientMetricsResources",
        75 => "DescribeTopicPartitions",
        _ => return format!("Unknown({})", key),
    };
    name.into()
}

/// First "flexible" version of each API (KIP-482): request header v2,
/// response header v1, compact encodings and tagged fields in the body.
fn first_flexible_version(api_key: i16) -> Option<i16> {
    Some(match api_key {
        0 => 9,
        1 => 12,
        2 => 6,
        3 => 9,
        4 => 4,
        5 => 2,
        6 => 6,
        7 => 3,
        8 => 8,
        9 => 6,
        10 => 3,
        11 => 6,
        12 => 4,
        13 => 4,
        14 => 4,
        15 => 5,
        16 => 3,
        18 => 3,
        19 => 5,
        20 => 4,
        21 => 2,
        22 => 2,
        23 => 4,
        24 => 3,
        25 => 3,
        26 => 3,
        27 => 1,
        28 => 3,
        29 => 2,
        30 => 2,
        31 => 2,
        32 => 4,
        33 => 2,
        34 => 2,
        35 => 2,
        36 => 2,
        37 => 2,
        38 => 2,
        39 => 2,
        40 => 2,
        41 => 2,
        42 => 2,
        43 => 2,
        44 => 1,
        45..=75 => 0,
        _ => return None, // 17 SaslHandshake and unknown keys: never
    })
}

fn is_flexible(api_key: i16, api_version: i16) -> bool {
    first_flexible_version(api_key).is_some_and(|v| api_version >= v)
}

// ── Topic IDs ────────────────────────────────────────────────────────────

/// What a [`Names::put`] did.
enum Put {
    /// The ID was not known: it is now, under this name.
    New,
    /// Known under another name, renamed (that old name).
    Renamed(String),
    /// Already known under this name.
    Same,
    /// Not learned: the pipeline's bound is reached.
    Refused,
}

/// One topic-ID map, counted in its pipeline's total while it lives.
struct Names {
    /// ID -> (name, the tick it was last named or read at).
    map: HashMap<[u8; 16], (String, u64)>,
    /// The tick a name was last read from this map (or it was made).
    read: u64,
    total: Arc<AtomicUsize>,
}

impl Names {
    fn new(total: Arc<AtomicUsize>, tick: u64) -> Self {
        Self {
            map: HashMap::new(),
            read: tick,
            total,
        }
    }

    fn get(&mut self, id: &[u8; 16], tick: u64) -> Option<String> {
        let e = self.map.get_mut(id)?;
        e.1 = tick;
        self.read = tick;
        Some(e.0.clone())
    }

    /// The least recently used eighth of a full map, removed (counted):
    /// returned so an index of them can follow.
    fn evict_oldest(&mut self) -> Vec<([u8; 16], String)> {
        let n = (self.map.len() / 8).max(1);
        let mut ticks: Vec<(u64, [u8; 16])> = self.map.iter().map(|(id, e)| (e.1, *id)).collect();
        if ticks.len() > n {
            ticks.select_nth_unstable(n - 1);
            ticks.truncate(n);
        }
        super::count_state_drop();
        let out: Vec<_> = ticks
            .into_iter()
            .filter_map(|(_, id)| self.map.remove(&id).map(|(name, _)| (id, name)))
            .collect();
        self.total.fetch_sub(out.len(), Ordering::Relaxed);
        out
    }

    /// Name `id`. A name a broker gives an ID it already named replaces
    /// the old one (the broker is that map's authority). A new ID in a
    /// full map evicts the map's least recently used eighth; past the
    /// pipeline's bound (which the caller makes room in first) it is not
    /// learned (counted).
    fn put(&mut self, id: [u8; 16], name: &str, tick: u64) -> (Put, Vec<([u8; 16], String)>) {
        if let Some(e) = self.map.get_mut(&id) {
            e.1 = tick;
            if e.0 == name {
                return (Put::Same, vec![]);
            }
            return (
                Put::Renamed(std::mem::replace(&mut e.0, name.to_string())),
                vec![],
            );
        }
        let evicted = if self.map.len() >= MAX_TOPIC_IDS {
            self.evict_oldest()
        } else {
            vec![]
        };
        let reserved = self
            .total
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |t| {
                (t < MAX_TOPIC_IDS_TOTAL).then_some(t + 1)
            })
            .is_ok();
        if !reserved {
            super::count_state_drop();
            return (Put::Refused, evicted);
        }
        self.map.insert(id, (name.to_string(), tick));
        (Put::New, evicted)
    }
}

impl Drop for Names {
    fn drop(&mut self) {
        self.total.fetch_sub(self.map.len(), Ordering::Relaxed);
    }
}

/// Which map a [`KafkaTopics`] handle reads and writes.
#[derive(Clone)]
enum Scope {
    /// The map of the broker at this server endpoint (`None`: a parser
    /// whose connection has no known server, tests and standalone use).
    Broker(Option<Endpoint>),
    /// A map of one connection's own.
    Local(Arc<Mutex<Names>>),
}

/// A name an ID is given, and the endpoints whose maps give it.
type NameHolders = (String, Vec<Option<Endpoint>>);

/// A pipeline's topic-ID knowledge, behind one lock.
#[derive(Default)]
struct Shared {
    /// Each broker endpoint's own map: what its Metadata responses named.
    brokers: HashMap<Option<Endpoint>, Names>,
    /// ID -> each name the endpoint maps give it, with the endpoints that
    /// give it: whether they agree is one lookup, not a scan of the maps.
    /// Its entries are the maps' entries, so it holds no more than they.
    index: HashMap<[u8; 16], Vec<NameHolders>>,
    /// A clock of uses, for least-recently-used eviction.
    tick: u64,
}

impl Shared {
    fn index_add(&mut self, id: [u8; 16], name: &str, holder: Option<Endpoint>) {
        let names = self.index.entry(id).or_default();
        match names.iter_mut().find(|(n, _)| n == name) {
            Some((_, holders)) => holders.push(holder),
            None => names.push((name.to_string(), vec![holder])),
        }
    }

    fn index_remove(&mut self, id: [u8; 16], name: &str, holder: Option<Endpoint>) {
        let Some(names) = self.index.get_mut(&id) else {
            return;
        };
        if let Some(i) = names.iter().position(|(n, _)| n == name) {
            names[i].1.retain(|h| *h != holder);
            if names[i].1.is_empty() {
                names.swap_remove(i);
            }
        }
        if names.is_empty() {
            self.index.remove(&id);
        }
    }

    /// Drop the endpoint map read least recently, other than `keep`
    /// (counted). False if there is none.
    fn evict_map(&mut self, keep: &Option<Endpoint>) -> bool {
        let Some(victim) = self
            .brokers
            .iter()
            .filter(|(k, _)| *k != keep)
            .min_by_key(|(_, n)| n.read)
            .map(|(k, _)| *k)
        else {
            return false;
        };
        if let Some(names) = self.brokers.remove(&victim) {
            for (id, (name, _)) in &names.map {
                self.index_remove(*id, name, victim);
            }
        }
        super::count_state_drop();
        true
    }

    fn remember(
        &mut self,
        key: Option<Endpoint>,
        id: [u8; 16],
        name: &str,
        total: &Arc<AtomicUsize>,
    ) {
        self.tick += 1;
        let tick = self.tick;
        if !self.brokers.contains_key(&key) {
            if self.brokers.len() >= MAX_BROKERS {
                self.evict_map(&key);
            }
            self.brokers.insert(key, Names::new(total.clone(), tick));
        }
        let known = self
            .brokers
            .get(&key)
            .is_some_and(|n| n.map.contains_key(&id));
        // Room in the pipeline for a new ID: the endpoint maps read least
        // recently go first (a map that floods IDs nobody fetches is
        // the first evicted, not the cluster's).
        while !known && total.load(Ordering::Relaxed) >= MAX_TOPIC_IDS_TOTAL && self.evict_map(&key)
        {
        }
        let Some(names) = self.brokers.get_mut(&key) else {
            return;
        };
        let (put, evicted) = names.put(id, name, tick);
        for (old_id, old_name) in evicted {
            self.index_remove(old_id, &old_name, key);
        }
        match put {
            Put::New => self.index_add(id, name, key),
            Put::Renamed(old) => {
                self.index_remove(id, &old, key);
                self.index_add(id, name, key);
            }
            Put::Same | Put::Refused => {}
        }
    }

    /// B's own map; else the name every endpoint map that knows the ID
    /// gives it (any disagreement names nothing). The maps that gave it
    /// count as read.
    fn name_for(&mut self, key: Option<Endpoint>, id: &[u8; 16]) -> Option<String> {
        self.tick += 1;
        let tick = self.tick;
        if let Some(name) = self.brokers.get_mut(&key).and_then(|n| n.get(id, tick)) {
            return Some(name);
        }
        let [(name, holders)] = self.index.get(id)?.as_slice() else {
            return None;
        };
        let (name, holders) = (name.clone(), holders.clone());
        for h in holders {
            if let Some(n) = self.brokers.get_mut(&h) {
                n.get(id, tick);
            }
        }
        Some(name)
    }
}

/// Topic ID -> name, learned from Metadata responses. Topic IDs are
/// cluster-wide UUIDs, but a Metadata response is only as trustworthy as
/// the peer that sent it: Kafka is detected by port, so any process can
/// run a "broker" on 9092 and answer a Metadata request with a real
/// topic's ID under a name of its choosing (audit M3).
///
/// Names are kept per broker endpoint (the server endpoint of the
/// connection that read them). A Fetch to broker B is named from B's own
/// map; else by the name every endpoint map that knows the ID agrees on
/// (a client reads Metadata from a bootstrap broker, then fetches from
/// the partition leaders it lists). Maps that name the same ID
/// differently name it in none (hex): a forged Metadata response can
/// neither rename nor evict anything in another endpoint's own map, nor
/// rename, for a Fetch to any other broker, a topic another endpoint
/// named; it can turn that name into hex. It names an ID on its own only
/// where no other endpoint named it, so only an ID it knows: topic IDs
/// are 128-bit UUIDs, which a client authorised on the cluster reads
/// from Metadata v10+, and anyone who sees the cluster's traffic reads
/// on the wire.
///
/// Bounded and aged, each eviction or refusal counted
/// ([`super::count_state_drop`]): [`MAX_BROKERS`] endpoint maps (past
/// it the map read least recently is dropped), [`MAX_TOPIC_IDS`] per map
/// (past it the map's least recently used eighth), [`MAX_TOPIC_IDS_TOTAL`]
/// in all (past it whole maps, least recently read first, other than
/// the one learning). The maps are captured-derived: one set per capture
/// pipeline, shared by that pipeline's parsers and dropped with it
/// (ADR-014, "Narrowing"), never process-global.
#[derive(Clone)]
pub struct KafkaTopics {
    shared: Arc<Mutex<Shared>>,
    /// IDs held in every map of the pipeline, broker or local.
    total: Arc<AtomicUsize>,
    scope: Scope,
}

impl Default for KafkaTopics {
    fn default() -> Self {
        Self {
            shared: Default::default(),
            total: Default::default(),
            scope: Scope::Broker(None),
        }
    }
}

impl KafkaTopics {
    /// The handle a parser of a connection to `server` uses: that broker
    /// endpoint's map, and what all endpoint maps agree on.
    pub(crate) fn for_broker(&self, server: Option<Endpoint>) -> Self {
        Self {
            scope: Scope::Broker(server),
            ..self.clone()
        }
    }

    /// A connection-local map: never read or written by another
    /// connection.
    fn local(&self) -> Self {
        Self {
            scope: Scope::Local(Arc::new(Mutex::new(Names::new(self.total.clone(), 0)))),
            ..self.clone()
        }
    }

    fn remember(&self, id: [u8; 16], name: &str) {
        if id == [0; 16] || name.is_empty() {
            return;
        }
        match &self.scope {
            Scope::Broker(key) => {
                if let Ok(mut shared) = self.shared.lock() {
                    shared.remember(*key, id, name, &self.total);
                }
            }
            Scope::Local(names) => {
                if let Ok(mut names) = names.lock() {
                    names.put(id, name, 0);
                }
            }
        }
    }

    /// Name for a topic ID, or its hex form if no Metadata response this
    /// handle may read named it (or the endpoint maps disagree).
    fn name_for(&self, id: &[u8; 16]) -> String {
        #[cfg(test)]
        tests::LOOKUPS.with(|n| n.set(n.get() + 1));
        let name = match &self.scope {
            Scope::Broker(key) => self
                .shared
                .lock()
                .ok()
                .and_then(|mut s| s.name_for(*key, id)),
            Scope::Local(names) => names
                .lock()
                .ok()
                .and_then(|n| n.map.get(id).map(|e| e.0.clone())),
        };
        name.unwrap_or_else(|| hex_id(id))
    }
}

fn hex_id(id: &[u8; 16]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

// ── Wire Reader ──────────────────────────────────────────────────────────

/// Bounds-checked reader over a (possibly truncated) Kafka message body.
/// Every read returns `None` when the data runs out.
struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
    flexible: bool,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8], flexible: bool) -> Self {
        Self {
            data,
            pos: 0,
            flexible,
        }
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }

    fn skip(&mut self, n: usize) -> Option<()> {
        self.take(n).map(|_| ())
    }

    fn i8(&mut self) -> Option<i8> {
        self.take(1).map(|b| b[0] as i8)
    }

    fn i16(&mut self) -> Option<i16> {
        self.take(2).map(|b| i16::from_be_bytes([b[0], b[1]]))
    }

    fn i32(&mut self) -> Option<i32> {
        self.take(4)
            .map(|b| i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn uuid(&mut self) -> Option<[u8; 16]> {
        self.take(16).map(|b| b.try_into().unwrap())
    }

    fn uvarint(&mut self) -> Option<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let b = self.take(1)?[0];
            v |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Some(v);
            }
        }
        None
    }

    /// Zig-zag signed varint (record fields).
    fn varint(&mut self) -> Option<i64> {
        let v = self.uvarint()?;
        Some(((v >> 1) as i64) ^ -((v & 1) as i64))
    }

    /// Length of a nullable string / bytes / array field: `None` = out of
    /// data, `Some(None)` = null.
    fn len(&mut self, classic: fn(&mut Self) -> Option<i64>) -> Option<Option<usize>> {
        let n = if self.flexible {
            (self.uvarint()? as i64).wrapping_sub(1)
        } else {
            classic(self)?
        };
        Some(if n < 0 { None } else { Some(n as usize) })
    }

    fn string_len(&mut self) -> Option<Option<usize>> {
        self.len(|r| r.i16().map(i64::from))
    }

    fn bytes_len(&mut self) -> Option<Option<usize>> {
        self.len(|r| r.i32().map(i64::from))
    }

    fn array_len(&mut self) -> Option<Option<usize>> {
        self.len(|r| r.i32().map(i64::from))
    }

    /// Nullable string (compact in flexible versions); null reads as "".
    fn string(&mut self) -> Option<String> {
        match self.string_len()? {
            Some(n) => Some(String::from_utf8_lossy(self.take(n)?).into_owned()),
            None => Some(String::new()),
        }
    }

    fn skip_string(&mut self) -> Option<()> {
        match self.string_len()? {
            Some(n) => self.skip(n),
            None => Some(()),
        }
    }

    /// Skip a tagged-field section (flexible versions only).
    fn tagged_fields(&mut self) -> Option<()> {
        if !self.flexible {
            return Some(());
        }
        for _ in 0..self.uvarint()? {
            self.uvarint()?;
            let size = self.uvarint()? as usize;
            self.skip(size)?;
        }
        Some(())
    }

    /// Skip an array of fixed-size elements.
    fn skip_array(&mut self, elem: usize) -> Option<()> {
        if let Some(n) = self.array_len()? {
            self.skip(n.checked_mul(elem)?)?;
        }
        Some(())
    }

    fn rest(&self) -> &'a [u8] {
        &self.data[self.pos.min(self.data.len())..]
    }
}

// ── Parsed Bodies ────────────────────────────────────────────────────────

/// What was decoded from one request or response body. Decoding stops at
/// the first field that runs past the captured data; fields found until then
/// are kept.
#[derive(Default)]
struct BodyInfo {
    /// The pipeline's topic ID map.
    ids: KafkaTopics,
    topics: Vec<String>,
    /// Topics whose partitions carried records (Fetch responses).
    topics_with_records: Vec<String>,
    /// The names in `topics` and `topics_with_records`: a body may name
    /// thousands of topics, so a list scan per name is quadratic.
    seen_topics: HashSet<String>,
    seen_with_records: HashSet<String>,
    error_code: i16,
    text: String,
    acks: Option<i16>,
    /// Topic IDs this body looked up, by name: one lookup per distinct
    /// ID, at most [`MAX_ID_LOOKUPS`] (audit review L-a).
    looked_up: HashMap<[u8; 16], String>,
}

impl BodyInfo {
    /// The name of topic `id`, looked up once per body.
    fn topic_name(&mut self, id: &[u8; 16]) -> String {
        if let Some(name) = self.looked_up.get(id) {
            return name.clone();
        }
        if self.looked_up.len() >= MAX_ID_LOOKUPS {
            return hex_id(id);
        }
        let name = self.ids.name_for(id);
        self.looked_up.insert(*id, name.clone());
        name
    }

    fn add_topic(&mut self, name: String) {
        if !name.is_empty() && self.seen_topics.insert(name.clone()) {
            self.topics.push(name);
        }
    }

    fn add_topic_with_records(&mut self, name: &str) {
        if self.seen_with_records.insert(name.to_string()) {
            self.topics_with_records.push(name.to_string());
        }
    }

    fn set_error(&mut self, code: i16) {
        if self.error_code == 0 {
            self.error_code = code;
        }
    }
}

fn read_topic(r: &mut Reader<'_>, by_id: bool, info: &mut BodyInfo) -> Option<String> {
    if by_id {
        r.uuid().map(|id| info.topic_name(&id))
    } else {
        r.string()
    }
}

/// Produce request: [transactional_id] acks timeout [topic [partition records]].
fn parse_produce_request(r: &mut Reader<'_>, version: i16, info: &mut BodyInfo) -> Option<()> {
    if version >= 3 {
        r.skip_string()?; // transactional_id
    }
    info.acks = Some(r.i16()?);
    r.i32()?; // timeout_ms
    for _ in 0..r.array_len()?.unwrap_or(0) {
        let topic = read_topic(r, version >= 13, info)?;
        info.add_topic(topic);
        for _ in 0..r.array_len()?.unwrap_or(0) {
            r.i32()?; // partition index
            if let Some(n) = r.bytes_len()? {
                let avail = n.min(r.rest().len());
                decode_records(&r.rest()[..avail], &mut info.text);
                r.skip(n)?;
            }
            r.tagged_fields()?;
        }
        r.tagged_fields()?;
    }
    Some(())
}

fn parse_produce_response(r: &mut Reader<'_>, version: i16, info: &mut BodyInfo) -> Option<()> {
    for _ in 0..r.array_len()?.unwrap_or(0) {
        let topic = read_topic(r, version >= 13, info)?;
        info.add_topic(topic);
        for _ in 0..r.array_len()?.unwrap_or(0) {
            r.i32()?; // partition index
            info.set_error(r.i16()?);
            r.skip(8)?; // base_offset
            if version >= 2 {
                r.skip(8)?; // log_append_time_ms
            }
            if version >= 5 {
                r.skip(8)?; // log_start_offset
            }
            if version >= 8 {
                for _ in 0..r.array_len()?.unwrap_or(0) {
                    r.i32()?; // batch_index
                    r.skip_string()?; // batch_index_error_message
                    r.tagged_fields()?;
                }
                r.skip_string()?; // error_message
            }
            r.tagged_fields()?;
        }
        r.tagged_fields()?;
    }
    Some(())
}

fn parse_metadata_request(r: &mut Reader<'_>, version: i16, info: &mut BodyInfo) -> Option<()> {
    for _ in 0..r.array_len()?.unwrap_or(0) {
        if version >= 10 {
            let id = r.uuid()?;
            let name = r.string()?;
            let name = if name.is_empty() && id != [0; 16] {
                info.topic_name(&id)
            } else {
                name
            };
            info.add_topic(name);
        } else {
            let name = r.string()?;
            info.add_topic(name);
        }
        r.tagged_fields()?;
    }
    Some(())
}

fn parse_metadata_response(r: &mut Reader<'_>, version: i16, info: &mut BodyInfo) -> Option<()> {
    if version >= 3 {
        r.i32()?; // throttle_time_ms
    }
    for _ in 0..r.array_len()?.unwrap_or(0) {
        r.i32()?; // node_id
        r.skip_string()?; // host
        r.i32()?; // port
        if version >= 1 {
            r.skip_string()?; // rack
        }
        r.tagged_fields()?;
    }
    if version >= 2 {
        r.skip_string()?; // cluster_id
    }
    if version >= 1 {
        r.i32()?; // controller_id
    }
    for _ in 0..r.array_len()?.unwrap_or(0) {
        info.set_error(r.i16()?);
        let name = r.string()?;
        if version >= 10 {
            info.ids.remember(r.uuid()?, &name);
        }
        if version >= 1 {
            r.i8()?; // is_internal
        }
        for _ in 0..r.array_len()?.unwrap_or(0) {
            info.set_error(r.i16()?);
            r.skip(8)?; // partition_index, leader_id
            if version >= 7 {
                r.skip(4)?; // leader_epoch
            }
            r.skip_array(4)?; // replica_nodes
            r.skip_array(4)?; // isr_nodes
            if version >= 5 {
                r.skip_array(4)?; // offline_replicas
            }
            r.tagged_fields()?;
        }
        if version >= 8 {
            r.i32()?; // topic_authorized_operations
        }
        r.tagged_fields()?;
    }
    Some(())
}

fn parse_fetch_request(r: &mut Reader<'_>, version: i16, info: &mut BodyInfo) -> Option<()> {
    if version <= 14 {
        r.i32()?; // replica_id (a tagged field from v15)
    }
    r.skip(8)?; // max_wait_ms, min_bytes
    if version >= 3 {
        r.i32()?; // max_bytes
    }
    if version >= 4 {
        r.i8()?; // isolation_level
    }
    if version >= 7 {
        r.skip(8)?; // session_id, session_epoch
    }
    for _ in 0..r.array_len()?.unwrap_or(0) {
        let topic = read_topic(r, version >= 13, info)?;
        info.add_topic(topic);
        for _ in 0..r.array_len()?.unwrap_or(0) {
            r.i32()?; // partition
            if version >= 9 {
                r.i32()?; // current_leader_epoch
            }
            r.skip(8)?; // fetch_offset
            if version >= 12 {
                r.i32()?; // last_fetched_epoch
            }
            if version >= 5 {
                r.skip(8)?; // log_start_offset
            }
            r.i32()?; // partition_max_bytes
            r.tagged_fields()?;
        }
        r.tagged_fields()?;
    }
    Some(())
}

fn parse_fetch_response(r: &mut Reader<'_>, version: i16, info: &mut BodyInfo) -> Option<()> {
    if version >= 1 {
        r.i32()?; // throttle_time_ms
    }
    if version >= 7 {
        info.set_error(r.i16()?);
        r.i32()?; // session_id
    }
    for _ in 0..r.array_len()?.unwrap_or(0) {
        let topic = read_topic(r, version >= 13, info)?;
        info.add_topic(topic.clone());
        for _ in 0..r.array_len()?.unwrap_or(0) {
            r.i32()?; // partition_index
            info.set_error(r.i16()?);
            r.skip(8)?; // high_watermark
            if version >= 4 {
                r.skip(8)?; // last_stable_offset
            }
            if version >= 5 {
                r.skip(8)?; // log_start_offset
            }
            if version >= 4 {
                for _ in 0..r.array_len()?.unwrap_or(0) {
                    r.skip(16)?; // producer_id, first_offset
                    r.tagged_fields()?;
                }
            }
            if version >= 11 {
                r.i32()?; // preferred_read_replica
            }
            if let Some(n) = r.bytes_len()? {
                if n > 0 {
                    info.add_topic_with_records(&topic);
                }
                let avail = n.min(r.rest().len());
                decode_records(&r.rest()[..avail], &mut info.text);
                r.skip(n)?;
            }
            r.tagged_fields()?;
        }
        r.tagged_fields()?;
    }
    Some(())
}

/// Responses whose body starts with `[throttle_time_ms] error_code`.
fn leading_error_code(api_key: i16, version: i16, r: &mut Reader<'_>) -> Option<i16> {
    let throttle_first = match api_key {
        18 | 17 | 36 => false, // ApiVersions, SaslHandshake, SaslAuthenticate
        10 if version <= 3 => version >= 1,
        12..=14 => version >= 1, // Heartbeat, LeaveGroup, SyncGroup
        11 => version >= 2,      // JoinGroup
        22 => true,              // InitProducerId
        _ => return None,
    };
    if throttle_first {
        r.i32()?;
    }
    r.i16()
}

/// Kafka record batches (magic 2) or legacy message sets (magic 0/1): append
/// each record's key and value (lossy UTF-8) to `out`, up to
/// `MAX_RECORD_TEXT`. Compressed batches are skipped. Stops at the end of
/// the captured data; a batch cut short yields its complete records.
fn decode_records(mut data: &[u8], out: &mut String) {
    while data.len() >= 17 && out.len() < MAX_RECORD_TEXT {
        let len = i32::from_be_bytes([data[8], data[9], data[10], data[11]]);
        if len <= 0 {
            return;
        }
        let end = (12 + len as usize).min(data.len());
        let magic = data[16];
        let batch = &data[..end];
        if magic == 2 {
            decode_batch_v2(batch, out);
        } else {
            decode_message_v0(batch, magic, out);
        }
        data = &data[end..];
    }
}

fn push_text(out: &mut String, bytes: &[u8]) {
    if bytes.is_empty() || out.len() >= MAX_RECORD_TEXT {
        return;
    }
    if !out.is_empty() {
        out.push('\n');
    }
    let text = String::from_utf8_lossy(bytes);
    out.push_str(super::truncate_utf8(&text, MAX_RECORD_TEXT - out.len()));
}

/// RecordBatch: 61-byte header, then `records_count` varint-framed records.
fn decode_batch_v2(batch: &[u8], out: &mut String) {
    if batch.len() < 61 {
        return;
    }
    let attributes = i16::from_be_bytes([batch[21], batch[22]]);
    if attributes & 0x7 != 0 {
        return; // compressed
    }
    let count = i32::from_be_bytes([batch[57], batch[58], batch[59], batch[60]]);
    let mut r = Reader::new(&batch[61..], false);
    for _ in 0..count.max(0) {
        let Some(len) = r.varint() else { return };
        let Some(rec) = r.take(len.max(0) as usize) else {
            return;
        };
        let mut rr = Reader::new(rec, false);
        let parsed = (|| {
            rr.i8()?; // attributes
            rr.varint()?; // timestamp delta
            rr.varint()?; // offset delta
            let klen = rr.varint()?;
            let key = if klen > 0 {
                rr.take(klen as usize)?
            } else {
                &[][..]
            };
            let vlen = rr.varint()?;
            let value = if vlen > 0 {
                rr.take(vlen as usize)?
            } else {
                &[][..]
            };
            Some((key, value))
        })();
        if let Some((key, value)) = parsed {
            push_text(out, key);
            push_text(out, value);
        }
    }
}

/// Legacy message (magic 0/1): offset, size, crc, magic, attributes,
/// [timestamp], key, value.
fn decode_message_v0(msg: &[u8], magic: u8, out: &mut String) {
    let mut r = Reader::new(msg, false);
    let parsed = (|| {
        r.skip(12 + 4 + 1)?; // offset, size, crc, magic
        let attributes = r.i8()?;
        if attributes & 0x7 != 0 {
            return None;
        }
        if magic == 1 {
            r.skip(8)?;
        }
        let key = match r.bytes_len()? {
            Some(n) => r.take(n)?,
            None => &[][..],
        };
        let value = match r.bytes_len()? {
            Some(n) => r.take(n.min(r.rest().len()))?,
            None => &[][..],
        };
        Some((key, value))
    })();
    if let Some((key, value)) = parsed {
        push_text(out, key);
        push_text(out, value);
    }
}

// ── Parser State ─────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq)]
enum State {
    /// Waiting for data.
    Idle,
    /// Accumulating bytes for a message.
    Buffering,
}

/// A request waiting for its response.
struct PendingRequest {
    correlation_id: i32,
    api_key: i16,
    api_version: i16,
    client_id: Option<String>,
    info: BodyInfo,
    timestamp_ns: u64,
    size: u64,
}

/// One direction of the stream.
#[derive(Default)]
struct Side {
    buf: StreamBuffer,
    /// Bytes of the current frame still to drop: it was decoded from a
    /// prefix (too large to buffer, or cut by a capture gap).
    discard: usize,
}

impl Side {
    /// Drop what is left of a frame decoded early; returns unconsumed data.
    fn strip<'d>(&mut self, data: &'d [u8]) -> &'d [u8] {
        let n = self.discard.min(data.len());
        self.discard -= n;
        &data[n..]
    }
}

/// Kafka binary protocol parser.
pub struct KafkaParser {
    state: State,
    client: Side,
    server: Side,
    /// Pending requests, matched to responses by correlation ID.
    pending_requests: VecDeque<PendingRequest>,
    topics: KafkaTopics,
    /// Frames or their pairing are no longer known for certain: the
    /// connection was joined mid-stream (a frame boundary found from there
    /// may lie inside a record), a correlation ID was reused while pending
    /// (a response could answer either request), or SaslHandshake v0 was
    /// sent (raw SASL tokens follow, without Kafka headers). For the rest
    /// of the connection messages keep a known API name and the sizes
    /// only ([`Self::scrub`]), and Metadata responses name no topic ID.
    unsynced: bool,
    /// The last call was [`ProtocolParser::skip`], which accounted for the
    /// gap itself. The connection manager follows every skip with
    /// [`ProtocolParser::joined_late`], which this flag lets through once.
    skip_accounted: bool,
    /// A TLS key whose start is unproven
    /// ([`ProtocolParser::tls_unproven_start`]): Metadata responses read on
    /// it name topic IDs in this connection-local map only.
    tls_local: Option<KafkaTopics>,
}

/// Frame complete in the buffer, or a prefix of it.
struct Frame<'a> {
    body: &'a [u8],
    /// Size on the wire, including the 4-byte length.
    total_len: usize,
}

impl KafkaParser {
    /// A parser with its own topic ID map (tests, standalone use).
    pub fn new() -> Self {
        Self::with_topics(KafkaTopics::default())
    }

    /// A parser resolving topic IDs through `topics`, its broker's maps
    /// ([`KafkaTopics::for_broker`]).
    pub fn with_topics(topics: KafkaTopics) -> Self {
        Self {
            state: State::Idle,
            client: Side::default(),
            server: Side::default(),
            pending_requests: VecDeque::new(),
            topics,
            unsynced: false,
            skip_accounted: false,
            tls_local: None,
        }
    }

    /// The topic ID maps a body decoded now reads and writes: its broker
    /// endpoint's ([`KafkaTopics::for_broker`]), a throwaway once frames
    /// are unproven, or on a TLS key whose start is unproven a
    /// connection-local one (a forged Metadata response must not name
    /// topics on other connections; a TLS key has no broker endpoint).
    fn ids(&self) -> KafkaTopics {
        if self.unsynced {
            KafkaTopics::default()
        } else if let Some(local) = &self.tls_local {
            local.clone()
        } else {
            self.topics.clone()
        }
    }

    /// A message read while unsynced: the frame may be bytes of a record,
    /// so nothing cut from it is exported but a name from the closed set
    /// of API keys ([`api_key_name`]; an unknown key is `Unknown`, without
    /// its number) and the sizes: no text, header (`api_version`
    /// included), status or latency.
    fn scrub(&self, msg: &mut L7Message) {
        if !self.unsynced {
            return;
        }
        for f in [&mut msg.path, &mut msg.request_text, &mut msg.payload_text] {
            if let Some(mut s) = f.take() {
                zeroize::Zeroize::zeroize(&mut s);
            }
        }
        for (k, v) in msg.headers.iter_mut() {
            zeroize::Zeroize::zeroize(k);
            zeroize::Zeroize::zeroize(v);
        }
        msg.headers.clear();
        if msg
            .method
            .as_deref()
            .is_some_and(|m| m.starts_with("Unknown("))
        {
            msg.method = Some("Unknown".into());
        }
        msg.status = None;
        msg.latency_ns = None;
    }

    fn side(&mut self, direction: Direction) -> &mut Side {
        match direction {
            Direction::Egress => &mut self.client,
            Direction::Ingress => &mut self.server,
        }
    }

    /// Decode every complete frame in `direction`'s buffer (and a large
    /// frame's prefix once `FRAME_PREFIX_CAP` bytes of it are in).
    fn drain(&mut self, direction: Direction, timestamp_ns: u64) -> ParseResult {
        // Taken out so frames can be decoded in place while `self` is updated.
        let mut buf = std::mem::take(&mut self.side(direction).buf);
        let result = self.drain_buf(&mut buf, direction, timestamp_ns);
        self.side(direction).buf = buf;
        result
    }

    fn drain_buf(
        &mut self,
        buf: &mut StreamBuffer,
        direction: Direction,
        timestamp_ns: u64,
    ) -> ParseResult {
        let mut messages = Vec::new();
        loop {
            let data = buf.data();
            if data.len() < 4 {
                self.state = if data.is_empty() {
                    State::Idle
                } else {
                    State::Buffering
                };
                break;
            }
            let size = i32::from_be_bytes([data[0], data[1], data[2], data[3]]);
            if size <= 0 || size > MAX_MESSAGE_SIZE {
                return ParseResult::Error("Kafka: invalid message size".into());
            }
            let total_len = 4 + size as usize;
            let have = data.len();
            if have < total_len && have < FRAME_PREFIX_CAP {
                self.state = State::Buffering;
                break;
            }
            let take = have.min(total_len);
            self.frame(
                direction,
                &Frame {
                    body: &data[4..take],
                    total_len,
                },
                timestamp_ns,
                &mut messages,
            );
            buf.consume(take);
            self.side(direction).discard = total_len - take;
            self.state = State::Idle;
        }
        if messages.is_empty() {
            ParseResult::NeedMoreData
        } else {
            ParseResult::Messages(messages)
        }
    }

    fn frame(
        &mut self,
        direction: Direction,
        frame: &Frame<'_>,
        timestamp_ns: u64,
        out: &mut Vec<L7Message>,
    ) {
        match direction {
            Direction::Egress => self.request(frame, timestamp_ns, out),
            Direction::Ingress => self.response(frame, timestamp_ns, out),
        }
    }

    fn request(&mut self, frame: &Frame<'_>, timestamp_ns: u64, out: &mut Vec<L7Message>) {
        let b = frame.body;
        if b.len() < 8 {
            return;
        }
        let api_key = i16::from_be_bytes([b[0], b[1]]);
        let api_version = i16::from_be_bytes([b[2], b[3]]);
        let correlation_id = i32::from_be_bytes([b[4], b[5], b[6], b[7]]);
        let flexible = is_flexible(api_key, api_version);

        // Header: client_id is a classic nullable string even in header v2.
        let mut r = Reader::new(&b[8..], false);
        let client_id = r.string().filter(|s| !s.is_empty());
        let mut info = BodyInfo {
            ids: self.ids(),
            ..BodyInfo::default()
        };
        if client_id.is_some() || r.pos > 0 {
            r.flexible = flexible;
            if r.tagged_fields().is_some() {
                let _ = match api_key {
                    0 => parse_produce_request(&mut r, api_version, &mut info),
                    1 => parse_fetch_request(&mut r, api_version, &mut info),
                    3 => parse_metadata_request(&mut r, api_version, &mut info),
                    _ => None,
                };
            }
        }

        let pending = PendingRequest {
            correlation_id,
            api_key,
            api_version,
            client_id,
            info,
            timestamp_ns,
            size: frame.total_len as u64,
        };
        // acks=0: the broker never answers.
        if api_key == 0 && pending.info.acks == Some(0) {
            let mut msg = build_message(pending, None, timestamp_ns);
            self.scrub(&mut msg);
            out.push(msg);
            return;
        }
        // SaslHandshake v0: the SASL tokens that follow are bare frames,
        // not Kafka requests (v1 wraps them in SaslAuthenticate).
        if api_key == 17 && api_version == 0 {
            self.unsynced = true;
        }
        // Responses are matched by correlation ID: one reused while still
        // pending could answer either request.
        if self
            .pending_requests
            .iter()
            .any(|p| p.correlation_id == correlation_id)
        {
            self.unsynced = true;
        }
        if self.pending_requests.len() >= MAX_PENDING_REQUESTS {
            self.pending_requests.pop_front();
        }
        self.pending_requests.push_back(pending);
    }

    fn response(&mut self, frame: &Frame<'_>, timestamp_ns: u64, out: &mut Vec<L7Message>) {
        let b = frame.body;
        if b.len() < 4 {
            return;
        }
        let correlation_id = i32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        let Some(pos) = self
            .pending_requests
            .iter()
            .position(|p| p.correlation_id == correlation_id)
        else {
            return; // no request seen (e.g. joined mid-connection)
        };
        let pending = self.pending_requests.remove(pos).unwrap();
        let (key, version) = (pending.api_key, pending.api_version);
        // ApiVersions responses always use header v0 (no tagged fields).
        let mut r = Reader::new(&b[4..], is_flexible(key, version) && key != 18);
        let mut info = BodyInfo {
            ids: self.ids(),
            ..BodyInfo::default()
        };
        let mut status = None;
        if r.tagged_fields().is_some() {
            let parsed = match key {
                0 => parse_produce_response(&mut r, version, &mut info),
                1 => parse_fetch_response(&mut r, version, &mut info),
                3 => parse_metadata_response(&mut r, version, &mut info),
                _ => leading_error_code(key, version, &mut r).map(|c| info.set_error(c)),
            };
            // A body cut short still reports an error seen before the cut.
            if parsed.is_some() || info.error_code != 0 || matches!(key, 0 | 1 | 3) {
                status = Some(info.error_code as u16 as u32);
            }
        }
        let mut msg = build_message(pending, Some(info), timestamp_ns);
        msg.status = status;
        msg.response_size_bytes = frame.total_len as u64;
        self.scrub(&mut msg);
        out.push(msg);
    }
}

/// The exported message for a request and (unless `acks=0`) its response.
fn build_message(req: PendingRequest, resp: Option<BodyInfo>, timestamp_ns: u64) -> L7Message {
    let mut msg = L7Message::new(Protocol::Kafka, Direction::Ingress, timestamp_ns);
    msg.method = Some(api_key_name(req.api_key));
    msg.latency_ns = resp
        .as_ref()
        .map(|_| timestamp_ns.saturating_sub(req.timestamp_ns));
    msg.request_size_bytes = req.size;
    msg.headers
        .push(("api_version".into(), req.api_version.to_string()));
    if let Some(cid) = req.client_id {
        msg.headers.push(("client_id".into(), cid));
    }
    // Topics: those that returned records (Fetch), else those named in the
    // request, else in the response.
    let topics = match &resp {
        Some(r) if !r.topics_with_records.is_empty() => &r.topics_with_records,
        Some(r) if req.info.topics.is_empty() => &r.topics,
        _ => &req.info.topics,
    };
    if !topics.is_empty() {
        let mut path = topics
            .iter()
            .take(MAX_PATH_TOPICS)
            .cloned()
            .collect::<Vec<_>>()
            .join(",");
        if topics.len() > MAX_PATH_TOPICS {
            path.push_str(",...");
        }
        msg.path = Some(path);
    }
    if !req.info.text.is_empty() {
        msg.request_text = Some(req.info.text);
    }
    if let Some(r) = resp
        && !r.text.is_empty()
    {
        msg.payload_text = Some(r.text);
    }
    msg
}

impl ProtocolParser for KafkaParser {
    fn feed(&mut self, data: &[u8], direction: Direction, timestamp_ns: u64) -> ParseResult {
        self.skip_accounted = false;
        let side = self.side(direction);
        let data = side.strip(data);
        if side.buf.extend(data).is_err() {
            return ParseResult::Error("Kafka buffer overflow".into());
        }
        self.drain(direction, timestamp_ns)
    }

    /// `n` bytes of `direction` were not captured. Inside a frame whose
    /// length is known, decode the part that was seen and drop the rest of
    /// the frame as it arrives; anything else loses frame sync.
    fn skip(&mut self, direction: Direction, n: usize, timestamp_ns: u64) -> Option<ParseResult> {
        let side = self.side(direction);
        if side.discard > 0 {
            if n <= side.discard {
                side.discard -= n;
                self.skip_accounted = true;
                return Some(ParseResult::NeedMoreData);
            }
            return None;
        }
        let data = side.buf.data();
        if data.len() < 4 {
            return None;
        }
        let size = i32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        if size <= 0 || size > MAX_MESSAGE_SIZE {
            return None;
        }
        let total_len = 4 + size as usize;
        let have = data.len();
        if have + n > total_len {
            return None;
        }
        let body = data[4..].to_vec();
        let mut messages = Vec::new();
        self.frame(
            direction,
            &Frame {
                body: &body,
                total_len,
            },
            timestamp_ns,
            &mut messages,
        );
        let side = self.side(direction);
        side.buf.clear();
        side.discard = total_len - have - n;
        self.state = State::Idle;
        self.skip_accounted = true;
        Some(if messages.is_empty() {
            ParseResult::NeedMoreData
        } else {
            ParseResult::Messages(messages)
        })
    }

    fn protocol(&self) -> Protocol {
        Protocol::Kafka
    }

    fn state_name(&self) -> &'static str {
        match self.state {
            State::Idle => "idle",
            State::Buffering => "buffering",
        }
    }

    /// The stream was not seen from its first byte (or bytes were lost
    /// that `skip` could not place): the first "size" read may lie inside
    /// a frame, so every frame found from there may be the inside of a
    /// record (a forged request or response). Unsynced for good. Not right
    /// after a `skip` that accounted for its gap (`skip_accounted`).
    fn joined_late(&mut self) {
        if std::mem::take(&mut self.skip_accounted) {
            return;
        }
        self.unsynced = true;
    }

    /// The key may start inside a record, or a record may have been lost
    /// (no trace on a TLS key), so a frame read on it can be a forged one.
    /// Pairing is by correlation ID and record text is masked as record
    /// bytes would be, so only the topic ID map is guarded: Metadata
    /// responses on the key name topics in a connection-local map
    /// ([`KafkaTopics::local`]) only, the one its Fetches read (USER-GUIDE
    /// §5.3, integrity limit).
    fn tls_unproven_start(&mut self) {
        if self.tls_local.is_none() {
            self.tls_local = Some(self.topics.local());
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    // ── Frame builders ───────────────────────────────────────────────────

    /// Flexible versions of the APIs used here (independent of the parser's
    /// table, so the tests also run against other implementations).
    fn flex(key: i16, version: i16) -> bool {
        match key {
            0 => version >= 9,
            1 => version >= 12,
            3 => version >= 9,
            12 => version >= 4,
            18 => version >= 3,
            _ => false,
        }
    }

    fn uvarint(mut v: u64, out: &mut Vec<u8>) {
        while v >= 0x80 {
            out.push((v as u8) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }

    fn varint(v: i64, out: &mut Vec<u8>) {
        uvarint(((v << 1) ^ (v >> 63)) as u64, out);
    }

    /// Body encoder: classic or compact (flexible) encodings.
    struct W {
        b: Vec<u8>,
        flex: bool,
    }

    impl W {
        fn new(flex: bool) -> Self {
            Self {
                b: Vec::new(),
                flex,
            }
        }
        fn i8(&mut self, v: i8) -> &mut Self {
            self.b.push(v as u8);
            self
        }
        fn i16(&mut self, v: i16) -> &mut Self {
            self.b.extend_from_slice(&v.to_be_bytes());
            self
        }
        fn i32(&mut self, v: i32) -> &mut Self {
            self.b.extend_from_slice(&v.to_be_bytes());
            self
        }
        fn i64(&mut self, v: i64) -> &mut Self {
            self.b.extend_from_slice(&v.to_be_bytes());
            self
        }
        fn len(&mut self, n: Option<usize>, classic16: bool) -> &mut Self {
            match (self.flex, n) {
                (true, Some(n)) => uvarint(n as u64 + 1, &mut self.b),
                (true, None) => uvarint(0, &mut self.b),
                (false, n) => {
                    let n = n.map(|n| n as i32).unwrap_or(-1);
                    if classic16 {
                        self.b.extend_from_slice(&(n as i16).to_be_bytes());
                    } else {
                        self.b.extend_from_slice(&n.to_be_bytes());
                    }
                }
            }
            self
        }
        fn str(&mut self, s: Option<&str>) -> &mut Self {
            self.len(s.map(str::len), true);
            if let Some(s) = s {
                self.b.extend_from_slice(s.as_bytes());
            }
            self
        }
        fn bytes(&mut self, s: &[u8]) -> &mut Self {
            self.len(Some(s.len()), false);
            self.b.extend_from_slice(s);
            self
        }
        fn arr(&mut self, n: usize) -> &mut Self {
            self.len(Some(n), false)
        }
        fn tags(&mut self) -> &mut Self {
            if self.flex {
                self.b.push(0);
            }
            self
        }
    }

    fn frame(body: &[u8]) -> Vec<u8> {
        let mut f = (body.len() as i32).to_be_bytes().to_vec();
        f.extend_from_slice(body);
        f
    }

    fn request(key: i16, version: i16, cid: i32, client: Option<&str>, body: &[u8]) -> Vec<u8> {
        let flex = flex(key, version);
        let mut w = W::new(false);
        w.i16(key).i16(version).i32(cid).str(client);
        if flex {
            w.b.push(0); // header tagged fields
        }
        w.b.extend_from_slice(body);
        frame(&w.b)
    }

    fn response(key: i16, version: i16, cid: i32, body: &[u8]) -> Vec<u8> {
        let mut b = cid.to_be_bytes().to_vec();
        if flex(key, version) && key != 18 {
            b.push(0);
        }
        b.extend_from_slice(body);
        frame(&b)
    }

    /// Uncompressed RecordBatch (magic 2) of (key, value) records.
    fn record_batch(records: &[(&str, &str)]) -> Vec<u8> {
        let mut recs = Vec::new();
        for (i, (k, v)) in records.iter().enumerate() {
            let mut r = vec![0u8]; // attributes
            varint(0, &mut r); // timestamp delta
            varint(i as i64, &mut r); // offset delta
            varint(k.len() as i64, &mut r);
            r.extend_from_slice(k.as_bytes());
            varint(v.len() as i64, &mut r);
            r.extend_from_slice(v.as_bytes());
            varint(0, &mut r); // headers
            varint(r.len() as i64, &mut recs);
            recs.extend_from_slice(&r);
        }
        let mut b = Vec::new();
        b.extend_from_slice(&0i64.to_be_bytes()); // base offset
        b.extend_from_slice(&((49 + recs.len()) as i32).to_be_bytes()); // batch length
        b.extend_from_slice(&0i32.to_be_bytes()); // leader epoch
        b.push(2); // magic
        b.extend_from_slice(&0u32.to_be_bytes()); // crc
        b.extend_from_slice(&0i16.to_be_bytes()); // attributes
        b.extend_from_slice(&((records.len() as i32) - 1).to_be_bytes());
        b.extend_from_slice(&0i64.to_be_bytes()); // base timestamp
        b.extend_from_slice(&0i64.to_be_bytes()); // max timestamp
        b.extend_from_slice(&(-1i64).to_be_bytes()); // producer id
        b.extend_from_slice(&(-1i16).to_be_bytes()); // producer epoch
        b.extend_from_slice(&(-1i32).to_be_bytes()); // base sequence
        b.extend_from_slice(&(records.len() as i32).to_be_bytes());
        b.extend_from_slice(&recs);
        b
    }

    /// Produce request body (v3+ shape: transactional_id first).
    fn produce_body(version: i16, topics: &[(&str, Vec<u8>)], acks: i16) -> Vec<u8> {
        let mut w = W::new(flex(0, version));
        if version >= 3 {
            w.str(None);
        }
        w.i16(acks).i32(30000).arr(topics.len());
        for (t, records) in topics {
            w.str(Some(t)).arr(1).i32(0).bytes(records).tags().tags();
        }
        w.tags();
        w.b
    }

    fn produce_response_body(version: i16, topic: &str, error: i16) -> Vec<u8> {
        let mut w = W::new(flex(0, version));
        w.arr(1).str(Some(topic)).arr(1).i32(0).i16(error).i64(5);
        if version >= 2 {
            w.i64(-1);
        }
        if version >= 5 {
            w.i64(0);
        }
        if version >= 8 {
            w.arr(0).str(None);
        }
        w.tags().tags().i32(0).tags();
        w.b
    }

    fn one(r: ParseResult) -> L7Message {
        match r {
            ParseResult::Messages(mut m) if m.len() == 1 => m.pop().unwrap(),
            other => panic!("expected one message, got {other:?}"),
        }
    }

    /// The exchange's message, exported on the response.
    fn feed_exchange(p: &mut KafkaParser, req: &[u8], resp: &[u8]) -> L7Message {
        p.feed(req, Direction::Egress, 1000);
        one(p.feed(resp, Direction::Ingress, 3000))
    }

    // ── Tests ────────────────────────────────────────────────────────────

    #[test]
    fn exchange_is_one_message_with_latency_and_client_id() {
        let mut p = KafkaParser::new();
        let req = request(18, 0, 1, Some("test-client"), &[]);
        let resp = response(18, 0, 1, &[0, 0, 0, 0, 0, 0]);
        let r = p.feed(&req, Direction::Egress, 1000);
        assert!(
            matches!(r, ParseResult::NeedMoreData),
            "request alone must not be exported: {r:?}"
        );
        let m = one(p.feed(&resp, Direction::Ingress, 3000));
        assert_eq!(m.method.as_deref(), Some("ApiVersions"));
        assert_eq!(m.latency_ns, Some(2000));
        assert_eq!(m.status, Some(0));
        assert!(
            m.headers
                .contains(&("client_id".to_string(), "test-client".to_string()))
        );
        assert!(m.payload_text.is_none(), "client id is not body text");
    }

    #[test]
    fn produce_v3_skips_transactional_id_for_topic() {
        let mut p = KafkaParser::new();
        let batch = record_batch(&[("k1", "hello")]);
        let req = request(
            0,
            7,
            9,
            Some("p"),
            &produce_body(7, &[("orders", batch)], 1),
        );
        let resp = response(0, 7, 9, &produce_response_body(7, "orders", 0));
        let m = feed_exchange(&mut p, &req, &resp);
        assert_eq!(m.method.as_deref(), Some("Produce"));
        assert_eq!(m.path.as_deref(), Some("orders"));
        assert_eq!(m.status, Some(0));
    }

    #[test]
    fn produce_flexible_v10_topics_records_and_error() {
        let mut p = KafkaParser::new();
        let topics = [
            (
                "user.events",
                record_batch(&[("k-tok_1_", r#"{"email":"a@example.com"}"#)]),
            ),
            ("audit-log_v2", record_batch(&[("k2", "v2"), ("k3", "v3")])),
        ];
        let req = request(0, 10, 77, Some("rdkafka"), &produce_body(10, &topics, -1));
        let resp = response(0, 10, 77, &produce_response_body(10, "user.events", 10));
        let m = feed_exchange(&mut p, &req, &resp);
        assert_eq!(m.method.as_deref(), Some("Produce"));
        assert_eq!(m.path.as_deref(), Some("user.events,audit-log_v2"));
        assert_eq!(m.status, Some(10), "MESSAGE_TOO_LARGE");
        let text = m.request_text.unwrap();
        for part in ["k-tok_1_", "a@example.com", "k2", "v2", "v3"] {
            assert!(text.contains(part), "{part} missing from {text:?}");
        }
    }

    #[test]
    fn produce_acks_zero_is_exported_without_response() {
        let mut p = KafkaParser::new();
        let req = request(
            0,
            9,
            3,
            None,
            &produce_body(9, &[("t", record_batch(&[("k", "v")]))], 0),
        );
        let m = one(p.feed(&req, Direction::Egress, 1000));
        assert_eq!(m.path.as_deref(), Some("t"));
        assert!(m.latency_ns.is_none());
    }

    #[test]
    fn metadata_v12_topic_and_unknown_topic_error() {
        let mut p = KafkaParser::new();
        let mut w = W::new(true);
        w.arr(1).b.extend_from_slice(&[0; 16]); // topic_id: none, lookup by name
        w.str(Some("missing.tok_5_")).tags();
        w.i8(1).i8(0).tags(); // allow_auto_topic_creation, include_topic_auth_ops
        let req = request(3, 12, 40, Some("c"), &w.b);

        let mut w = W::new(true);
        w.i32(0); // throttle
        w.arr(1)
            .i32(1)
            .str(Some("10.0.0.1"))
            .i32(9092)
            .str(None)
            .tags();
        w.str(Some("cluster")).i32(1);
        w.arr(1).i16(3).str(Some("missing.tok_5_"));
        w.b.extend_from_slice(&[0; 16]);
        w.i8(0).arr(0).i32(0).tags();
        w.tags();
        let resp = response(3, 12, 40, &w.b);
        let m = feed_exchange(&mut p, &req, &resp);
        assert_eq!(m.method.as_deref(), Some("Metadata"));
        assert_eq!(m.path.as_deref(), Some("missing.tok_5_"));
        assert_eq!(m.status, Some(3), "UNKNOWN_TOPIC_OR_PARTITION");
    }

    fn fetch_v16_response(cid: i32, topic_id: [u8; 16], records: &[u8]) -> Vec<u8> {
        let mut w = W::new(true);
        w.i32(0).i16(0).i32(123); // throttle, error, session
        w.arr(1).b.extend_from_slice(&topic_id);
        w.arr(1).i32(0).i16(0).i64(10).i64(10).i64(0).arr(0).i32(-1);
        w.bytes(records).tags().tags();
        w.tags();
        response(1, 16, cid, &w.b)
    }

    fn fetch_v16_request(cid: i32) -> Vec<u8> {
        let mut w = W::new(true);
        w.i32(500).i32(1).i32(1 << 20).i8(0).i32(123).i32(4);
        w.arr(0).arr(0).str(Some("")).tags(); // topics, forgotten, rack
        request(1, 16, cid, Some("consumer"), &w.b)
    }

    /// A Metadata v12 exchange (request, response) whose response names
    /// topic `id` `topic`.
    pub(crate) fn metadata_v12_exchange(cid: i32, topic: &str, id: [u8; 16]) -> [Vec<u8>; 2] {
        let mut w = W::new(true);
        w.arr(0).i8(1).i8(0).tags();
        let req = request(3, 12, cid, Some("c"), &w.b);
        let mut w = W::new(true);
        w.i32(0).arr(0).str(None).i32(1);
        w.arr(1).i16(0).str(Some(topic));
        w.b.extend_from_slice(&id);
        w.i8(0).arr(0).i32(0).tags().tags();
        [req, response(3, 12, cid, &w.b)]
    }

    /// A Fetch v16 exchange (request, response) of one record of topic
    /// `id`.
    pub(crate) fn fetch_v16_exchange(
        cid: i32,
        id: [u8; 16],
        key: &str,
        value: &str,
    ) -> [Vec<u8>; 2] {
        let batch = record_batch(&[(key, value)]);
        [fetch_v16_request(cid), fetch_v16_response(cid, id, &batch)]
    }

    #[test]
    fn fetch_v16_resolves_topic_id_and_extracts_records() {
        let id = [7u8; 16];
        // Learn the name from a Metadata v12 response on another connection.
        let topics = KafkaTopics::default();
        let mut meta = KafkaParser::with_topics(topics.clone());
        let [req, resp] = metadata_v12_exchange(1, "payments.settled", id);
        feed_exchange(&mut meta, &req, &resp);

        // Another pipeline's parser never learned it (ADR-014, "Narrowing").
        let mut other = KafkaParser::new();
        let batch = record_batch(&[("k", "v")]);
        let m = feed_exchange(
            &mut other,
            &fetch_v16_request(4),
            &fetch_v16_response(4, id, &batch),
        );
        assert_eq!(m.path.as_deref(), Some("07".repeat(16).as_str()));

        let mut p = KafkaParser::with_topics(topics);
        let batch = record_batch(&[("k-tok_9_", r#"{"email":"z@example.com"}"#)]);
        let m = feed_exchange(
            &mut p,
            &fetch_v16_request(5),
            &fetch_v16_response(5, id, &batch),
        );
        assert_eq!(m.method.as_deref(), Some("Fetch"));
        assert_eq!(m.path.as_deref(), Some("payments.settled"));
        assert_eq!(m.status, Some(0));
        let text = m.payload_text.unwrap();
        assert!(text.contains("k-tok_9_") && text.contains("z@example.com"));
    }

    #[test]
    fn capture_gap_inside_large_response_keeps_sync() {
        let mut p = KafkaParser::new();
        let big = "x".repeat(20_000);
        let batch = record_batch(&[("k-first", "v-first"), ("k-big", big.as_str())]);
        let resp = fetch_v16_response(5, [1; 16], &batch);
        assert!(matches!(
            p.feed(&fetch_v16_request(5), Direction::Egress, 1000),
            ParseResult::NeedMoreData
        ));
        // 4 KB captured, the rest of the GSO packet lost.
        assert!(matches!(
            p.feed(&resp[..4096], Direction::Ingress, 2000),
            ParseResult::NeedMoreData
        ));
        let m = one(crate::protocol::skip_as_manager(
            &mut p,
            Direction::Ingress,
            resp.len() - 4096,
            2000,
        )
        .expect("gap inside a frame of known length is recoverable"));
        assert!(m.payload_text.unwrap().contains("v-first"));
        assert_eq!(m.response_size_bytes, resp.len() as u64);

        // The next exchange still parses.
        let req = request(18, 3, 6, Some("c"), &[0, 0, 0]);
        let m = feed_exchange(&mut p, &req, &response(18, 3, 6, &[0, 0, 0, 0, 0, 0, 0]));
        assert_eq!(m.method.as_deref(), Some("ApiVersions"));
    }

    #[test]
    fn frame_larger_than_buffer_is_decoded_from_prefix() {
        let mut p = KafkaParser::new();
        let big = "y".repeat(300 * 1024);
        let batch = record_batch(&[("k-a", "v-a"), ("k-b", big.as_str())]);
        let resp = fetch_v16_response(8, [2; 16], &batch);
        p.feed(&fetch_v16_request(8), Direction::Egress, 1000);
        let mut msgs = Vec::new();
        for chunk in resp.chunks(1448) {
            match p.feed(chunk, Direction::Ingress, 2000) {
                ParseResult::Messages(m) => msgs.extend(m),
                ParseResult::NeedMoreData => {}
                ParseResult::Error(e) => panic!("{e}"),
            }
        }
        assert_eq!(msgs.len(), 1);
        assert!(msgs[0].payload_text.as_deref().unwrap().contains("v-a"));
        let req = request(18, 3, 9, Some("c"), &[0, 0, 0]);
        let m = feed_exchange(&mut p, &req, &response(18, 3, 9, &[0, 0, 0, 0, 0, 0, 0]));
        assert_eq!(m.method.as_deref(), Some("ApiVersions"));
    }

    #[test]
    fn pipelined_requests_matched_by_correlation_id() {
        let mut p = KafkaParser::new();
        let mut reqs = request(18, 0, 1, Some("c1"), &[]);
        reqs.extend(request(12, 0, 2, Some("c1"), &[]));
        assert!(matches!(
            p.feed(&reqs, Direction::Egress, 1000),
            ParseResult::NeedMoreData
        ));
        // Out of order responses.
        let mut resps = response(12, 0, 2, &[0, 27]);
        resps.extend(response(18, 0, 1, &[0, 0, 0, 0, 0, 0]));
        match p.feed(&resps, Direction::Ingress, 2000) {
            ParseResult::Messages(m) => {
                assert_eq!(m[0].method.as_deref(), Some("Heartbeat"));
                assert_eq!(m[0].status, Some(27), "REBALANCE_IN_PROGRESS");
                assert_eq!(m[1].method.as_deref(), Some("ApiVersions"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn multi_packet_reassembly() {
        let mut p = KafkaParser::new();
        let req = request(18, 0, 1, Some("test"), &[]);
        let mid = req.len() / 2;
        assert!(matches!(
            p.feed(&req[..mid], Direction::Egress, 1000),
            ParseResult::NeedMoreData
        ));
        assert_eq!(p.state_name(), "buffering");
        p.feed(&req[mid..], Direction::Egress, 1000);
        let m = one(p.feed(&response(18, 0, 1, &[0, 0]), Direction::Ingress, 2000));
        assert_eq!(m.method.as_deref(), Some("ApiVersions"));
    }

    #[test]
    fn unknown_api_key_named() {
        let mut p = KafkaParser::new();
        let m = feed_exchange(
            &mut p,
            &request(99, 0, 1, None, &[]),
            &response(99, 0, 1, &[]),
        );
        assert_eq!(m.method.as_deref(), Some("Unknown(99)"));
        assert_eq!(m.status, None, "layout unknown: no status guessed");
    }

    #[test]
    fn invalid_size_is_an_error() {
        let mut p = KafkaParser::new();
        let r = p.feed(&[0xff, 0xff, 0xff, 0xff, 0], Direction::Egress, 1000);
        assert!(matches!(r, ParseResult::Error(_)));
    }

    #[test]
    fn test_parser_protocol() {
        let parser = KafkaParser::new();
        assert_eq!(ProtocolParser::protocol(&parser), Protocol::Kafka);
        assert_eq!(parser.state_name(), "idle");
    }

    // ── Sync and pairing ─────────────────────────────────────────────────

    fn msgs(r: ParseResult) -> Vec<L7Message> {
        match r {
            ParseResult::Messages(m) => m,
            _ => vec![],
        }
    }

    fn all_text(m: &L7Message) -> String {
        format!(
            "{:?} {:?} {:?} {:?}",
            m.path, m.request_text, m.payload_text, m.headers
        )
    }

    /// A record value that holds a whole forged Produce frame (topic and
    /// record naming a secret), and a fetched record holding a forged
    /// response to it: what a parser joining inside them reads.
    fn forged() -> (Vec<u8>, Vec<u8>) {
        let mut client = b"tail of a record value".to_vec();
        client.extend(request(
            0,
            7,
            41,
            Some("S3CRET-client"),
            &produce_body(7, &[("S3CRET.topic", record_batch(&[("k", "S3CRET")]))], 1),
        ));
        let mut server = vec![0, 0];
        server.extend(response(
            0,
            7,
            41,
            &produce_response_body(7, "S3CRET.topic", 0),
        ));
        (client, server)
    }

    #[test]
    fn joined_late_inside_a_record_exports_no_forged_frame() {
        let (client, server) = forged();
        // Joined exactly at the forged frame (the worst case), and before it.
        for at in [22, 0] {
            let mut p = KafkaParser::new();
            p.joined_late();
            let mut out = Vec::new();
            out.extend(msgs(p.feed(&client[at..], Direction::Egress, 1)));
            out.extend(msgs(p.feed(&server[2..], Direction::Ingress, 2)));
            for m in &out {
                assert!(!all_text(m).contains("S3CRET"), "{}", all_text(m));
                assert_eq!((m.status, m.latency_ns), (None, None));
            }
            if at == 22 {
                assert_eq!(out.len(), 1, "the exchange is still counted");
                assert_eq!(out[0].method.as_deref(), Some("Produce"));
            }
        }
    }

    fn manager_out(r: Option<crate::protocol::fsm::FsmResult>) -> Vec<L7Message> {
        use crate::protocol::fsm::FsmResult;
        match r {
            Some(FsmResult::Messages(v)) => v,
            Some(FsmResult::MessageComplete(v)) => vec![v],
            _ => vec![],
        }
    }

    /// The same through the manager (`mark_joined_late`).
    #[test]
    fn manager_join_mid_stream_exports_no_forged_frame() {
        use crate::protocol::fsm::ConnectionFsmManager;
        let (client, server) = forged();
        let m = ConnectionFsmManager::new(16);
        let (cl, sv) = ((1, 40000), (2, 9092));
        m.get_or_create_with_server(7, Protocol::Kafka, Some(sv));
        m.mark_joined_late(7);
        let mut out =
            manager_out(m.process_packet_from(7, cl, Direction::Egress, &client[22..], 1));
        out.extend(manager_out(m.process_packet_from(
            7,
            sv,
            Direction::Ingress,
            &server[2..],
            2,
        )));
        assert!(!out.is_empty());
        for msg in &out {
            assert!(!all_text(msg).contains("S3CRET"), "{}", all_text(msg));
        }
    }

    /// A gap inside a frame of known length, through the manager (which
    /// follows every skip with `joined_late`): accounted for, so the next
    /// exchange keeps its text.
    #[test]
    fn manager_gap_inside_a_known_frame_keeps_text() {
        use crate::protocol::fsm::ConnectionFsmManager;
        let m = ConnectionFsmManager::new(16);
        let (cl, sv) = ((1, 40000), (2, 9092));
        m.get_or_create_with_server(8, Protocol::Kafka, Some(sv));
        let big = "x".repeat(20_000);
        let resp = fetch_v16_response(5, [1; 16], &record_batch(&[("k", big.as_str())]));
        m.process_packet_from(8, cl, Direction::Egress, &fetch_v16_request(5), 1);
        m.process_packet_from(8, sv, Direction::Ingress, &resp[..4096], 2);
        m.skip_from(8, sv, Direction::Ingress, resp.len() - 4096, 3);
        let req = request(18, 3, 6, Some("c-after"), &[0, 0, 0]);
        m.process_packet_from(8, cl, Direction::Egress, &req, 4);
        let out = manager_out(m.process_packet_from(
            8,
            sv,
            Direction::Ingress,
            &response(18, 3, 6, &[0, 0, 0, 0, 0, 0, 0]),
            5,
        ));
        assert_eq!(out[0].status, Some(0));
        assert!(
            out[0]
                .headers
                .contains(&("client_id".into(), "c-after".into()))
        );
    }

    /// What `raise_packet_cap` (conn_cap.rs) is for: a packet holding the
    /// end of one Fetch response and the start of the next (pipelined
    /// fetches), cut at the default `max_packet_bytes`, 16384, inside the
    /// second. The cut runs past that frame's end, so the connection is
    /// unsynced for good: a later exchange keeps no client ID. Captured
    /// whole (the raised cap), it does.
    #[test]
    fn manager_packet_cut_across_frames_latches() {
        use crate::protocol::fsm::ConnectionFsmManager;
        let rec = |n: usize| record_batch(&[("k", "x".repeat(n).as_str())]);
        let mut packet = fetch_v16_response(5, [1; 16], &rec(12_000));
        packet.extend(fetch_v16_response(6, [1; 16], &rec(8_000)));
        packet.extend(response(18, 3, 7, &[0, 0, 0, 0, 0, 0, 0]));
        assert!(packet.len() > 16384);
        let client_id_after = |cut: Option<usize>| {
            let m = ConnectionFsmManager::new(16);
            let (cl, sv) = ((1, 40000), (2, 9092));
            m.get_or_create_with_server(8, Protocol::Kafka, Some(sv));
            let mut reqs = fetch_v16_request(5);
            reqs.extend(fetch_v16_request(6));
            reqs.extend(request(18, 3, 7, Some("c-pipelined"), &[0, 0, 0]));
            m.process_packet_from(8, cl, Direction::Egress, &reqs, 1);
            let seen = cut.unwrap_or(packet.len());
            m.process_packet_from(8, sv, Direction::Ingress, &packet[..seen], 2);
            if seen < packet.len() {
                m.skip_from(8, sv, Direction::Ingress, packet.len() - seen, 3);
            }
            let req = request(18, 3, 9, Some("c-after"), &[0, 0, 0]);
            m.process_packet_from(8, cl, Direction::Egress, &req, 4);
            let out = manager_out(m.process_packet_from(
                8,
                sv,
                Direction::Ingress,
                &response(18, 3, 9, &[0, 0, 0, 0, 0, 0, 0]),
                5,
            ));
            out.iter()
                .any(|x| x.headers.contains(&("client_id".into(), "c-after".into())))
        };
        assert!(client_id_after(None), "whole packet: in sync");
        assert!(!client_id_after(Some(16384)), "cut at 16384: unsynced");
    }

    /// acks=0 Produce gets no response; requests around it still pair by
    /// correlation ID, and a response arriving for none is ignored.
    #[test]
    fn acks_zero_produce_does_not_shift_pairing() {
        let mut p = KafkaParser::new();
        let mut reqs = request(18, 0, 1, Some("c"), &[]);
        reqs.extend(request(
            0,
            9,
            2,
            Some("c"),
            &produce_body(9, &[("fire.and.forget", record_batch(&[("k", "v")]))], 0),
        ));
        reqs.extend(request(12, 0, 3, Some("c"), &[]));
        let out = msgs(p.feed(&reqs, Direction::Egress, 1));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].path.as_deref(), Some("fire.and.forget"));
        let mut resps = response(18, 0, 1, &[0, 0, 0, 0, 0, 0]);
        resps.extend(response(12, 0, 3, &[0, 27]));
        let out = msgs(p.feed(&resps, Direction::Ingress, 2));
        let got: Vec<_> = out
            .iter()
            .map(|m| (m.method.as_deref(), m.status))
            .collect();
        assert_eq!(
            got,
            vec![
                (Some("ApiVersions"), Some(0)),
                (Some("Heartbeat"), Some(27))
            ]
        );
        assert!(!p.unsynced);
    }

    /// A correlation ID reused while still pending: a response could
    /// answer either request, so the connection is unsynced.
    #[test]
    fn reused_correlation_id_unsyncs() {
        let mut p = KafkaParser::new();
        let mut reqs = request(18, 0, 5, Some("c"), &[]);
        reqs.extend(request(12, 0, 5, Some("c"), &[]));
        p.feed(&reqs, Direction::Egress, 1);
        let out = msgs(p.feed(&response(12, 0, 5, &[0, 27]), Direction::Ingress, 2));
        assert_eq!(out[0].status, None);
        assert!(out[0].headers.is_empty(), "{:?}", out[0].headers);
    }

    /// Review finding 5: an unsynced frame may be bytes of a record, so its
    /// API key and version are too. Only a name from the closed set is
    /// exported (`Unknown`, without the number), no `api_version`; an
    /// acks=0 Produce (exported with no response) likewise.
    #[test]
    fn unsynced_exports_known_api_names_only() {
        let mut p = KafkaParser::new();
        p.joined_late();
        p.feed(&request(99, 7, 1, Some("c"), &[]), Direction::Egress, 1);
        let mut out = msgs(p.feed(&response(99, 7, 1, &[]), Direction::Ingress, 2));
        let produce = request(0, 7, 2, Some("c"), &produce_body(7, &[("t", vec![])], 0));
        out.extend(msgs(p.feed(&produce, Direction::Egress, 3)));
        let got: Vec<_> = out.iter().map(|m| m.method.as_deref()).collect();
        assert_eq!(got, vec![Some("Unknown"), Some("Produce")]);
        for m in &out {
            assert!(m.headers.is_empty() && m.path.is_none(), "{m:?}");
            assert_eq!((m.status, m.latency_ns), (None, None), "{m:?}");
        }
    }

    /// Review finding 6: topic names are kept once each, in order, with a
    /// set (a list scan per name made an 88 KB Metadata request take 1.9 s).
    #[test]
    fn topic_names_are_deduplicated_in_order() {
        let mut info = BodyInfo::default();
        for i in (0..20_000).chain(0..20_000) {
            info.add_topic(format!("t{i}"));
        }
        info.add_topic(String::new());
        assert_eq!(info.topics.len(), 20_000);
        assert_eq!(info.topics[0], "t0");
        assert_eq!(info.topics[19_999], "t19999");
        info.add_topic_with_records("a");
        info.add_topic_with_records("a");
        assert_eq!(info.topics_with_records, vec!["a".to_string()]);
    }

    /// SaslHandshake v0: raw SASL tokens follow as bare frames (PLAIN:
    /// `\0user\0password`). They are never read as requests with text.
    #[test]
    fn sasl_handshake_v0_unsyncs() {
        let mut w = W::new(false);
        w.str(Some("PLAIN"));
        let mut p = KafkaParser::new();
        p.feed(&request(17, 0, 1, Some("c"), &w.b), Direction::Egress, 1);
        p.feed(
            &response(17, 0, 1, &[0, 0, 0, 0, 0, 0]),
            Direction::Ingress,
            2,
        );
        let token = b"\0\0\0\x0b\0a\0S3CRETpwd";
        let mut out = msgs(p.feed(&frame(&token[4..]), Direction::Egress, 3));
        out.extend(msgs(p.feed(&frame(&[0, 0, 0, 0]), Direction::Ingress, 4)));
        for m in &out {
            assert!(!all_text(m).contains("S3CRET"), "{}", all_text(m));
        }
        assert!(p.unsynced);
    }

    /// A Metadata response read while unsynced names no topic ID for the
    /// pipeline (it may be forged).
    #[test]
    fn unsynced_metadata_names_no_topic_id() {
        let id = [9u8; 16];
        let topics = KafkaTopics::default();
        let mut p = KafkaParser::with_topics(topics.clone());
        p.joined_late();
        let [req, resp] = metadata_v12_exchange(1, "forged.name", id);
        p.feed(&req, Direction::Egress, 1);
        p.feed(&resp, Direction::Ingress, 2);
        assert_eq!(topics.name_for(&id), "09".repeat(16));
    }

    // ── The TLS ruling (USER-GUIDE §5.3) ─────────────────────────────────
    //
    // What a Kafka TLS key exports when its start is unproven
    // (`tls_unproven_start`) and a record is lost (a ring drop leaves no
    // trace on a TLS key): pairs hold (correlation IDs), topic IDs named
    // on the key stay on it, and a forged response attaches to the request
    // it names, the documented integrity limit.

    const TLS_CLIENT: (u32, u16) = (0, 1);
    const TLS_SERVER: (u32, u16) = (0, 2);

    fn tls_feed(
        m: &crate::protocol::fsm::ConnectionFsmManager,
        from_client: bool,
        d: &[u8],
    ) -> Vec<L7Message> {
        use crate::protocol::fsm::FsmResult;
        let (src, dir) = if from_client {
            (TLS_CLIENT, Direction::Egress)
        } else {
            (TLS_SERVER, Direction::Ingress)
        };
        match m.process_packet_from(1, src, dir, d, 1) {
            Some(FsmResult::Messages(v)) => v,
            Some(FsmResult::MessageComplete(v)) => vec![v],
            _ => vec![],
        }
    }

    fn tls_manager(topics: KafkaTopics) -> crate::protocol::fsm::ConnectionFsmManager {
        let m = crate::protocol::fsm::ConnectionFsmManager::with_topics(4, topics);
        m.get_or_create_with_server(1, Protocol::Kafka, Some(TLS_SERVER));
        m.start_tls(1);
        m
    }

    /// Pairing is by correlation ID: a lost response record moves no other
    /// pair (passes with or without a latch).
    #[test]
    fn tls_lost_response_record_shifts_no_pair() {
        let m = tls_manager(KafkaTopics::default());
        let mut reqs = request(18, 0, 1, Some("c"), &[]);
        reqs.extend(request(12, 0, 2, Some("c"), &[]));
        tls_feed(&m, true, &reqs);
        // The response to 1 is lost.
        let out = tls_feed(&m, false, &response(12, 0, 2, &[0, 27]));
        let got: Vec<_> = out
            .iter()
            .map(|m| (m.method.as_deref(), m.status))
            .collect();
        assert_eq!(got, vec![(Some("Heartbeat"), Some(27))]);
    }

    /// The key's server side starts inside a fetched record whose value is
    /// a forged response to the Fetch in flight. This pins the documented
    /// integrity limit: its "records" are exported under the real request,
    /// as record text, which the same rules protect as the record bytes
    /// they were (no value moves under a weaker rule).
    #[test]
    fn tls_forged_response_attaches_to_the_fetch_documented_limit() {
        let m = tls_manager(KafkaTopics::default());
        tls_feed(&m, true, &fetch_v16_request(7));
        let forged = fetch_v16_response(7, [3; 16], &record_batch(&[("k", "forged-value")]));
        let out = tls_feed(&m, false, &forged);
        assert_eq!(out.len(), 1, "{out:?}");
        assert_eq!(out[0].method.as_deref(), Some("Fetch"));
        assert!(
            out[0]
                .payload_text
                .as_deref()
                .is_some_and(|t| t.contains("forged-value")),
            "{out:?}"
        );
    }

    /// A forged Metadata response on such a key names no topic ID for the
    /// pipeline: the name stays in the connection's own map, the only one
    /// the key reads (it has no broker endpoint: audit M3), so a name
    /// another connection learned reads as hex on it.
    #[test]
    fn tls_forged_metadata_names_no_topic_id() {
        let (id, known) = ([5u8; 16], [6u8; 16]);
        let topics = KafkaTopics::default();
        topics.remember(known, "payments.settled");
        let m = tls_manager(topics.clone());
        let [req, resp] = metadata_v12_exchange(9, "forged.name", id);
        tls_feed(&m, true, &req);
        tls_feed(&m, false, &resp);
        assert_eq!(topics.name_for(&id), "05".repeat(16));
        assert_eq!(
            topics.for_broker(Some(TLS_SERVER)).name_for(&id),
            "05".repeat(16)
        );
        let hex_known = "06".repeat(16);
        for (cid, topic, name) in [(10, id, "forged.name"), (11, known, hex_known.as_str())] {
            tls_feed(&m, true, &fetch_v16_request(cid));
            let out = tls_feed(
                &m,
                false,
                &fetch_v16_response(cid, topic, &record_batch(&[("k", "v")])),
            );
            assert_eq!(out.len(), 1, "{out:?}");
            assert_eq!(out[0].path.as_deref(), Some(name));
        }
    }

    // ── Topic IDs are scoped to the broker that named them (audit M3) ────

    fn tcp_feed(
        m: &crate::protocol::fsm::ConnectionFsmManager,
        key: u64,
        src: (u32, u16),
        d: &[u8],
    ) -> Vec<L7Message> {
        use crate::protocol::fsm::FsmResult;
        match m.process_packet_from(key, src, Direction::Egress, d, 1) {
            Some(FsmResult::Messages(v)) => v,
            Some(FsmResult::MessageComplete(v)) => vec![v],
            _ => vec![],
        }
    }

    /// The path a Fetch v16 of `id` gets on a new cleartext connection
    /// `key` to `broker`.
    fn fetch_path_on(
        m: &crate::protocol::fsm::ConnectionFsmManager,
        key: u64,
        broker: (u32, u16),
        id: [u8; 16],
    ) -> Option<String> {
        let client = (0x0A00_0009, 40000 + key as u16);
        m.get_or_create_with_server(key, Protocol::Kafka, Some(broker));
        tcp_feed(m, key, client, &fetch_v16_request(5));
        let out = tcp_feed(
            m,
            key,
            broker,
            &fetch_v16_response(5, id, &record_batch(&[("k", "v")])),
        );
        assert_eq!(out.len(), 1, "{out:?}");
        out[0].path.clone()
    }

    /// Metadata read on a cleartext connection to one endpoint (a server a
    /// local process runs on port 9092) names no topic ID on a connection
    /// to another broker, nor can it wipe the names that broker gave.
    #[test]
    fn metadata_from_one_endpoint_names_no_topic_on_another() {
        let (real, rogue) = ((0x0A00_0001, 9092), (0x7F00_0001, 9092));
        let (x, y) = ([0x11u8; 16], [0x22u8; 16]);
        let m = crate::protocol::fsm::ConnectionFsmManager::with_topics(64, KafkaTopics::default());
        let client = (0x0A00_0009, 50000);
        let meta = |key: u64, broker, cid, topic: &str, id| {
            m.get_or_create_with_server(key, Protocol::Kafka, Some(broker));
            let [req, resp] = metadata_v12_exchange(cid, topic, id);
            tcp_feed(&m, key, client, &req);
            tcp_feed(&m, key, broker, &resp);
        };
        meta(1, real, 1, "orders", y);
        meta(2, rogue, 1, "payroll-export", x);
        meta(7, rogue, 2, "renamed", y);
        // Y keeps the real broker's own name on a Fetch from it; X, which
        // only the rogue named, is named by it through the unanimous
        // fallback alone (the rogue had to know X's 128-bit ID).
        assert_eq!(fetch_path_on(&m, 4, real, y).as_deref(), Some("orders"));
        assert_eq!(
            fetch_path_on(&m, 3, real, x).as_deref(),
            Some("payroll-export")
        );
        // A third broker: the two maps disagree on Y, so neither names it.
        let other = (0x0A00_0005, 9092);
        assert_eq!(
            fetch_path_on(&m, 8, other, y).as_deref(),
            Some("22".repeat(16).as_str())
        );
        // A flood of IDs from the rogue does not clear the real broker's map.
        m.get_or_create_with_server(5, Protocol::Kafka, Some(rogue));
        for i in 0..(MAX_TOPIC_IDS as u32 + 10) {
            let mut id = [0u8; 16];
            id[..4].copy_from_slice(&i.to_be_bytes());
            id[15] = 1;
            let [req, resp] = metadata_v12_exchange(10 + i as i32, "t", id);
            tcp_feed(&m, 5, client, &req);
            tcp_feed(&m, 5, rogue, &resp);
        }
        assert_eq!(fetch_path_on(&m, 6, real, y).as_deref(), Some("orders"));
    }

    /// Coordinator review of M3: on a multi-broker cluster the client
    /// reads Metadata from a bootstrap broker and fetches from the
    /// partition leaders it lists (by address or by a host name the agent
    /// may never see resolved). A Fetch to another broker is named by the
    /// name the endpoint maps agree on.
    #[test]
    fn metadata_from_a_bootstrap_names_fetches_to_other_brokers() {
        let (boot, leader) = ((0x0A00_0001, 9092), (0x0A00_0002, 9092));
        let x = [0x33u8; 16];
        let m = crate::protocol::fsm::ConnectionFsmManager::with_topics(64, KafkaTopics::default());
        let client = (0x0A00_0009, 50000);
        m.get_or_create_with_server(1, Protocol::Kafka, Some(boot));
        let [req, resp] = metadata_v12_exchange(1, "orders", x);
        tcp_feed(&m, 1, client, &req);
        tcp_feed(&m, 1, boot, &resp);
        assert_eq!(fetch_path_on(&m, 2, leader, x).as_deref(), Some("orders"));
    }

    /// A Metadata v12 exchange whose response lists `brokers` (host,
    /// port) and names topic `id`.
    fn metadata_listing(
        cid: i32,
        brokers: &[(&str, i32)],
        topic: &str,
        id: [u8; 16],
    ) -> [Vec<u8>; 2] {
        let mut w = W::new(true);
        w.arr(0).i8(1).i8(0).tags();
        let req = request(3, 12, cid, Some("c"), &w.b);
        let mut w = W::new(true);
        w.i32(0).arr(brokers.len());
        for (i, (host, port)) in brokers.iter().enumerate() {
            w.i32(i as i32).str(Some(host)).i32(*port).str(None).tags();
        }
        w.str(None).i32(0);
        w.arr(1).i16(0).str(Some(topic));
        w.b.extend_from_slice(&id);
        w.i8(0).arr(0).i32(0).tags().tags();
        [req, response(3, 12, cid, &w.b)]
    }

    /// Review M-a: a rogue that lists the leader by its address, while the
    /// genuine bootstrap lists it by a host name the agent never saw
    /// resolved, names the real ID differently: the maps disagree, so a
    /// Fetch to the leader is named by neither (hex), until the leader's
    /// own Metadata names it.
    #[test]
    fn a_conflicting_map_leaves_the_id_hex() {
        let (boot, leader, rogue) = (
            (0x0A00_0001, 9092),
            (0x0A00_0002, 9092),
            (0x7F00_0001, 9092),
        );
        let x = [0x44u8; 16];
        let m = crate::protocol::fsm::ConnectionFsmManager::with_topics(64, KafkaTopics::default());
        let client = (0x0A00_0009, 50000);
        let meta = |key: u64, broker, listed: &str, topic: &str| {
            m.get_or_create_with_server(key, Protocol::Kafka, Some(broker));
            let [req, resp] = metadata_listing(1, &[(listed, 9092)], topic, x);
            tcp_feed(&m, key, client, &req);
            tcp_feed(&m, key, broker, &resp);
        };
        // The genuine bootstrap lists the leader by name (never resolved
        // in view), the rogue by its address.
        meta(1, boot, "kafka-1.kafka.svc", "orders");
        meta(2, rogue, "10.0.0.2", "payroll-export");
        assert_eq!(
            fetch_path_on(&m, 3, leader, x).as_deref(),
            Some("44".repeat(16).as_str())
        );
        meta(4, leader, "10.0.0.2", "orders");
        assert_eq!(fetch_path_on(&m, 5, leader, x).as_deref(), Some("orders"));
    }

    /// Review M-c: the tables age instead of refusing for good. Endpoint
    /// maps past `MAX_BROKERS` (churned pod addresses) evict the one read
    /// least recently; a rogue flooding the pipeline's ID bound loses its
    /// own unread maps, not the map Fetches read; evictions are counted.
    #[test]
    fn topic_maps_age_least_recently_used_first() {
        let drops = crate::protocol::parser_state_drops();
        let t = KafkaTopics::default();
        let real = t.for_broker(Some((0x0A00_0001, 9092)));
        let x = [0x55u8; 16];
        real.remember(x, "orders");
        let fetch = t.for_broker(Some((0x0A00_0002, 9092)));
        for i in 0..(MAX_BROKERS as u32 + 10) {
            t.for_broker(Some((0x0B00_0000 + i, 9092)))
                .remember([0x66; 16], "churn");
            if i % 64 == 0 {
                assert_eq!(real.name_for(&x), "orders", "{i}");
            }
        }
        {
            let s = t.shared.lock().unwrap();
            assert!(s.brokers.len() <= MAX_BROKERS);
            // The newest endpoint was learned: old ones aged out.
            let newest = Some((0x0B00_0000 + MAX_BROKERS as u32 + 9, 9092));
            assert!(s.brokers.contains_key(&newest));
        }
        assert_eq!(fetch.name_for(&x), "orders");
        // Five rogue endpoints flood more IDs than the pipeline keeps.
        for r in 0..5u32 {
            let rogue = t.for_broker(Some((0x7F00_0001 + r, 9092)));
            for i in 0..(MAX_TOPIC_IDS as u32) {
                let mut id = [0u8; 16];
                id[..4].copy_from_slice(&i.to_be_bytes());
                id[4..8].copy_from_slice(&r.to_be_bytes());
                id[15] = 1;
                rogue.remember(id, "flood");
            }
            assert_eq!(fetch.name_for(&x), "orders", "rogue {r}");
        }
        assert!(t.total.load(Ordering::Relaxed) <= MAX_TOPIC_IDS_TOTAL);
        let s = t.shared.lock().unwrap();
        let held: usize = s.brokers.values().map(|n| n.map.len()).sum();
        let indexed: usize = s.index.values().flatten().map(|(_, h)| h.len()).sum();
        assert_eq!(held, indexed, "the index follows the maps");
        drop(s);
        assert!(crate::protocol::parser_state_drops() > drops);
    }

    /// Review L-a: one Fetch body looks each distinct topic ID up once,
    /// and at most `MAX_ID_LOOKUPS` of them.
    #[test]
    fn fetch_body_lookups_are_bounded_and_cached() {
        let n = MAX_ID_LOOKUPS + 40;
        let mut w = W::new(true);
        w.i32(0).i16(0).i32(123);
        w.arr(2 * n);
        for i in 0..(2 * n) {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&((i % n) as u64 + 1).to_be_bytes());
            w.b.extend_from_slice(&id);
            w.arr(0).tags();
        }
        w.tags();
        let resp = response(1, 16, 5, &w.b);
        let mut p = KafkaParser::new();
        let before = LOOKUPS.with(|c| c.get());
        feed_exchange(&mut p, &fetch_v16_request(5), &resp);
        assert_eq!(LOOKUPS.with(|c| c.get()) - before, MAX_ID_LOOKUPS);
    }

    thread_local! {
        /// Topic-ID lookups on this thread.
        pub static LOOKUPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }
}
