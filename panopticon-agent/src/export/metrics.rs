//! Prometheus metrics registry for agent observability.
//!
//! `AgentMetrics` wraps prometheus-client counters and gauges. Rather than replacing
//! the hot-path `EventStats` atomics, metrics are snapshotted from `EventStats` at
//! scrape time via `sync_from_stats()`.

#![allow(dead_code)]

use prometheus_client::encoding::text::encode;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::metrics::histogram::{Histogram, exponential_buckets};
use prometheus_client::registry::Registry;
use std::sync::atomic::AtomicU64;

use crate::event_loop::EventStats;
use panopticon_common::scope::SCOPE_DROP_NAMES;

/// Agent metrics backed by prometheus-client.
///
/// These are snapshot-style metrics: `sync_from_stats()` reads the latest values
/// from `EventStats` atomics and sets the prometheus counters accordingly.
#[derive(Clone)]
pub struct AgentMetrics {
    pub events_received: Counter<u64>,
    pub events_dropped: Counter<u64>,
    pub events_processed: Counter<u64>,
    pub active_connections: Gauge<u64, AtomicU64>,
    pub drops_rate_limit: Counter<u64>,
    pub drops_channel_full: Counter<u64>,
    pub drops_parser_error: Counter<u64>,
    pub pii_detections: Counter<u64>,
    pub truncated_events: Counter<u64>,
    pub raw_capture_dropped: Counter<u64>,
    pub kernel_drops: Counter<u64>,
    pub drops_export_full: Counter<u64>,
    pub worker_panics: Counter<u64>,
    pub worker_restarts: Counter<u64>,
    pub reader_restarts: Counter<u64>,
    pub drops_panic: Counter<u64>,
    /// 1 while Kubernetes metadata is stale (the API has not answered).
    pub k8s_metadata_stale: Gauge<u64, AtomicU64>,
    pub tcp_segments_ignored: Counter<u64>,
    /// Parser-state budget drops and messages larger than a stream buffer
    /// skipped by their framing (protocol/mod.rs).
    pub parser_state_drops: Counter<u64>,
    pub parser_oversized_messages: Counter<u64>,
    pub tcp_reorder_held: Counter<u64>,
    pub tcp_reorder_gaps: Counter<u64>,
    /// `raise_packet_cap` (conn_cap.rs): connections raised, packets that
    /// used the raised cap, packets still cut at it, records cut before the
    /// raise was written, and failed raises.
    pub conn_cap_raised: Counter<u64>,
    pub conn_cap_packets: Counter<u64>,
    pub conn_cap_cut: Counter<u64>,
    pub conn_cap_truncated_before_raise: Counter<u64>,
    pub conn_cap_write_failed: Counter<u64>,
    pub conn_cap_refused: Counter<u64>,
    /// TLS uprobe attaches (proc_scanner.rs `AttachCounts`): kept now and
    /// their probes, released, refused at the bound, Go retry records
    /// evicted.
    pub tls_attaches: Gauge<u64, AtomicU64>,
    pub tls_probes: Gauge<u64, AtomicU64>,
    pub tls_released: Counter<u64>,
    pub tls_refused_full: Counter<u64>,
    pub tls_retry_evicted: Counter<u64>,
    pub tls_detach_failed: Counter<u64>,
    pub tls_changed: Counter<u64>,
    pub tls_mount_unknown: Counter<u64>,
    /// `panopticon_credential_matches_total{source="user"|"builtin"}`.
    pub credential_matches_user: Counter<u64>,
    pub credential_matches_builtin: Counter<u64>,
    /// `panopticon_pod_filter_unresolved_total{reason}`, one per
    /// `scope_select::POD_UNRESOLVED_REASONS` entry in that order.
    pub pod_unresolved: Vec<Counter<u64>>,
    /// Kernel scope drops ([`Self::register_scope_drops`]), one per
    /// `SCOPE_DROP_NAMES` entry in that order; empty until registered.
    pub scope_drops: Vec<Counter<u64>>,
    pub drops_stale_scope_gen: Option<Counter<u64>>,
    // Self-telemetry (6.6)
    pub parse_latency: Histogram,
    // eBPF map monitoring (6.8)
    pub ringbuf_approx_pending: Gauge<i64, std::sync::atomic::AtomicI64>,
}

impl AgentMetrics {
    /// Create a new metrics registry with all agent metrics registered.
    pub fn new() -> (Self, Registry) {
        let mut registry = Registry::default();

        let events_received = Counter::<u64>::default();
        registry.register(
            "panopticon_events_received",
            "Total events received from RingBuf",
            events_received.clone(),
        );

        let events_dropped = Counter::<u64>::default();
        registry.register(
            "panopticon_events_dropped",
            "Total events dropped (all reasons)",
            events_dropped.clone(),
        );

        let events_processed = Counter::<u64>::default();
        registry.register(
            "panopticon_events_processed",
            "Total events processed by workers",
            events_processed.clone(),
        );

        let active_connections: Gauge<u64, AtomicU64> = Gauge::default();
        registry.register(
            "panopticon_active_connections",
            "Currently tracked connections",
            active_connections.clone(),
        );

        let drops_rate_limit = Counter::<u64>::default();
        registry.register(
            "panopticon_drops_rate_limit",
            "Events dropped due to rate limiting",
            drops_rate_limit.clone(),
        );

        let drops_channel_full = Counter::<u64>::default();
        registry.register(
            "panopticon_drops_channel_full",
            "Events dropped due to full worker channel",
            drops_channel_full.clone(),
        );

        let kernel_drops = Counter::<u64>::default();
        registry.register(
            "panopticon_kernel_ringbuf_drops",
            "Events lost in the kernel because the ring buffer was full (agent not keeping up)",
            kernel_drops.clone(),
        );

        let drops_export_full = Counter::<u64>::default();
        registry.register(
            "panopticon_drops_export_full",
            "Parsed exchanges not written because the JSON exporter was behind",
            drops_export_full.clone(),
        );

        let worker_panics = Counter::<u64>::default();
        registry.register(
            "panopticon_worker_panics",
            "Parser or PII steps that panicked on captured data and were skipped; \
             the worker keeps running. Any increase is a bug worth reporting",
            worker_panics.clone(),
        );

        let worker_restarts = Counter::<u64>::default();
        registry.register(
            "panopticon_worker_restarts",
            "Workers that panicked outside a guarded step and restarted with empty \
             connection state (the records lost counted in drops_panic). Any increase \
             is a bug worth reporting",
            worker_restarts.clone(),
        );
        let drops_panic = Counter::<u64>::default();
        registry.register(
            "panopticon_drops_panic",
            "Records lost to a worker or ring-reader panic: the rest of that batch, the \
             reorder window's held records, a reader's records not yet handed on",
            drops_panic.clone(),
        );
        let reader_restarts = Counter::<u64>::default();
        registry.register(
            "panopticon_reader_restarts",
            "Ring buffer drain threads that panicked and were restarted. Any increase \
             is a bug worth reporting",
            reader_restarts.clone(),
        );
        let k8s_metadata_stale: Gauge<u64, AtomicU64> = Gauge::default();
        registry.register(
            "panopticon_k8s_metadata_stale",
            "1 while pod or service metadata is stale (the Kubernetes API has not \
             answered for twice the re-list interval): their names are dropped (DNS/IP \
             names); for pods, pod_filter keeps the pods last seen",
            k8s_metadata_stale.clone(),
        );

        let tcp_segments_ignored = Counter::<u64>::default();
        registry.register(
            "panopticon_tcp_segments_ignored",
            "TCP segments not parsed: retransmissions of bytes already parsed, or \
             outside the connection's sequence window (forged segments, stale RST / FIN)",
            tcp_segments_ignored.clone(),
        );

        let parser_state_drops = Counter::<u64>::default();
        registry.register(
            "panopticon_parser_state_drops",
            "Times a parser dropped state it would have kept (a body, statement text, \
             a queued request's arguments) because its connection's or the agent's \
             parser-state budget was spent, or a bounded Kafka table (topic IDs, \
             brokers) evicted or refused an entry",
            parser_state_drops.clone(),
        );
        let parser_oversized_messages = Counter::<u64>::default();
        registry.register(
            "panopticon_parser_oversized_messages",
            "Messages larger than a parser's 256 KiB stream buffer, skipped by their \
             framing (the exchange is exported without what was skipped)",
            parser_oversized_messages.clone(),
        );

        let tcp_reorder_held = Counter::<u64>::default();
        registry.register(
            "panopticon_tcp_reorder_held",
            "TCP records held briefly because their bytes arrived ahead of the next \
             expected byte (chunks of two packets interleaved)",
            tcp_reorder_held.clone(),
        );

        let tcp_reorder_gaps = Counter::<u64>::default();
        registry.register(
            "panopticon_tcp_reorder_gaps",
            "TCP records that went on with a hole before them still open (reorder \
             window time or space bound reached): a gap for the parser",
            tcp_reorder_gaps.clone(),
        );

        let drops_parser_error = Counter::<u64>::default();
        registry.register(
            "panopticon_drops_parser_error",
            "Events dropped due to parser errors",
            drops_parser_error.clone(),
        );

        let pii_detections = Counter::<u64>::default();
        registry.register(
            "panopticon_pii_detections",
            "Total PII entities detected",
            pii_detections.clone(),
        );

        let truncated_events = Counter::<u64>::default();
        registry.register(
            "panopticon_capture_truncated",
            "Events whose payload exceeded the capture cap (parsers skip the gap)",
            truncated_events.clone(),
        );

        let conn_cap = |registry: &mut Registry, name: &str, help: &str| {
            let c = Counter::<u64>::default();
            registry.register(name, help, c.clone());
            c
        };
        let conn_cap_raised = conn_cap(
            &mut registry,
            "panopticon_conn_cap_raised_connections",
            "TCP connections whose packet cap was raised to 64 KiB (raise_packet_cap: \
             a protocol whose parser loses frame sync on a cut packet)",
        );
        let conn_cap_packets = conn_cap(
            &mut registry,
            "panopticon_conn_cap_raised_packets",
            "Packets over max_packet_bytes captured past it on raised connections",
        );
        let conn_cap_cut = conn_cap(
            &mut registry,
            "panopticon_conn_cap_cut_packets",
            "Packets of raised connections still cut, at the raised 64 KiB cap",
        );
        let conn_cap_truncated_before_raise = conn_cap(
            &mut registry,
            "panopticon_conn_cap_truncated_before_raise",
            "Records of raised connections cut at max_packet_bytes because the kernel \
             sent them before the raise was written",
        );
        let conn_cap_write_failed = conn_cap(
            &mut registry,
            "panopticon_conn_cap_write_failures",
            "Raises not written: the kernel map refused the write, the writer's queue was \
             full, or the writer thread is not running (the connection stays at \
             max_packet_bytes)",
        );
        let conn_cap_refused = conn_cap(
            &mut registry,
            "panopticon_conn_cap_refused_full",
            &format!(
                "Raises refused because the agent already keeps its limit of {} raised \
                 connections (the connection stays at max_packet_bytes)",
                crate::conn_cap::CONN_CAP_LIVE_MAX
            ),
        );

        let tls_attaches: Gauge<u64, AtomicU64> = Gauge::default();
        registry.register(
            "panopticon_tls_attached_files",
            "TLS uprobe attaches kept: one per library or Go binary file and container mount",
            tls_attaches.clone(),
        );
        let tls_probes: Gauge<u64, AtomicU64> = Gauge::default();
        registry.register(
            "panopticon_tls_uprobes",
            "TLS uprobes attached, over every attach",
            tls_probes.clone(),
        );
        let tls_released = conn_cap(
            &mut registry,
            "panopticon_tls_released_files",
            "TLS uprobe attaches detached: for two scans their filesystem was mounted in no \
             live mount namespace (a container ended) or their file was unlinked, and no \
             process mapped it; or the code they were on was rewritten",
        );
        let tls_refused_full = conn_cap(
            &mut registry,
            "panopticon_tls_attach_refused_full",
            "TLS attaches not made because 4,096 attaches or 65,536 uprobes are kept; the \
             file is tried again at the next scan",
        );
        let tls_retry_evicted = conn_cap(
            &mut registry,
            "panopticon_tls_go_retry_evicted",
            "Go binaries in attach backoff forgotten because 4,096 are already tracked",
        );
        let tls_detach_failed = conn_cap(
            &mut registry,
            "panopticon_tls_detach_failed",
            "TLS uprobes of released attaches whose detach found no link (already gone; \
             nothing is left attached)",
        );
        let tls_changed = conn_cap(
            &mut registry,
            "panopticon_tls_released_changed",
            "TLS uprobe attaches released because the code at a probe offset was rewritten; \
             the scan attaches the file again",
        );
        let tls_mount_unknown = conn_cap(
            &mut registry,
            "panopticon_tls_mount_unknown",
            "TLS uprobe attaches whose mount could not be read: kept while their file is linked",
        );

        let raw_capture_dropped = Counter::<u64>::default();
        registry.register(
            "panopticon_raw_capture_dropped",
            "Events not written to the raw capture file because its writer fell behind",
            raw_capture_dropped.clone(),
        );

        // Parse latency histogram with buckets from 1µs to 100ms
        let parse_latency = Histogram::new(exponential_buckets(0.000_001, 10.0, 6));
        registry.register(
            "panopticon_parse_duration_seconds",
            "Protocol parser latency in seconds",
            parse_latency.clone(),
        );

        let ringbuf_approx_pending: Gauge<i64, std::sync::atomic::AtomicI64> = Gauge::default();
        registry.register(
            "panopticon_ringbuf_approx_pending",
            "Approximate events queued to workers but not yet processed",
            ringbuf_approx_pending.clone(),
        );

        let credential_matches =
            Family::<[(&'static str, &'static str); 1], Counter<u64>>::default();
        registry.register(
            "panopticon_credential_matches",
            "Credentials protected: user-pattern matches replaced (source=user), fields the \
             built-in rules masked or withheld (source=builtin). Never values.",
            credential_matches.clone(),
        );
        let credential_matches_user = credential_matches
            .get_or_create(&[("source", "user")])
            .clone();
        let credential_matches_builtin = credential_matches
            .get_or_create(&[("source", "builtin")])
            .clone();

        let unresolved = Family::<[(&'static str, &'static str); 1], Counter<u64>>::default();
        registry.register(
            "panopticon_pod_filter_unresolved",
            "Resolutions of a pod pod_filter selected that left it uncaptured: no cgroup \
             directory in the kubepods roots searched (not_found), several (ambiguous), or one \
             that could not be used (unusable). Every resolution counts: the selected pods are \
             resolved again on each pod change, so a pod that stays unresolved (Pending) keeps \
             adding",
            unresolved.clone(),
        );
        let pod_unresolved = crate::scope_select::POD_UNRESOLVED_REASONS
            .iter()
            .map(|r| unresolved.get_or_create(&[("reason", *r)]).clone())
            .collect();

        let metrics = Self {
            events_received,
            events_dropped,
            events_processed,
            active_connections,
            drops_rate_limit,
            drops_channel_full,
            drops_parser_error,
            pii_detections,
            truncated_events,
            raw_capture_dropped,
            kernel_drops,
            drops_export_full,
            worker_panics,
            worker_restarts,
            reader_restarts,
            drops_panic,
            k8s_metadata_stale,
            tcp_segments_ignored,
            parser_state_drops,
            parser_oversized_messages,
            tcp_reorder_held,
            tcp_reorder_gaps,
            conn_cap_raised,
            conn_cap_packets,
            conn_cap_cut,
            conn_cap_truncated_before_raise,
            conn_cap_write_failed,
            conn_cap_refused,
            tls_attaches,
            tls_probes,
            tls_released,
            tls_refused_full,
            tls_retry_evicted,
            tls_detach_failed,
            tls_changed,
            tls_mount_unknown,
            credential_matches_user,
            credential_matches_builtin,
            pod_unresolved,
            scope_drops: Vec::new(),
            drops_stale_scope_gen: None,
            parse_latency,
            ringbuf_approx_pending,
        };

        (metrics, registry)
    }

    /// Register the capture-scope counters:
    /// `panopticon_scope_dropped_events_total{reason}` (the kernel's
    /// `SCOPE_DROPS`, labels only from the fixed `SCOPE_DROP_NAMES`) and
    /// `panopticon_drops_stale_scope_gen_total` (the ring readers' floor).
    pub fn register_scope_drops(&mut self, registry: &mut Registry) {
        let family = Family::<[(&'static str, &'static str); 1], Counter<u64>>::default();
        registry.register(
            "panopticon_scope_dropped_events",
            "Events the kernel did not capture because of the capture scope, by reason",
            family.clone(),
        );
        self.scope_drops = SCOPE_DROP_NAMES
            .iter()
            .map(|&reason| family.get_or_create(&[("reason", reason)]).clone())
            .collect();
        let stale = Counter::<u64>::default();
        registry.register(
            "panopticon_drops_stale_scope_gen",
            "Events dropped at the ring read: computed under a scope a narrowing revoked",
            stale.clone(),
        );
        self.drops_stale_scope_gen = Some(stale);
    }

    /// Snapshot current values from `EventStats` atomics into prometheus metrics.
    ///
    /// Called on each `/metrics` scrape. Uses `inner()` to read the current counter
    /// value and sets the prometheus counter to match via delta increment.
    pub fn sync_from_stats(&self, stats: &EventStats) {
        use std::sync::atomic::Ordering;

        // For counters, we need to compute the delta since last sync
        // prometheus-client Counter only supports `inc()` and `inc_by()` —
        // we use `inner().set()` on the underlying atomic to match EventStats values.
        let received = stats.events_received.load(Ordering::Relaxed);
        self.events_received
            .inner()
            .store(received, Ordering::Relaxed);

        let dropped = stats.events_dropped.load(Ordering::Relaxed);
        self.events_dropped
            .inner()
            .store(dropped, Ordering::Relaxed);

        let processed = stats.events_processed.load(Ordering::Relaxed);
        self.events_processed
            .inner()
            .store(processed, Ordering::Relaxed);

        let active = stats.active_connections.load(Ordering::Relaxed);
        self.active_connections
            .inner()
            .store(active, Ordering::Relaxed);

        let rate = stats.drops_rate_limit.load(Ordering::Relaxed);
        self.drops_rate_limit.inner().store(rate, Ordering::Relaxed);

        let channel = stats.drops_channel_full.load(Ordering::Relaxed);
        self.drops_channel_full
            .inner()
            .store(channel, Ordering::Relaxed);

        let parser = stats.drops_parser_error.load(Ordering::Relaxed);
        self.drops_parser_error
            .inner()
            .store(parser, Ordering::Relaxed);

        let pii = stats.pii_detections.load(Ordering::Relaxed);
        self.pii_detections.inner().store(pii, Ordering::Relaxed);
        let truncated = stats.truncated_events.load(Ordering::Relaxed);
        self.truncated_events
            .inner()
            .store(truncated, Ordering::Relaxed);

        self.kernel_drops.inner().store(
            stats.kernel_drops.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.drops_export_full.inner().store(
            stats.drops_export_full.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.worker_panics.inner().store(
            stats.worker_panics.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.worker_restarts.inner().store(
            stats.worker_restarts.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.reader_restarts.inner().store(
            stats.reader_restarts.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.drops_panic
            .inner()
            .store(stats.drops_panic.load(Ordering::Relaxed), Ordering::Relaxed);
        self.k8s_metadata_stale
            .set(u64::from(stats.k8s_metadata_stale.load(Ordering::Relaxed)));
        self.tcp_segments_ignored.inner().store(
            stats.tcp_segments_ignored.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.tcp_reorder_held.inner().store(
            stats.tcp_reorder_held.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.tcp_reorder_gaps.inner().store(
            stats.tcp_reorder_gaps.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        for (counter, value) in [
            (&self.conn_cap_raised, &stats.conn_cap_raised),
            (&self.conn_cap_packets, &stats.conn_cap_packets),
            (&self.conn_cap_cut, &stats.conn_cap_cut),
            (
                &self.conn_cap_truncated_before_raise,
                &stats.conn_cap_truncated_before_raise,
            ),
            (&self.conn_cap_write_failed, &stats.conn_cap_write_failed),
            (&self.conn_cap_refused, &stats.conn_cap_refused),
        ] {
            counter
                .inner()
                .store(value.load(Ordering::Relaxed), Ordering::Relaxed);
        }
        self.parser_state_drops
            .inner()
            .store(crate::protocol::parser_state_drops(), Ordering::Relaxed);
        self.parser_oversized_messages
            .inner()
            .store(crate::protocol::oversized_messages(), Ordering::Relaxed);
        let tls = crate::platform::proc_scanner::tls_attach_counts();
        self.tls_attaches.set(tls.attaches as u64);
        self.tls_probes.set(tls.probes as u64);
        for (counter, value) in [
            (&self.tls_released, tls.released),
            (&self.tls_refused_full, tls.refused_full),
            (&self.tls_retry_evicted, tls.retry_evicted),
            (&self.tls_detach_failed, tls.detach_failed),
            (&self.tls_changed, tls.changed),
            (&self.tls_mount_unknown, tls.mount_unknown),
        ] {
            counter.inner().store(value, Ordering::Relaxed);
        }
        let (user, builtin) = crate::protocol::credential_matches();
        self.credential_matches_user
            .inner()
            .store(user, Ordering::Relaxed);
        self.credential_matches_builtin
            .inner()
            .store(builtin, Ordering::Relaxed);
        for (counter, value) in self
            .pod_unresolved
            .iter()
            .zip(crate::scope_select::pod_unresolved())
        {
            counter.inner().store(value, Ordering::Relaxed);
        }
        for (counter, value) in self.scope_drops.iter().zip(&stats.scope_drops) {
            counter
                .inner()
                .store(value.load(Ordering::Relaxed), Ordering::Relaxed);
        }
        if let Some(stale) = &self.drops_stale_scope_gen {
            stale.inner().store(
                stats.drops_stale_scope_gen.load(Ordering::Relaxed),
                Ordering::Relaxed,
            );
        }

        // Approximate queued-but-unprocessed events (dropped ones are gone,
        // not pending)
        let pending = received.saturating_sub(processed).saturating_sub(dropped) as i64;
        self.ringbuf_approx_pending
            .inner()
            .store(pending, Ordering::Relaxed);
    }
}

/// Encode all metrics in the registry to Prometheus text exposition format.
pub fn encode_metrics(registry: &Registry) -> String {
    let mut buf = String::new();
    encode(&mut buf, registry).expect("prometheus encoding should not fail");
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_metrics_registry_creation() {
        let (metrics, _registry) = AgentMetrics::new();
        // Verify initial counter values are zero
        assert_eq!(metrics.events_received.get(), 0);
        assert_eq!(metrics.events_dropped.get(), 0);
        assert_eq!(metrics.events_processed.get(), 0);
        assert_eq!(metrics.drops_rate_limit.get(), 0);
        assert_eq!(metrics.drops_channel_full.get(), 0);
        assert_eq!(metrics.drops_parser_error.get(), 0);
        assert_eq!(metrics.pii_detections.get(), 0);
    }

    #[test]
    fn conn_cap_counters_are_exported() {
        use std::sync::atomic::Ordering;
        let (metrics, registry) = AgentMetrics::new();
        let stats = crate::event_loop::EventStats::new();
        stats.conn_cap_raised.store(3, Ordering::Relaxed);
        stats.conn_cap_packets.store(40, Ordering::Relaxed);
        stats.conn_cap_cut.store(1, Ordering::Relaxed);
        stats
            .conn_cap_truncated_before_raise
            .store(2, Ordering::Relaxed);
        stats.conn_cap_write_failed.store(5, Ordering::Relaxed);
        stats.conn_cap_refused.store(6, Ordering::Relaxed);
        metrics.sync_from_stats(&stats);
        let out = encode_metrics(&registry);
        for line in [
            "panopticon_conn_cap_raised_connections_total 3",
            "panopticon_conn_cap_raised_packets_total 40",
            "panopticon_conn_cap_cut_packets_total 1",
            "panopticon_conn_cap_truncated_before_raise_total 2",
            "panopticon_conn_cap_write_failures_total 5",
            "panopticon_conn_cap_refused_full_total 6",
        ] {
            assert!(out.lines().any(|l| l == line), "{line} in\n{out}");
        }
    }

    #[test]
    fn test_encode_metrics_format() {
        let (metrics, registry) = AgentMetrics::new();
        metrics.events_received.inc_by(42);
        metrics.events_dropped.inc_by(5);

        let output = encode_metrics(&registry);
        assert!(output.contains("panopticon_events_received_total"));
        assert!(output.contains("panopticon_events_dropped_total"));
        assert!(output.contains("panopticon_active_connections"));
        assert!(output.contains("panopticon_parse_duration_seconds"));
    }

    #[test]
    fn test_sync_from_stats() {
        let (metrics, _registry) = AgentMetrics::new();
        let stats = EventStats::new();

        stats
            .events_received
            .fetch_add(100, std::sync::atomic::Ordering::Relaxed);
        stats
            .events_processed
            .fetch_add(90, std::sync::atomic::Ordering::Relaxed);
        stats
            .events_dropped
            .fetch_add(10, std::sync::atomic::Ordering::Relaxed);
        stats
            .drops_rate_limit
            .fetch_add(7, std::sync::atomic::Ordering::Relaxed);
        stats
            .drops_channel_full
            .fetch_add(3, std::sync::atomic::Ordering::Relaxed);
        stats
            .drops_parser_error
            .fetch_add(2, std::sync::atomic::Ordering::Relaxed);
        stats
            .active_connections
            .fetch_add(11, std::sync::atomic::Ordering::Relaxed);
        stats
            .kernel_drops
            .store(5, std::sync::atomic::Ordering::Relaxed);
        stats
            .drops_export_full
            .store(4, std::sync::atomic::Ordering::Relaxed);
        stats
            .worker_panics
            .store(2, std::sync::atomic::Ordering::Relaxed);

        metrics.sync_from_stats(&stats);
        assert_eq!(metrics.worker_panics.get(), 2);

        assert_eq!(metrics.kernel_drops.get(), 5);
        assert_eq!(metrics.drops_export_full.get(), 4);
        assert_eq!(metrics.events_received.get(), 100);
        assert_eq!(metrics.events_processed.get(), 90);
        assert_eq!(metrics.events_dropped.get(), 10);
        assert_eq!(metrics.drops_rate_limit.get(), 7);
        assert_eq!(metrics.drops_channel_full.get(), 3);
        assert_eq!(metrics.drops_parser_error.get(), 2);
        assert_eq!(metrics.active_connections.get(), 11);
        // 100 received = 90 processed + 10 dropped: nothing is pending.
        assert_eq!(metrics.ringbuf_approx_pending.get(), 0);
    }

    #[test]
    fn test_sync_from_stats_updates_values_on_subsequent_calls() {
        let (metrics, _registry) = AgentMetrics::new();
        let stats = EventStats::new();

        stats
            .events_received
            .store(20, std::sync::atomic::Ordering::Relaxed);
        stats
            .events_processed
            .store(5, std::sync::atomic::Ordering::Relaxed);
        metrics.sync_from_stats(&stats);
        assert_eq!(metrics.events_received.get(), 20);
        assert_eq!(metrics.ringbuf_approx_pending.get(), 15);

        stats
            .events_received
            .store(31, std::sync::atomic::Ordering::Relaxed);
        stats
            .events_processed
            .store(22, std::sync::atomic::Ordering::Relaxed);
        metrics.sync_from_stats(&stats);
        assert_eq!(metrics.events_received.get(), 31);
        assert_eq!(metrics.events_processed.get(), 22);
        assert_eq!(metrics.ringbuf_approx_pending.get(), 9);
    }

    #[test]
    fn scope_drops_only_on_cgroup_skb_with_the_fixed_labels() {
        let stats = EventStats::new();
        for (i, c) in stats.scope_drops.iter().enumerate() {
            c.store(10 + i as u64, std::sync::atomic::Ordering::Relaxed);
        }
        stats
            .drops_stale_scope_gen
            .store(4, std::sync::atomic::Ordering::Relaxed);

        // Not registered: nothing.
        let (bare, registry) = AgentMetrics::new();
        bare.sync_from_stats(&stats);
        let out = encode_metrics(&registry);
        assert!(!out.contains("scope"), "{out}");

        let (mut cg, mut registry) = AgentMetrics::new();
        cg.register_scope_drops(&mut registry);
        cg.sync_from_stats(&stats);
        let out = encode_metrics(&registry);
        let mut labels: Vec<String> = out
            .lines()
            .filter_map(|l| l.strip_prefix("panopticon_scope_dropped_events_total{reason=\""))
            .map(|l| {
                let (reason, value) = l.split_once("\"} ").unwrap();
                let i = SCOPE_DROP_NAMES.iter().position(|&n| n == reason).unwrap();
                assert_eq!(value, (10 + i).to_string(), "{reason}");
                reason.to_string()
            })
            .collect();
        labels.sort();
        let mut want: Vec<String> = SCOPE_DROP_NAMES.iter().map(|s| s.to_string()).collect();
        want.sort();
        assert_eq!(labels, want);
        assert!(
            out.contains("panopticon_drops_stale_scope_gen_total 4"),
            "{out}"
        );
    }

    #[test]
    fn test_sync_from_stats_ringbuf_pending_saturates_at_zero() {
        let (metrics, _registry) = AgentMetrics::new();
        let stats = EventStats::new();

        stats
            .events_received
            .store(2, std::sync::atomic::Ordering::Relaxed);
        stats
            .events_processed
            .store(5, std::sync::atomic::Ordering::Relaxed);

        metrics.sync_from_stats(&stats);

        assert_eq!(metrics.ringbuf_approx_pending.get(), 0);
    }
}
