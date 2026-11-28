//! HTTP server for health checks, metrics, and debug endpoints.
//!
//! Serves on `metrics_bind` address (e.g. "0.0.0.0:9090"):
//! - `/healthz`  — liveness probe (always 200)
//! - `/readyz`   — readiness probe (200 once probes are attached; 503 during
//!   shutdown and after capture was stopped for good; the body notes
//!   caught panics, restarts and stale Kubernetes metadata)
//! - `/metrics`  — Prometheus text exposition format
//! - `/debug/state` — JSON dump of internal state

#![allow(dead_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use prometheus_client::registry::Registry;

use crate::event_loop::EventStats;
use crate::export::metrics::AgentMetrics;

/// Shared state for the HTTP server.
#[derive(Clone)]
pub struct AppState {
    pub registry: Arc<Registry>,
    pub stats: Arc<EventStats>,
    pub metrics: AgentMetrics,
    pub worker_count: usize,
    /// True once eBPF programs are attached; cleared when shutdown begins.
    pub ready: Arc<AtomicBool>,
    /// The raw capture file, when enabled (for its drop counter, which
    /// spans every capture pipeline).
    pub raw_capture: Option<Arc<crate::io_gate::RecordFile>>,
}

/// Start the HTTP server on the given bind address.
///
/// Runs until the process exits. Should be spawned as a background task.
pub async fn start_http_server(bind: String, state: AppState) -> anyhow::Result<()> {
    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics_handler))
        .route("/debug/state", get(debug_state))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(&bind).await?;
    tracing::info!(bind = %bind, "HTTP server started");
    axum::serve(listener, app).await?;
    Ok(())
}

/// Liveness probe — always returns 200 "ok".
async fn healthz() -> &'static str {
    "ok"
}

/// Readiness probe — 200 once programs are attached, 503 otherwise.
///
/// Deliberately not tied to "events seen": a quiet node would otherwise never
/// become Ready and would stall DaemonSet rolling updates. Traffic volume is
/// observable via `panopticon_events_received_total` instead.
///
/// Parser / PII panics are caught per step and the workers keep running, so
/// they do not make the agent unready; the body reports how many there were,
/// and how many workers or ring readers restarted after a panic outside
/// those steps. Stale Kubernetes metadata (the API has not answered) is
/// reported in the body too: capture goes on with the pods last seen.
///
/// After a fatal scope publication failure capture is stopped for good (the
/// kernel disarmed, the pipeline revoked) and the agent reports not ready
/// rather than exiting: a restart would re-arm capture until the failure
/// recurs, and the stop must err toward not capturing.
async fn readyz(State(state): State<AppState>) -> impl IntoResponse {
    let panics = state.stats.worker_panics.load(Ordering::Relaxed);
    let restarts = state.stats.worker_restarts.load(Ordering::Relaxed)
        + state.stats.reader_restarts.load(Ordering::Relaxed);
    let mut notes = Vec::new();
    if panics > 0 {
        notes.push(format!("worker panics caught: {panics}"));
    }
    if restarts > 0 {
        notes.push(format!("worker or reader restarts: {restarts}"));
    }
    if state.stats.k8s_metadata_stale.load(Ordering::Relaxed) {
        notes.push(
            "kubernetes metadata stale: names from the API dropped, pod_filter keeps the \
             pods last seen"
                .to_string(),
        );
    }
    let note = if notes.is_empty() {
        String::new()
    } else {
        format!(" ({})", notes.join("; "))
    };
    if state.stats.capture_stopped.load(Ordering::Relaxed) {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            format!("not ready: capture stopped (scope publication failed){note}"),
        )
    } else if state.ready.load(Ordering::Relaxed) {
        (StatusCode::OK, format!("ready{note}"))
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, format!("not ready{note}"))
    }
}

/// Prometheus metrics endpoint — text exposition format.
async fn metrics_handler(State(state): State<AppState>) -> impl IntoResponse {
    // Sync latest stats into prometheus counters before encoding
    state.metrics.sync_from_stats(&state.stats);
    if let Some(raw) = state.raw_capture.as_ref() {
        state
            .metrics
            .raw_capture_dropped
            .inner()
            .store(raw.dropped(), Ordering::Relaxed);
    }
    let body = super::metrics::encode_metrics(&state.registry);
    (
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4; charset=utf-8")],
        body,
    )
}

/// Debug state endpoint — JSON with internal counters and configuration.
async fn debug_state(State(state): State<AppState>) -> Json<serde_json::Value> {
    let received = state.stats.events_received.load(Ordering::Relaxed);
    let dropped = state.stats.events_dropped.load(Ordering::Relaxed);
    let processed = state.stats.events_processed.load(Ordering::Relaxed);
    let active = state.stats.active_connections.load(Ordering::Relaxed);
    let drops_rate = state.stats.drops_rate_limit.load(Ordering::Relaxed);
    let drops_channel = state.stats.drops_channel_full.load(Ordering::Relaxed);
    let drops_parser = state.stats.drops_parser_error.load(Ordering::Relaxed);
    let worker_panics = state.stats.worker_panics.load(Ordering::Relaxed);
    let ringbuf_pending = received.saturating_sub(processed);

    Json(serde_json::json!({
        "events_received": received,
        "events_dropped": dropped,
        "events_processed": processed,
        "active_connections": active,
        "worker_count": state.worker_count,
        "worker_panics": worker_panics,
        "worker_restarts": state.stats.worker_restarts.load(Ordering::Relaxed),
        "reader_restarts": state.stats.reader_restarts.load(Ordering::Relaxed),
        "k8s_metadata_stale": state.stats.k8s_metadata_stale.load(Ordering::Relaxed),
        "drops": {
            "rate_limit": drops_rate,
            "channel_full": drops_channel,
            "parser_error": drops_parser,
        },
        "ringbuf_approx_pending": ringbuf_pending,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    fn make_test_state() -> AppState {
        let (metrics, registry) = AgentMetrics::new();
        AppState {
            registry: Arc::new(registry),
            stats: Arc::new(EventStats::new()),
            metrics,
            worker_count: 4,
            ready: Arc::new(AtomicBool::new(false)),
            #[cfg(unix)]
            raw_capture: None,
        }
    }

    fn make_app(state: AppState) -> Router {
        Router::new()
            .route("/healthz", get(healthz))
            .route("/readyz", get(readyz))
            .route("/metrics", get(metrics_handler))
            .route("/debug/state", get(debug_state))
            .with_state(state)
    }

    #[tokio::test]
    async fn test_healthz() {
        let app = make_app(make_test_state());
        let resp = app
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
        assert_eq!(&body[..], b"ok");
    }

    #[tokio::test]
    async fn test_readyz_not_ready() {
        let state = make_test_state();
        let app = make_app(state);
        let resp = app
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn test_readyz_ready() {
        // Ready as soon as probes are attached, even with zero traffic.
        let state = make_test_state();
        state.ready.store(true, Ordering::Relaxed);
        assert_eq!(state.stats.events_received.load(Ordering::Relaxed), 0);
        let app = make_app(state);
        let resp = app
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_readyz_not_ready_once_capture_stopped() {
        let state = make_test_state();
        state.ready.store(true, Ordering::Relaxed);
        state.stats.capture_stopped.store(true, Ordering::Relaxed);
        let resp = make_app(state)
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn test_readyz_reports_caught_worker_panics() {
        let state = make_test_state();
        state.ready.store(true, Ordering::Relaxed);
        state.stats.worker_panics.fetch_add(3, Ordering::Relaxed);
        let resp = make_app(state)
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
        assert_eq!(&body[..], b"ready (worker panics caught: 3)");
    }

    /// M1 / M3: restarts and stale Kubernetes metadata are reported, the
    /// agent stays ready (capture goes on).
    #[tokio::test]
    async fn test_readyz_reports_restarts_and_stale_metadata() {
        let state = make_test_state();
        state.ready.store(true, Ordering::Relaxed);
        state.stats.reader_restarts.fetch_add(1, Ordering::Relaxed);
        state
            .stats
            .k8s_metadata_stale
            .store(true, Ordering::Relaxed);
        let resp = make_app(state)
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
        assert_eq!(
            &body[..],
            &b"ready (worker or reader restarts: 1; kubernetes metadata stale: names from \
               the API dropped, pod_filter keeps the pods last seen)"[..]
        );
    }

    #[tokio::test]
    async fn test_metrics_endpoint() {
        let state = make_test_state();
        state.stats.events_received.fetch_add(42, Ordering::Relaxed);
        state
            .stats
            .events_processed
            .fetch_add(40, Ordering::Relaxed);
        state
            .stats
            .active_connections
            .fetch_add(3, Ordering::Relaxed);
        let app = make_app(state);
        let resp = app
            .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("content-type").unwrap(),
            "text/plain; version=0.0.4; charset=utf-8"
        );
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(text.contains("panopticon_events_received_total"));
        assert!(
            text.contains("panopticon_events_received_total 42"),
            "metrics text:\n{}",
            text
        );
        assert!(text.contains("panopticon_events_processed_total 40"));
        assert!(text.contains("panopticon_active_connections 3"));
        assert!(text.contains("panopticon_ringbuf_approx_pending 2"));
    }

    #[tokio::test]
    async fn test_metrics_endpoint_syncs_latest_stats_each_scrape() {
        let state = make_test_state();
        let app = make_app(state.clone());

        state.stats.events_received.fetch_add(10, Ordering::Relaxed);
        state.stats.events_processed.fetch_add(6, Ordering::Relaxed);
        let first = app
            .clone()
            .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let first_body = axum::body::to_bytes(first.into_body(), 1 << 20)
            .await
            .unwrap();
        let first_text = String::from_utf8(first_body.to_vec()).unwrap();
        assert!(
            first_text.contains("panopticon_events_received_total 10"),
            "first metrics text:\n{}",
            first_text
        );
        assert!(first_text.contains("panopticon_ringbuf_approx_pending 4"));

        state.stats.events_received.fetch_add(7, Ordering::Relaxed);
        state.stats.events_processed.fetch_add(7, Ordering::Relaxed);
        let second = app
            .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let second_body = axum::body::to_bytes(second.into_body(), 1 << 20)
            .await
            .unwrap();
        let second_text = String::from_utf8(second_body.to_vec()).unwrap();
        assert!(second_text.contains("panopticon_events_received_total 17"));
        assert!(second_text.contains("panopticon_events_processed_total 13"));
        assert!(second_text.contains("panopticon_ringbuf_approx_pending 4"));
    }

    #[tokio::test]
    async fn test_debug_state_json() {
        let state = make_test_state();
        state
            .stats
            .events_received
            .fetch_add(100, Ordering::Relaxed);
        state
            .stats
            .events_processed
            .fetch_add(90, Ordering::Relaxed);
        state.stats.drops_rate_limit.fetch_add(5, Ordering::Relaxed);
        let app = make_app(state);
        let resp = app
            .oneshot(Request::get("/debug/state").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["events_received"], 100);
        assert_eq!(json["events_processed"], 90);
        assert_eq!(json["worker_count"], 4);
        assert_eq!(json["drops"]["rate_limit"], 5);
        assert_eq!(json["ringbuf_approx_pending"], 10);
    }
}
