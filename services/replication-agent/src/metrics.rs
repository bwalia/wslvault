//! Prometheus metrics for the replication-agent.

use axum::response::IntoResponse;
use prometheus::{Encoder, Gauge, GaugeVec, IntCounterVec, Opts, Registry, TextEncoder};

lazy_static::lazy_static! {
    static ref REGISTRY: Registry = Registry::new();

    pub static ref REPLICATION_LAG_MS: GaugeVec = GaugeVec::new(
        Opts::new("vault_replication_lag_ms", "Replication lag in milliseconds"),
        &["source_region", "dest_region"]
    ).unwrap();

    pub static ref EVENTS_APPLIED: IntCounterVec = IntCounterVec::new(
        Opts::new("vault_replication_events_applied_total", "Total replication events applied"),
        &["region", "status"]
    ).unwrap();

    /// Completed polls per peer. Without this a flat lag gauge is ambiguous:
    /// it could mean "caught up" or "the agent stopped polling entirely".
    pub static ref POLLS_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new(
            "vault_replication_polls_total",
            "Completed replication polls, by peer region"
        ),
        &["peer_region"]
    ).expect("valid metric definition");

    pub static ref CONFLICTS_TOTAL: IntCounterVec = IntCounterVec::new(
        Opts::new("vault_replication_conflicts_total", "Total replication conflicts"),
        &["region", "resolution"]
    ).unwrap();

    /// Events from a peer that failed to apply and wait in
    /// system.replication_parked. Non-zero for long means one never will.
    pub static ref PARKED_EVENTS: GaugeVec = GaugeVec::new(
        Opts::new(
            "vault_replication_parked_events",
            "Events from a peer waiting to be retried after failing to apply"
        ),
        &["peer_region"]
    ).expect("valid metric definition");

    /// 1 while replication from a peer is halted (system.region_sequences
    /// halted_reason), until an operator resets it.
    pub static ref PEER_HALTED: GaugeVec = GaugeVec::new(
        Opts::new(
            "vault_replication_peer_halted",
            "1 while replication from a peer is halted awaiting an operator"
        ),
        &["peer_region"]
    ).expect("valid metric definition");

    /// 1 while this region holds a peer's stream at a tenant erasure, because
    /// that peer's agent predates 051 and would skip it.
    pub static ref PEER_HELD: GaugeVec = GaugeVec::new(
        Opts::new(
            "vault_replication_peer_held",
            "1 while a peer's stream is held at a tenant erasure until its agent is rolled forward"
        ),
        &["peer_region"]
    ).expect("valid metric definition");

    /// Per peer that has read from here: how old the next event it has to
    /// read is, 0 when it has read all it can be served. The outbox stops
    /// keeping events for a peer whose position has not moved for 14 days
    /// (057); alert well before then.
    pub static ref PEER_UNREAD_SECONDS: GaugeVec = GaugeVec::new(
        Opts::new(
            "vault_replication_peer_unread_seconds",
            "Age of the next outbox event a peer has to read, 0 when it is caught up"
        ),
        &["peer_region"]
    ).expect("valid metric definition");

    /// 1 for a peer whose position the outbox has been pruned past: it is
    /// refused, and halts, until an operator resets its cursor.
    pub static ref PEER_PRUNED_PAST: GaugeVec = GaugeVec::new(
        Opts::new(
            "vault_replication_peer_pruned_past",
            "1 when the outbox has been pruned past a peer's position"
        ),
        &["peer_region"]
    ).expect("valid metric definition");

    /// Versions a peer's delete or destroy named that match no version here
    /// (applier.rs `local_versions`). Rising steadily means the regions'
    /// histories differ: a version this region holds under another number
    /// stays readable here after the peer deleted it.
    pub static ref VERSION_REFS_UNMATCHED: IntCounterVec = IntCounterVec::new(
        Opts::new(
            "vault_replication_version_refs_unmatched_total",
            "Versions named by a peer's secret delete or destroy that match none here"
        ),
        &["source_region", "event_type"]
    ).expect("valid metric definition");

    /// How long the oldest committed outbox event has been held back from
    /// peers by an older transaction still running in this Postgres cluster.
    /// Peers see such a hold as "caught up", so this is where it shows.
    pub static ref OUTBOX_HELD_SECONDS: Gauge = Gauge::with_opts(Opts::new(
        "vault_replication_outbox_held_seconds",
        "Age of the oldest outbox event held back by an open transaction"
    )).expect("valid metric definition");
}

/// Registers all replication-agent metrics with the process registry.
///
/// Call once during startup. Errors (e.g. a duplicate registration if called
/// twice) are logged rather than panicking the service, so a metrics setup
/// mistake never brings down the data path.
pub fn register_metrics() {
    let collectors: [(&str, Box<dyn prometheus::core::Collector>); 11] = [
        (
            "vault_replication_lag_ms",
            Box::new(REPLICATION_LAG_MS.clone()),
        ),
        (
            "vault_replication_events_applied_total",
            Box::new(EVENTS_APPLIED.clone()),
        ),
        (
            "vault_replication_conflicts_total",
            Box::new(CONFLICTS_TOTAL.clone()),
        ),
        (
            "vault_replication_polls_total",
            Box::new(POLLS_TOTAL.clone()),
        ),
        (
            "vault_replication_parked_events",
            Box::new(PARKED_EVENTS.clone()),
        ),
        (
            "vault_replication_peer_halted",
            Box::new(PEER_HALTED.clone()),
        ),
        (
            "vault_replication_outbox_held_seconds",
            Box::new(OUTBOX_HELD_SECONDS.clone()),
        ),
        ("vault_replication_peer_held", Box::new(PEER_HELD.clone())),
        (
            "vault_replication_peer_unread_seconds",
            Box::new(PEER_UNREAD_SECONDS.clone()),
        ),
        (
            "vault_replication_peer_pruned_past",
            Box::new(PEER_PRUNED_PAST.clone()),
        ),
        (
            "vault_replication_version_refs_unmatched_total",
            Box::new(VERSION_REFS_UNMATCHED.clone()),
        ),
    ];
    for (name, collector) in collectors {
        if let Err(e) = REGISTRY.register(collector) {
            tracing::warn!(metric = name, error = %e, "failed to register metric");
        }
    }
}

/// Serve Prometheus metrics as text.
///
/// Runs on every scrape, so encoding failures return an empty body instead of
/// panicking the request handler.
pub async fn metrics_handler() -> impl IntoResponse {
    let encoder = TextEncoder::new();
    let metric_families = REGISTRY.gather();
    let mut buffer = Vec::new();
    if let Err(e) = encoder.encode(&metric_families, &mut buffer) {
        tracing::error!(error = %e, "failed to encode prometheus metrics");
        return String::new();
    }
    String::from_utf8(buffer).unwrap_or_else(|e| {
        tracing::error!(error = %e, "prometheus metrics were not valid UTF-8");
        String::new()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The three original metrics were registered and wired to /metrics, but
    /// nothing ever wrote to them — so the endpoint returned HTTP 200 with an
    /// empty body and multi-region replication had no observability at all.
    /// A Vec metric emits nothing until a label set is touched, so registration
    /// alone proves nothing; this asserts real output.
    #[test]
    fn metrics_render_once_populated() {
        register_metrics();

        REPLICATION_LAG_MS
            .with_label_values(&["region-b", "region-a"])
            .set(21.0);
        EVENTS_APPLIED
            .with_label_values(&["region-b", "applied"])
            .inc();
        EVENTS_APPLIED
            .with_label_values(&["region-b", "failed"])
            .inc();
        POLLS_TOTAL.with_label_values(&["region-b"]).inc();
        CONFLICTS_TOTAL
            .with_label_values(&["region-b", "manual_review"])
            .inc();
        PARKED_EVENTS.with_label_values(&["region-b"]).set(1.0);
        PEER_HALTED.with_label_values(&["region-b"]).set(0.0);
        PEER_HELD.with_label_values(&["region-b"]).set(0.0);
        OUTBOX_HELD_SECONDS.set(3.0);
        PEER_UNREAD_SECONDS
            .with_label_values(&["region-b"])
            .set(0.0);
        PEER_PRUNED_PAST.with_label_values(&["region-b"]).set(0.0);

        let mut buf = Vec::new();
        TextEncoder::new()
            .encode(&REGISTRY.gather(), &mut buf)
            .expect("metrics encode");
        let out = String::from_utf8(buf).expect("utf8 metrics");

        for name in [
            "vault_replication_lag_ms",
            "vault_replication_events_applied_total",
            "vault_replication_polls_total",
            "vault_replication_conflicts_total",
            "vault_replication_parked_events",
            "vault_replication_peer_halted",
            "vault_replication_outbox_held_seconds",
            "vault_replication_peer_held",
            "vault_replication_peer_unread_seconds",
            "vault_replication_peer_pruned_past",
        ] {
            assert!(out.contains(name), "{name} missing from /metrics output");
        }
        assert!(
            out.contains(r#"region="region-b""#),
            "per-peer label missing: a mesh-wide gauge cannot be read per peer"
        );
    }
}
