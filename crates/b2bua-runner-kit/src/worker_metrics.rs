//! The worker's `/metrics` body: every metric source of a worker, rendered
//! in one fixed order.

use std::sync::Arc;
use std::time::Duration;

use b2bua::capacity::CapacityGate;
use b2bua::loops::WorkerLoops;
use b2bua::metrics::{catalogue, B2buaMetrics, UdpTransportMetrics};
use b2bua::new_calls::NewCallCounts;
use b2bua::overload::OverloadSignal;
use b2bua::repl::Readiness;
use b2bua::B2buaCore;
use metric_catalogue::Catalogue;
use sip_net::link::{self, WorkerLinks};
use sip_net::listeners::{self, Listener};

/// The metric sources of one worker. Clone-cheap: every field shares its
/// counters with the worker that feeds it.
#[derive(Clone)]
pub struct WorkerMetrics {
    /// The core counter set.
    pub core: B2buaMetrics,
    /// The transaction layer's counters.
    pub txn: sip_txn::TransactionMetrics,
    /// The UDP transport and its ingress brake.
    pub udp: UdpTransportMetrics,
    /// The homes that take connections, by their names.
    pub listeners: Arc<[Listener]>,
    /// The links of the front proxies that hold connections, where one does.
    pub links: Option<WorkerLinks>,
    /// The overload signal: the panic-ELU and bucket rungs' inputs, and
    /// X-Overload.
    pub overload: OverloadSignal,
    /// The capacity gate.
    pub capacity: CapacityGate,
    /// The transaction owner and router loops.
    pub loops: WorkerLoops,
    /// How long one turn may run before its loop reads stalled.
    pub loop_stall: Duration,
    /// The worker's readiness: its operator cordon.
    pub readiness: Readiness,
    /// Publishes the call store's and the replication store's map sizes into
    /// their gauges (`b2bua_store_*`, `b2bua_repl_*`); run first at each
    /// render, so they read the maps as they are at the scrape.
    pub sample_maps: MapSampler,
}

/// Publishes a worker's store map sizes into their gauges.
pub type MapSampler = Arc<dyn Fn() + Send + Sync>;

/// Publishes `core`'s call store and replication store map sizes into their
/// gauges (`b2bua_store_*`, `b2bua_repl_*`).
pub(crate) fn sample_maps(core: &B2buaCore) {
    core.sample_gauges();
    if let Some(repl) = core.repl_store() {
        let (bodies, idx, _meta, tomb) = repl.map_lens();
        core.metrics().set_store_map_sizes(bodies as u64, idx as u64, tomb as u64);
    }
}

/// The b2bua worker's `/metrics` catalogue: every family of
/// [`WorkerMetrics::body`] with the allocator's exposition as its extra, in
/// exposition order.
pub const CATALOGUE: Catalogue = Catalogue {
    binary: "b2bua-runner",
    sections: &[
        catalogue::WORKER,
        catalogue::TXN,
        catalogue::UDP,
        sip_net::traffic::FAMILIES,
        listeners::FAMILIES,
        link::families::FAMILIES,
        catalogue::OVERLOAD,
        catalogue::CAPACITY,
        catalogue::LOOPS,
        catalogue::READINESS,
        catalogue::NEW_CALL_OUTCOMES,
        observe::counters::FAMILIES,
        http_net::failures::FAMILIES,
        http_net::backend::metrics::FAMILIES,
        http_net::poison::FAMILIES,
        metric_values::poison::FAMILIES,
        sip_net::poison::FAMILIES,
        crate::poison::FAMILIES,
        poll_watchdog::poison::FAMILIES,
        jemalloc_stats::catalogue::FAMILIES,
    ],
};

impl WorkerMetrics {
    /// The `/metrics` body: the worker's families, the process-wide
    /// observability counters (dropped log lines, trace admission), the
    /// cause-labelled client HTTP failures, the backend clients' counters
    /// (slots, retries, breaker, 5xx closes), the HTTP client's, the metric
    /// rows', the UDP endpoint's, the kit's and the poll watchdog's lock
    /// recoveries, then `extra`
    /// (the allocator's exposition).
    pub fn body(&self, extra: Option<&probe_http::MetricsFn>) -> String {
        let mut text = self.prometheus_text();
        text.push_str(&observe::counters::prometheus_text());
        text.push_str(&http_net::failures::prometheus_text());
        text.push_str(&http_net::backend::metrics::prometheus_text());
        text.push_str(&http_net::poison::prometheus_text());
        text.push_str(&metric_values::poison::prometheus_text());
        text.push_str(&sip_net::poison::prometheus_text());
        text.push_str(&crate::poison::prometheus_text());
        text.push_str(&poll_watchdog::poison::prometheus_text());
        if let Some(extra) = extra {
            text.push_str(&extra());
        }
        text
    }

    /// The worker's families as Prometheus text: core registry, txn backpressure, UDP
    /// transport, connections and messages by peer, the listeners of connections, the links
    /// of the front proxies, overload signal, capacity gate, the loops' stall gauge, the
    /// cordon gauge, then every new call's admission outcome, every rung composed. The
    /// store map gauges are sampled first.
    pub fn prometheus_text(&self) -> String {
        (self.sample_maps)();
        let mut text = self.core.prometheus_text();
        text.push_str(&txn_metrics_text(&self.txn));
        text.push_str(&self.udp.prometheus_text());
        text.push_str(&self.core.traffic().prometheus_text());
        text.push_str(&listeners::prometheus_text(&self.listeners));
        let counted = self.links.as_ref().map(WorkerLinks::counters).unwrap_or_default();
        let holders = self.links.as_ref().map(WorkerLinks::holders).unwrap_or_default();
        text.push_str(&link::families::prometheus_text(counted, &holders));
        text.push_str(&self.overload.prometheus_text());
        text.push_str(&self.capacity.prometheus_text());
        text.push_str(&self.loops.prometheus_text(self.loop_stall));
        text.push_str(&self.readiness.prometheus_text());
        text.push_str(
            &NewCallCounts::read(self.core.new_calls(), &self.txn, Some(self.udp.brake()))
                .prometheus_text(),
        );
        text
    }
}

/// Prometheus text for the transaction layer's families: events-channel
/// depth and capacity, per-class drops and deferrals, the deferred backlog,
/// sweep and forget counts, active transactions, the datagrams it could not
/// parse or send, and the transaction-ladder rungs. The `reason="response"` drop series is the keepalive-response
/// shedding that tears down established dialogs under a new-call burst.
pub fn txn_metrics_text(m: &sip_txn::TransactionMetrics) -> String {
    use sip_txn::catalogue as c;
    use sip_txn::EventQueueClass;
    let mut s = String::new();
    c::ACTIVE_TRANSACTIONS.render_value(&mut s, m.active_transactions());
    c::TIMER_QUEUE_LEN.render_value(&mut s, m.timer_queue_len());
    c::RETRANSMIT_BUF_BYTES.render_value(&mut s, m.retransmit_buf_bytes());
    c::SERVER_FINAL_UNSEEN_BRANCH.render_value(&mut s, m.server_final_unseen_branch());
    c::LATE_2XX_DROPPED.render_value(&mut s, m.late_2xx_dropped());
    c::RESPONSES_OFF_HOME.render_value(&mut s, m.responses_off_home());
    c::RESPONSES_OF_ANOTHER_PEER.render_value(&mut s, m.responses_of_another_peer());
    c::COPIES_OFF_HOME.render_value(&mut s, m.copies_off_home());
    c::VIA_STAMPS_UNWRITTEN.render_value(&mut s, m.via_stamps_unwritten());
    c::PARSE_ERRORS.render_value(&mut s, m.parse_errors());
    c::PARSE_REFUSALS_ANSWERED.render_value(&mut s, m.parse_refusals_answered());
    c::PARSE_REFUSALS_CAPPED.render_value(&mut s, m.parse_refusals_capped());
    c::PARSE_PANICS.render_value(&mut s, m.parse_panics());
    c::TURN_PANICS.render_value(&mut s, m.turn_panics());
    let recoveries = &sip_txn::LOCK_RECOVERIES;
    c::POISONED_LOCK_RECOVERIES.render(&mut s, |series| recoveries.count_at(series.at(0)));
    c::SEND_ERRORS.render_value(&mut s, m.send_errors());
    c::EVENT_QUEUE_DEPTH.render_value(&mut s, m.event_queue_depth());
    c::EVENT_QUEUE_CAPACITY.render_value(&mut s, m.event_queue_capacity());
    c::EVENT_QUEUE_DELAY.render_value(&mut s, m.event_queue_delay().as_millis());
    c::KEEPALIVE_LANE_DROPS.render_value(&mut s, m.keepalive_lane_drops());
    c::UNATTRIBUTED_LANE_DROPS.render_value(&mut s, m.unattributed_lane_drops());
    c::MESSAGE_BUDGET_TRIPS.render_value(&mut s, m.message_budget_trips());
    c::MESSAGE_BUDGET_UNCOUNTED.render_value(&mut s, m.message_budget_uncounted());
    c::MUTED_MESSAGES.render(&mut s, |series| match series.index(&c::MUTED_DIRECTION) {
        0 => m.muted_in(),
        _ => m.muted_out(),
    });
    c::COPIES_PAST_SCHEDULE.render(&mut s, |series| {
        sip_txn::CopyKind::ALL
            .get(series.index(&c::COPY_KIND))
            .map_or(0, |kind| m.copies_past_schedule(*kind))
    });
    let class = |series: &metric_catalogue::Series<'_>| {
        EventQueueClass::ALL.get(series.index(&c::EVENT_QUEUE_CLASS)).copied()
    };
    c::EVENT_QUEUE_DROPS
        .render(&mut s, |series| class(series).map_or(0, |cl| m.event_queue_drops(cl)));
    c::EVENT_QUEUE_DEFERRALS
        .render(&mut s, |series| class(series).map_or(0, |cl| m.event_queue_deferrals(cl)));
    c::EVENT_QUEUE_DEFERRED.render_value(&mut s, m.event_queue_deferred());
    c::DEFERRED_SWEPT.render_value(&mut s, m.deferred_swept());
    c::SWEEP_REAPED.render_value(&mut s, m.sweep_reaped());
    c::UNANSWERED_FORGOTTEN.render_value(&mut s, m.unanswered_forgotten());
    c::RELEASED_UNANSWERED_INVITES_ANSWERED
        .render_value(&mut s, m.released_unanswered_invites_answered());
    c::RELEASED_UNANSWERED_FORGOTTEN.render_value(&mut s, m.released_unanswered_forgotten());
    c::CALL_ATTACH_REFUSED.render_value(&mut s, m.call_attach_refused());
    let rows = m.retransmit_rows().into_iter().map(|row| {
        let mut labels = vec![row.ladder.to_owned(), row.method];
        labels.extend(row.code.map(|code| code.to_string()));
        (labels, row.count)
    });
    c::RETRANSMITS.render_rows(&mut s, rows);
    c::RETRANSMITS_OVERFLOW.render_value(&mut s, m.retransmit_rows_overflowed());
    s
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use b2bua::ingress_brake::IngressBrakeCounters;

    use super::*;

    async fn txn_layer() -> sip_txn::TransactionLayer {
        use sip_net::{BindUdpOpts, SignalingNetwork};
        use sip_net_testkit::SimulatedSignalingNetwork;
        let net = SimulatedSignalingNetwork::new(1);
        let endpoint = net
            .bind_udp(BindUdpOpts::new("127.0.0.1:5070".parse().unwrap(), 64))
            .await
            .expect("bind");
        let parser = Arc::new(sip_message::CustomParser::new());
        let (txn, _events) = sip_txn::TransactionLayer::spawn(
            endpoint,
            parser,
            sip_txn::TransactionConfig::new(Arc::new(sip_txn::IdGen::seeded(1))),
        );
        txn
    }

    fn worker(txn: &sip_txn::TransactionLayer) -> WorkerMetrics {
        let (sampler, _load) = load_shed::simulated();
        let (probe, _system) = b2bua::capacity::simulated();
        let udp = UdpTransportMetrics::new(
            8,
            IngressBrakeCounters::new(),
            Arc::new(|| 0),
            Arc::new(Default::default),
        );
        let pulse = || Arc::new(sip_txn::LoopPulse::new());
        let parked = || tokio::spawn(std::future::pending::<()>()).abort_handle();
        WorkerMetrics {
            core: B2buaMetrics::new(),
            txn: txn.metrics().clone(),
            udp,
            listeners: Arc::default(),
            links: None,
            overload: OverloadSignal::new(Arc::new(sampler)),
            capacity: CapacityGate::new(Arc::new(probe)),
            loops: WorkerLoops::new((pulse(), parked()), (pulse(), parked())),
            loop_stall: Duration::from_secs(5),
            readiness: Readiness::always_ready(),
            sample_maps: Arc::new(|| ()),
        }
    }

    /// The worker's body holds every family of its catalogue exactly as
    /// declared, in catalogue order, every declared label set at 0 before any
    /// event, and no family the catalogue does not declare.
    #[tokio::test]
    async fn the_body_holds_its_catalogue_exactly() {
        let txn = txn_layer().await;
        let jemalloc: probe_http::MetricsFn = Arc::new(jemalloc_stats::prometheus_text);
        let text = worker(&txn).body(Some(&jemalloc));
        if let Err(mismatches) = CATALOGUE.check(&text) {
            panic!("{mismatches:#?}\n{text}");
        }
    }

    /// Undeclared label sets of the semi-open families keep the body
    /// conforming: an extension method, a peer, a non-standard status.
    #[tokio::test]
    async fn observed_undeclared_label_sets_keep_the_body_conforming() {
        let txn = txn_layer().await;
        let w = worker(&txn);
        w.core.record_request("FOO");
        w.core.record_response("INVITE", 299);
        w.core.record_repl_applied("backup", "2", "create");
        w.core.record_retransmit("trigger", "INFO", Some(200));
        w.core.record_peer_failure(
            &"192.0.2.9:5060".parse().unwrap(),
            b2bua::peer_failures::PeerScope::External,
            b2bua::peer_failures::PeerFailureKind::SendFailure,
        );
        let text = w.body(None);
        for line in [
            "b2bua_requests_total{method=\"FOO\"} 1",
            "b2bua_responses_total{method=\"INVITE\",code=\"299\"} 1",
            "b2bua_repl_applied_total{flow=\"backup\",peer=\"2\",op=\"create\"} 1",
            "b2bua_retransmits_total{ladder=\"trigger\",method=\"INFO\",code=\"200\"} 1",
        ] {
            assert!(text.lines().any(|l| l == line), "missing {line:?} in:\n{text}");
        }
        for family in CATALOGUE.families().filter(|f| !f.name.starts_with("jemalloc_")) {
            if family.name.starts_with("process_") {
                continue;
            }
            if let Err(mismatch) = family.check(&text) {
                panic!("{mismatch}\n{text}");
            }
        }
    }

    /// `b2bua_cordoned` reads the operator's cordon at each scrape.
    #[tokio::test]
    async fn the_cordon_gauge_follows_the_cordon() {
        let txn = txn_layer().await;
        let w = worker(&txn);
        let gauge = |w: &WorkerMetrics| {
            let text = w.prometheus_text();
            text.lines().find(|l| l.starts_with("b2bua_cordoned ")).map(str::to_owned)
        };
        assert_eq!(gauge(&w).as_deref(), Some("b2bua_cordoned 0"));
        w.readiness.cordon().unwrap();
        assert_eq!(gauge(&w).as_deref(), Some("b2bua_cordoned 1"));
        w.readiness.uncordon().unwrap();
        assert_eq!(gauge(&w).as_deref(), Some("b2bua_cordoned 0"));
    }

    /// The deferred-backlog and lifetime series of the transaction layer are
    /// on the first scrape, at 0, so a dashboard or probe reads a value from
    /// startup.
    #[tokio::test]
    async fn the_txn_deferred_backlog_series_are_published_at_zero_from_startup() {
        let txn = txn_layer().await;
        let text = txn_metrics_text(txn.metrics());
        for line in [
            "b2bua_txn_event_queue_deferred 0",
            "b2bua_txn_event_queue_deferred_total{reason=\"request_invite\"} 0",
            "b2bua_txn_event_queue_drops_total{reason=\"request_invite\"} 0",
            "b2bua_txn_deferred_swept_total 0",
            "b2bua_txn_sweep_reaped_total 0",
        ] {
            assert!(text.lines().any(|l| l == line), "missing {line:?} in:\n{text}");
        }
        assert!(
            !text.contains("b2bua_txn_deferred_refused_total"),
            "a backlog refusal is a new-call count"
        );
    }
}
