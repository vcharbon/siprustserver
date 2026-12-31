//! The dead notice (ADR-0050 §3): each dead verdict of the proxy's health
//! view is told to every other `Alive` or `Slow` worker, on an out-of-dialog
//! OPTIONS carrying `X-Worker-Dead` signed with the cluster key, and itself
//! signed as a liveness probe is, so the worker takes it on its keepalive
//! lane. A worker that
//! turns `Alive` from `Slow` is told every verdict standing then
//! ([`WorkerRegistry::read_dead_now`]), so a survivor slow at a death never
//! stays unaware of it (ADR-0069). A worker that backs
//! the dead one's calls takes over those with work in flight at once, as the
//! proxy now routes the dead worker's traffic to it (ADR-0047 D1).
//!
//! The verdict is the registry's ([`WorkerRegistry::read_dead`]): a turn to
//! `Dead` of the health view, whatever wrote it, the probe's misses in a runner
//! or a harness's health write in a test. A membership departure and a
//! readiness flip are no verdict. Each notice names this
//! process's incarnation, drawn at start, and a number above every notice it
//! told before; no clock is stated, so a worker whose clock stands apart from
//! the proxy's takes it all the same. Each notice is one non-INVITE client
//! transaction, retransmitted on Timer E until it is answered or Timer F ends it; the
//! answer is the worker's ordinary OPTIONS report, read by the probe only.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use call::TxnKind;
use sip_ids::SigningKey;
use sip_message::dead_notice::{DeadNotice, X_WORKER_DEAD};
use sip_message::generators::{
    generate_out_of_dialog_request, GenerateOutOfDialogRequestOpts, OutOfDialogMethod,
};
use sip_message::header::{self, Uri, Via};
use sip_message::parser::custom::CustomParser;
use sip_message::probe_signature::X_PROBE_SIGNATURE;
use sip_message::{SipHeader, SipRequest, SipStr};
use sip_net::UdpEndpoint;
use sip_txn::{IdGen, TransactionConfig, TransactionLayer, TransactionLayerClosed};
use tokio::sync::broadcast;
use tokio::sync::broadcast::error::RecvError;

use super::stated_host::stated_host;
use crate::observability::ProxyMetrics;
use crate::registry::{WorkerEntry, WorkerId, WorkerRegistry};

/// The sender of dead notices. Owns a UAC endpoint of its own.
pub struct DeadNotifier {
    txn: TransactionLayer,
    events: sip_txn::TransactionEvents,
    host: String,
    port: u16,
    registry: Arc<dyn WorkerRegistry>,
    verdicts: broadcast::Receiver<WorkerId>,
    recoveries: broadcast::Receiver<WorkerId>,
    key: SigningKey,
    id_gen: Arc<IdGen>,
    /// This process's incarnation, drawn at start, which every notice names.
    incarnation: u64,
    /// The number of the last notice told.
    told: AtomicU64,
}

impl DeadNotifier {
    /// Must be called within a tokio runtime (it spawns the transaction-layer
    /// owner task over `endpoint`). Every verdict from now on is told.
    /// `parser` is the process's ingress parser. The incarnation every
    /// notice names is drawn from `id_gen`.
    pub fn new(
        endpoint: Box<dyn UdpEndpoint>,
        parser: CustomParser,
        registry: Arc<dyn WorkerRegistry>,
        key: SigningKey,
        id_gen: Arc<IdGen>,
    ) -> Self {
        let local = endpoint.local_addr();
        let (txn, events) = TransactionLayer::spawn(
            endpoint,
            Arc::new(parser),
            TransactionConfig::new(id_gen.clone()),
        );
        let verdicts = registry.read_dead();
        let recoveries = registry.read_recovered();
        Self {
            txn,
            events,
            host: stated_host(local),
            port: local.port(),
            registry,
            verdicts,
            recoveries,
            key,
            incarnation: id_gen.draw(),
            id_gen,
            told: AtomicU64::new(0),
        }
    }

    /// Counts the turns that panic under a notice as
    /// `sip_proxy_txn_turn_panics_total`; without it they are not counted.
    pub fn with_metrics(self, metrics: &ProxyMetrics) -> Self {
        metrics.watch_notifier(self.txn.metrics());
        self
    }

    /// Tell every verdict until the transaction layer or the registry closes
    /// (spawn it; abort to stop), and tell a worker turning `Alive` from `Slow`
    /// every verdict standing then. A reader that lags tells every ordinal a
    /// verdict may stand on now ([`WorkerRegistry::read_dead_now`]) to every
    /// worker serving its dialogs.
    pub async fn run(mut self) {
        loop {
            tokio::select! {
                verdict = self.verdicts.recv() => {
                    let told = match verdict {
                        Ok(dead) => self.tell(&dead).await,
                        Err(RecvError::Lagged(_)) => self.tell_every_dead().await,
                        Err(RecvError::Closed) => return,
                    };
                    if told.is_err() {
                        return;
                    }
                }
                recovered = self.recoveries.recv() => {
                    let told = match recovered {
                        Ok(worker) => self.retell(&worker).await,
                        Err(RecvError::Lagged(_)) => self.tell_every_dead().await,
                        Err(RecvError::Closed) => return,
                    };
                    if told.is_err() {
                        return;
                    }
                }
                ev = self.events.recv() => if ev.is_none() {
                    return;
                },
            }
        }
    }

    async fn tell_every_dead(&self) -> Result<(), TransactionLayerClosed> {
        for id in self.registry.read_dead_now() {
            self.tell(&id).await?;
        }
        Ok(())
    }

    /// Tell every other `Alive` or `Slow` worker, routed or not, that `dead`
    /// is read dead now.
    async fn tell(&self, dead: &str) -> Result<(), TransactionLayerClosed> {
        let Some(value) = self.notice_value(dead) else { return Ok(()) };
        tracing::info!(node = observe::node(), worker = dead, "dead verdict told to the workers");
        for w in self.registry.probed() {
            if w.id == dead || !w.serves_dialogs() {
                continue;
            }
            self.send(&w, &value).await?;
        }
        Ok(())
    }

    /// Tell `worker`, just turned `Alive` from `Slow`, every verdict standing
    /// now but its own.
    async fn retell(&self, worker: &str) -> Result<(), TransactionLayerClosed> {
        let Some(w) = self.registry.probed().into_iter().find(|w| w.id == worker) else {
            return Ok(());
        };
        for dead in self.registry.read_dead_now() {
            if dead == worker {
                continue;
            }
            let Some(value) = self.notice_value(&dead) else { continue };
            tracing::info!(
                node = observe::node(),
                worker = %dead,
                to = worker,
                "dead verdict told again to a worker read alive again"
            );
            self.send(&w, &value).await?;
        }
        Ok(())
    }

    /// The signed `X-Worker-Dead` value telling `dead` is read dead now,
    /// numbered past every notice told before it; `None` where the ordinal
    /// makes no header.
    fn notice_value(&self, dead: &str) -> Option<String> {
        let seq = self.told.fetch_add(1, Ordering::Relaxed) + 1;
        let notice = DeadNotice { ordinal: dead.to_string(), proxy: self.incarnation, seq };
        let fields = notice.signed_fields();
        let signature = self.key.sign(&fields.each_ref().map(Vec::as_slice));
        let value = notice.header_value(&signature);
        if value.is_none() {
            tracing::warn!(worker = dead, "dead notice not sent: the ordinal makes no header");
        }
        value
    }

    async fn send(&self, w: &WorkerEntry, value: &str) -> Result<(), TransactionLayerClosed> {
        let Some(dst) = w.address.to_socket_addr() else { return Ok(()) };
        let Some(req) = self.build_options(w, value) else { return Ok(()) };
        self.txn.send_request(req, dst, TxnKind::NonInvite).await?;
        Ok(())
    }

    /// The OPTIONS carrying the notice `value` to `w`, signed over its
    /// Call-ID as a probe; `None` where its address does not make one.
    fn build_options(&self, w: &WorkerEntry, value: &str) -> Option<SipRequest> {
        let branch = self.id_gen.new_branch();
        let tag = self.id_gen.new_tag();
        let call_id = format!("dead-notice-{branch}@{}", self.host);
        let signed = sip_txn::probe_signature_value(&self.key, &call_id);
        generate_out_of_dialog_request(
            OutOfDialogMethod::Options,
            &GenerateOutOfDialogRequestOpts {
                request_uri: Some(
                    Uri::sip(SipStr::owned(&w.address.host)).with_port(w.address.port),
                ),
                call_id,
                from: Some(
                    header::From::from_uri(Uri::sip_user(
                        SipStr::from_static("proxy"),
                        SipStr::owned(&self.host),
                    ))
                    .with_tag(SipStr::owned(&tag)),
                ),
                to: Some(header::To::from_uri(
                    Uri::sip_user(SipStr::from_static("worker"), SipStr::owned(&w.address.host))
                        .with_port(w.address.port),
                )),
                cseq: 1,
                via: Some(
                    Via::udp(SipStr::owned(&self.host), self.port)
                        .with_branch(SipStr::owned(&branch))
                        .requesting_rport(),
                ),
                contact: Some(header::Contact::from_uri(
                    Uri::sip_user(SipStr::from_static("proxy"), SipStr::owned(&self.host))
                        .with_port(self.port),
                )),
                max_forwards: Some(70),
                extra_headers: vec![
                    SipHeader::new(X_WORKER_DEAD, value.to_string()),
                    SipHeader::new(X_PROBE_SIGNATURE, signed),
                ],
                ..Default::default()
            },
        )
        .inspect_err(|e| {
            tracing::warn!(worker = %w.id, error = %e, "dead notice not sent: its address makes no OPTIONS");
        })
        .ok()
    }
}

#[cfg(test)]
mod tests;
