//! `AgentBinder` — a **`Send`** agent factory for the load-test driver.
//!
//! # Why this exists
//!
//! [`Harness`](crate::Harness) is the fluent session most tests use, but it is
//! **`!Send`**: it holds `Rc<RefCell<…>>` (the `allow_violation` set and the
//! anchor list) plus the Drop-time RFC panic gate. That is fine for a
//! `#[tokio::test]` that drives one call on one task, but a *load* generator must
//! run thousands of calls concurrently on a multi-threaded runtime — which only
//! accepts `Send` futures.
//!
//! The key asymmetry: only the `Harness` *wrapper* is `!Send`. The [`Agent`] it
//! hands out holds only `Send` fields (`Arc` endpoint + id source), and the
//! recording machinery underneath ([`Recorder`], the recording decorator) is all
//! `Arc<Mutex<…>>` — also `Send`. So `AgentBinder` reproduces the load-bearing
//! half of `Harness::build` (recorder + the RFC-contract-wrapped network +
//! `Agent` construction) **without** the `Rc` fields and the panic gate, yielding
//! a `Send + Sync` factory.
//!
//! Each load call constructs its own short-lived binder (so the recording buffer
//! is freed when the binder drops at call end — flat memory) and decides at
//! construction whether to **record**: a sampled call wraps its network in the
//! recording + RFC-audit decorators so its callflow can be projected to HTML;
//! the unsampled majority binds the raw network directly, for zero per-call
//! recording overhead. See `loadgen::report` for the sampling gate.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// One Test-case check verdict projected into a sampled callflow page — the
/// dependency-light mirror of the e2e check engine's `CheckVerdict` (the engine
/// lives in `e2e-model`, which depends on this crate, so the binder renders
/// from this data shape instead). Rendered in the page's anomaly list, PASS and
/// FAIL alike (`passed` maps onto the anomaly's advisory flag).
#[derive(Debug, Clone)]
pub struct CheckNote {
    /// `check <on> <field>` — the anomaly's rule id column.
    pub name: String,
    /// The verdict's human-readable detail (what matched / why it failed).
    pub detail: String,
    pub passed: bool,
}

use layer_harness::{NetworkTag, Recorder, RunContext, TransportKind};
use sip_clock::Clock;
use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::{with_all_contracts, ScopedAuditOptions, SimulatedSignalingNetwork};

use rfc_rules::loss::Explanation;

mod media;

use crate::agent::{decide_rr_fold, Agent, Ids};
use crate::dialogs::{
    AheadOfFinal, DialogJudge, DialogJudging, DialogOptIns, LaneLosses, LossVantage,
};

mod judge_state;
pub use judge_state::JudgeState;

/// A refusal one of a load call's UAs gave a request its lane's losses
/// explain, which the system under test may relay to another side of the
/// call as the failure of that side's request (ADR-0071).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LossRefusal {
    /// The refusing UA's callee leg; `None` for the caller.
    pub leg: Option<String>,
    pub method: String,
    pub code: u16,
    /// The loss explanation that excused the request it refuses.
    pub explained: Explanation,
    /// The lane's place in its loss facts' order as the refusal left.
    pub placed: u64,
}

/// The result of applying the structural waivers to a sampled call's audit
/// (ADR-0024 §6): the surviving findings plus a per-waiver "did it filter
/// anything" mask aligned to the input scopes — the load driver buckets the
/// findings by rule id and folds `used` into the per-CAMPAIGN unused gate.
pub struct WaiverOutcome {
    pub findings: Vec<sip_net_testkit::RfcFinding>,
    pub used: Vec<bool>,
}

/// A `Send + Sync` factory that binds [`Agent`]s on a recording-wrapped (or, when
/// not recording, raw) network — the load-driver analogue of
/// [`Harness`](crate::Harness) minus the `!Send` `Rc` state and the Drop-time panic gate.
pub struct AgentBinder {
    /// The network agents bind on: the RFC-contract + recording decorator stack
    /// when recording, else the raw network (zero overhead).
    network: Arc<dyn SignalingNetwork>,
    /// Present only when recording — the handle to snapshot the trace.
    recording: Option<sip_net_testkit::RecordingSignalingNetwork>,
    /// Present only when recording — the lane registry + event channel owner.
    recorder: Option<Recorder>,
    ids: Arc<Ids>,
    recv_timeout: Duration,
    /// The dialog judge of every agent bound, with the agent's address, for
    /// the call's verdicts.
    judges: std::sync::Mutex<Vec<(Arc<DialogJudge>, SocketAddr)>>,
    /// The call's loss facts the judges explain verdicts from, and what they
    /// read of a request reaching the SUT ahead of its UA's own final, once
    /// [`judge_losses`](Self::judge_losses) set them.
    losses: std::sync::Mutex<Option<(Arc<dyn LaneLosses>, AheadOfFinal)>>,
}

impl AgentBinder {
    /// Build a binder over a **real** UDP network — the load driver's production
    /// mode, driving an external SUT (the kind cluster VIP). `clock` is the
    /// process-wide shared clock (created ONCE at startup, not per call), so every
    /// call's recording sits on one monotonic-anchored axis. `record` selects
    /// whether this call's trace is captured. `recv_timeout` is real latency, so
    /// set it wide.
    pub fn real(clock: Clock, recv_timeout: Duration, record: bool) -> Self {
        Self::with_network(
            Arc::new(sip_net::RealSignalingNetwork::new()),
            clock,
            TransportKind::Live,
            recv_timeout,
            record,
        )
    }

    /// Build a binder over a caller-supplied network tagged `Live` — the load
    /// driver's mux mode (the network is a per-call `MuxNetwork`). `clock` is the
    /// shared process-wide clock (see [`real`](Self::real)); the driver passes the
    /// same instance for every call so all timelines share one axis. `record` applies the existing recording layer on top.
    pub fn mux(
        network: Arc<dyn SignalingNetwork>,
        clock: Clock,
        recv_timeout: Duration,
        record: bool,
    ) -> Self {
        Self::with_network(network, clock, TransportKind::Live, recv_timeout, record)
    }

    /// Build a binder over a fresh in-memory simulated network (deterministic
    /// timestamps via [`Clock::test_at`]) — for the load driver's own fake-network
    /// smoke test. NOTE: to drive an in-process SUT the binder and the SUT must
    /// share ONE network instance; use [`with_network`](Self::with_network) with
    /// the SUT's network for that. This convenience binds an isolated fabric
    /// (agents can only talk to each other).
    pub fn fake(transit_delay_ms: u64, recv_timeout: Duration, record: bool) -> Self {
        Self::with_network(
            Arc::new(SimulatedSignalingNetwork::new(transit_delay_ms.max(1))),
            Clock::test_at(0),
            TransportKind::Fake,
            recv_timeout,
            record,
        )
    }

    /// Build a binder over a **caller-supplied** simulated network + clock,
    /// tagged `Fake` — the seam the fake smoke test uses to bind agents on the
    /// SAME `SimulatedSignalingNetwork` an in-process `B2buaSut` runs on (so the
    /// test does not need to name `TransportKind` itself).
    pub fn shared_fake(
        network: Arc<dyn SignalingNetwork>,
        clock: Clock,
        recv_timeout: Duration,
        record: bool,
    ) -> Self {
        Self::with_network(network, clock, TransportKind::Fake, recv_timeout, record)
    }

    /// Core constructor over a **caller-supplied** network + clock — the seam that
    /// lets the fake smoke test bind agents on the SAME `SimulatedSignalingNetwork`
    /// an in-process `B2buaSut` runs on (a separate instance is an isolated fabric
    /// they can't talk across). Mirrors
    /// [`Harness::with_network_and_clock`](crate::Harness::with_network_and_clock).
    pub fn with_network(
        network: Arc<dyn SignalingNetwork>,
        clock: Clock,
        transport_kind: TransportKind,
        recv_timeout: Duration,
        record: bool,
    ) -> Self {
        let ids = Arc::new(Ids::new());
        if !record {
            return Self {
                network,
                recording: None,
                recorder: None,
                ids,
                recv_timeout,
                judges: Default::default(),
                losses: Default::default(),
            };
        }
        // Recording path: wrap the raw network in the recorder + the default RFC
        // 3261/3262/3264 wire-invariant suite, exactly as `Harness::build` does,
        // so a sampled call's trace can be projected and RFC-audited.
        let recorder = Recorder::with_clock(transport_kind, clock);
        let audit_opts = ScopedAuditOptions {
            cross_message_rules: sip_net_testkit::rfc_cross_message_rules(),
            ..Default::default()
        };
        let wrapped = with_all_contracts(
            network,
            recorder.clone(),
            RunContext::TestWithRecorder,
            audit_opts,
            true,
        );
        Self {
            network: wrapped.network,
            recording: Some(wrapped.recording),
            recorder: Some(recorder),
            ids,
            recv_timeout,
            judges: Default::default(),
            losses: Default::default(),
        }
    }

    /// Re-seed the shared branch/tag/Call-ID counter — MANDATORY against a real,
    /// stateful, shared SUT (the cluster), where reusing identifiers across runs
    /// makes the SUT's transaction layer absorb the new INVITE as a retransmit
    /// (RFC 3261 §17.2.3 / §8.1.1.4). See
    /// [`Harness::seed_ids`](crate::Harness::seed_ids).
    pub fn seed_ids(&self, seed: u64) {
        self.ids.seed(seed);
    }

    /// Carry `nonce` (a run id: letters, digits and `.`, `_`, `+`, `-`) in
    /// every Call-ID this binder's agents mint, so two runs never share one.
    pub fn call_id_nonce(&self, nonce: &str) {
        self.ids.set_nonce(nonce);
    }

    /// Let the dialog judge of every agent bound, before and after, explain
    /// its verdicts from `lane`, the call's loss facts, and read from `ahead`
    /// whether a request its UA sent reached the SUT ahead of the UA's own
    /// final: the call's loss model drops and holds copies the judge never
    /// sees.
    pub fn judge_losses(&self, lane: Arc<dyn LaneLosses>, ahead: AheadOfFinal) {
        for (judge, addr) in self.judges.lock().unwrap().iter() {
            judge.explain_losses(LossVantage::new(*addr, lane.clone()), ahead.clone());
        }
        *self.losses.lock().unwrap() = Some((lane, ahead));
    }

    /// A handle on the dialog judges of the agents bound so far, which
    /// outlives the binder.
    pub fn judge_state(&self) -> JudgeState {
        JudgeState { judges: self.judges() }
    }

    /// The dialog judges of the agents bound so far.
    fn judges(&self) -> Vec<Arc<DialogJudge>> {
        self.judges.lock().unwrap().iter().map(|(judge, _)| judge.clone()).collect()
    }

    /// What reads the loss facts of this call's recording
    /// ([`rfc_rules::loss`]) as they stand when it runs, and outlives the
    /// binder; `None` when the call was not sampled.
    pub fn recorded_loss_facts(
        &self,
    ) -> Option<impl Fn() -> rfc_rules::loss::LossFacts + Send + Sync + 'static> {
        let channel = self.recording.as_ref()?.channel();
        Some(move || sip_net_testkit::recorded_loss_facts(&channel.snapshot()))
    }

    /// Whether this binder records (the call was sampled).
    pub fn is_recording(&self) -> bool {
        self.recording.is_some()
    }

    /// Bind a named UA at `addr` — the load-driver analogue of
    /// [`Harness::agent`](crate::Harness). Role-tagged `{Uac, Uas}` (a test UA
    /// originates and answers, never proxies). Bind with port `0` to let the OS
    /// assign a free port against a real network, then read [`Agent::addr`].
    /// Panics on a bad address or a refused bind; [`try_agent`](Self::try_agent)
    /// is the fallible form.
    pub async fn agent(&self, name: impl Into<String>, addr: &str) -> Agent {
        let requested: SocketAddr =
            addr.parse().unwrap_or_else(|e| panic!("bad addr {addr:?}: {e}"));
        self.try_agent(name, requested)
            .await
            .unwrap_or_else(|e| panic!("bind {requested} failed: {e}"))
    }

    /// [`agent`](Self::agent) returning the network's refusal instead of
    /// panicking — the load driver counts a refused bind (a correlation key
    /// already held by a concurrent call) as a rejected call.
    pub async fn try_agent(
        &self,
        name: impl Into<String>,
        requested: SocketAddr,
    ) -> Result<Agent, sip_net::BindError> {
        let name = name.into();
        let roles = HashSet::from([sip_net::UaRole::Uac, sip_net::UaRole::Uas]);
        let ep = self
            .network
            .bind_udp(BindUdpOpts::new(requested, 64).with_roles(roles).with_lane_label(&name))
            .await?;
        // A port-`0` bind means "whichever port is free". The UA advertises
        // itself in Via and Contact and the recorder keys its lane on the same
        // socket, so both take the port the OS actually gave it — which is why
        // the lane is registered AFTER the bind, not before.
        let addr = if requested.port() == 0 { ep.local_addr() } else { requested };
        // Per-logical-endpoint sub-lane: load agents may SHARE a
        // mux socket (callee + alt legs), so each registers — and binds — under
        // `ip:port#<name>` instead of colliding on the socket's lane. The
        // projector groups sub-lanes under their shared `ip:port` header.
        if let Some(recorder) = &self.recorder {
            recorder.register_lane_keyed(
                format!("{addr}#{name}"),
                addr,
                name.clone(),
                NetworkTag::Ext,
            );
        }
        let dialogs = Arc::new(DialogJudge::new(
            name.clone(),
            DialogOptIns::default(),
            DialogJudging::Harness,
        ));
        if let Some((lane, ahead)) = self.losses.lock().unwrap().clone() {
            dialogs.explain_losses(LossVantage::new(addr, lane), ahead);
        }
        self.judges.lock().unwrap().push((dialogs.clone(), addr));
        Ok(Agent {
            uri: format!("sip:{name}@{}", addr.ip()),
            rr_fold: decide_rr_fold(&name),
            dialogs,
            name,
            addr,
            ep: Arc::from(ep),
            ids: self.ids.clone(),
            recv_timeout: self.recv_timeout,
            // Load lane stays on the RAW wire surface: `loadgen::mux::CallTxns`
            // already owns retransmit dedup ahead of the agent, and a second
            // (differently-keyed) dedup here would silently change load
            // semantics. Hop-ACK ownership (§17.1.1.3) is independent of the
            // view and applies here too — a load body that rejects an INVITE
            // never trips over the hop ACK.
            txn: Arc::new(crate::absorption::Absorption::raw_wire()),
            two_xx_acks: Arc::default(),
            holdback: Arc::default(),
            steps: crate::agent::StepCounter::default(),
            answers_as: crate::Party::Callee,
            serves: sip_message::generators::B2BUA_ALLOW,
            advertised: Arc::default(),
            arrivals: None,
            voice: crate::agent::AgentVoice::NONE,
            decoration: Default::default(),
            contact_form: Default::default(),
            sessions: None,
        })
    }

    /// Render this call's recorded trace as a standalone callflow HTML page
    /// (`None` if the call was not sampled). Projects the recording through the
    /// SAME path the harness report uses (`to_sip_entries` → `sip_doc` →
    /// `seq_report::render_html`), so a sampled load call's flow renders exactly
    /// like a functional-test callflow.
    /// `banner` is an always-shown per-call context line (the resolved binding —
    /// the actual From/To used — on the load surface); it renders in the page
    /// header on PASS and FAIL alike. `detail` is the call's failure reason (the
    /// [`StepError`](crate::StepError)/outcome string); when present on a NOT-passed call it is
    /// surfaced in the rendered page so the sampled callflow explains WHY it
    /// failed, not merely that it did.
    /// `checks` are the call's Test-case check verdicts (PASS and FAIL), each
    /// rendered as an entry in the page's anomaly list; pass `&[]` when the call
    /// carries no case checks.
    pub fn render_html(
        &self,
        title: &str,
        passed: bool,
        banner: Option<&str>,
        detail: Option<&str>,
        checks: &[CheckNote],
    ) -> Option<String> {
        let doc = self.seq_doc(title, passed, banner, detail, checks)?;
        Some(seq_report::render_html(&doc))
    }

    /// Render this call's recorded trace as an SVG sequence diagram (`None` if not
    /// sampled).
    pub fn render_svg(&self, title: &str, passed: bool) -> Option<String> {
        let doc = self.seq_doc(title, passed, None, None, &[])?;
        Some(seq_report::render_svg(&doc))
    }

    /// The non-advisory RFC 3261/3262/3264 findings over this call's recorded
    /// trace that SURVIVE the structural waivers (ADR-0024 §6) — the load-driver
    /// analogue of the harness hard gate, surfaced as data instead of a panic so
    /// the driver can classify an otherwise-OK call as RFC-dirty. `waivers` are
    /// the merged plan + case waivers; attribution resolves the mux sub-lane key
    /// (`ip:port#name` → `name`) of each finding's OFFENDING wire entry, so a
    /// party-scoped waiver never covers a co-socketed sibling's or the SUT's
    /// finding. A rule-only scope filters by rule name alone (the
    /// `allowViolations` semantics). The returned [`WaiverOutcome::used`] mask (aligned
    /// to `waivers`) folds into the per-CAMPAIGN unused-waiver gate — NOT
    /// enforced per call (a divergent branch may legitimately never trip a rule).
    ///
    /// The dialog verdicts of the call's UAs ([`crate::dialogs`]) join the
    /// findings whether or not the call recorded, each under its rule and its
    /// UA's name, waived by a `dialog-…` scope on that UA; a verdict the
    /// call's losses explain was no finding when it was judged
    /// ([`judge_losses`](Self::judge_losses)).
    pub fn rfc_findings(&self, waivers: &[crate::WaiverScope]) -> WaiverOutcome {
        use crate::agent::dialog_gate::{as_findings, surviving_verdicts};
        use crate::agent::waiver::{apply_waivers_findings, Attribution, WaiverState};
        let states: Vec<WaiverState> = waivers.iter().cloned().map(WaiverState::new).collect();
        let (verdicts, _) = surviving_verdicts(&self.judges(), &states);
        let mut findings = as_findings(verdicts);
        if let Some(rec) = &self.recording {
            let events = rec.channel().snapshot();
            findings.extend(apply_waivers_findings(&events, &states, &Attribution::SubLane));
        }
        let used = states.iter().map(|s| s.used.get()).collect();
        WaiverOutcome { findings, used }
    }

    /// The NORMALIZED projection of this call's recorded trace (ADR-0024 §7) —
    /// the load-lane entry into the ONE shared [`seq_report::normalize`], so a
    /// plan's report is comparable byte-for-byte with the functional lane's
    /// ([`crate::report::project::normalized_sip_doc`]). `None` if not sampled.
    pub fn normalized_seq_doc(&self, title: &str, passed: bool) -> Option<seq_report::SeqDoc> {
        let doc = self.seq_doc(title, passed, None, None, &[])?;
        Some(crate::report::project::normalize_doc(&doc))
    }

    /// What, once the call's traffic is over, its UAs refused of the requests
    /// the call's losses explain ([`DialogJudge::loss_refusals`]): each
    /// refusal, its party the callee leg, `None` for `caller`, which the
    /// system under test may relay to another side of the call.
    pub fn loss_refusals(
        &self,
        caller: String,
    ) -> impl FnOnce() -> Vec<LossRefusal> + Send + 'static {
        let judges = self.judges();
        move || {
            judges
                .iter()
                .flat_map(|j| {
                    let leg = Some(j.party().to_string()).filter(|party| *party != caller);
                    j.loss_refusals().into_iter().filter_map(move |(verdict, explained, placed)| {
                        let (code, _) = verdict.kind.refusal()?;
                        let (leg, method) = (leg.clone(), verdict.method);
                        Some(LossRefusal { leg, method, code, explained, placed })
                    })
                })
                .collect()
        }
    }

    /// The wire trace of this call's recording, projected exactly like
    /// `RunReport::entries` (empty when the call was not sampled) — the entries
    /// half of what the e2e check engine evaluates over (the anchors half rides
    /// the per-call `CallCtx`).
    /// The FULL RFC-suite finding set over this call's recorded trace, advisory
    /// tags included (`sip_net_testkit::evaluate_rfc_findings`), with the audit-view
    /// wire entries a finding's `offending` index lands in — what a bundle
    /// writes beside the gating subset [`rfc_findings`](Self::rfc_findings)
    /// returns. `None` when not recording: an absence the caller states, never
    /// an empty audit it reports.
    pub fn rfc_audit(
        &self,
    ) -> Option<(Vec<sip_net_testkit::RfcFinding>, Vec<sip_net_testkit::RecordedSipEntry>)> {
        self.recording.as_ref().map(|rec| {
            let events = rec.channel().snapshot();
            (
                sip_net_testkit::evaluate_rfc_findings(&events),
                sip_net_testkit::audit_wire_entries(&events),
            )
        })
    }

    pub fn recorded_entries(&self) -> Vec<sip_net_testkit::RecordedSipEntry> {
        match &self.recording {
            Some(rec) => sip_net_testkit::to_sip_entries(&rec.channel().snapshot()),
            None => Vec::new(),
        }
    }

    fn seq_doc(
        &self,
        title: &str,
        passed: bool,
        banner: Option<&str>,
        detail: Option<&str>,
        checks: &[CheckNote],
    ) -> Option<seq_report::SeqDoc> {
        let (recording, recorder) = (self.recording.as_ref()?, self.recorder.as_ref()?);
        let events = recording.channel().snapshot();
        let entries = sip_net_testkit::to_sip_entries(&events);
        let scenario = recorder.snapshot();
        // On a failure, surface the reason both as the doc description (the header
        // banner next to the FAIL status) and as an explicit anomaly in the list,
        // so the sampled NOK callflow says WHY, not just that it failed.
        let reason = detail.filter(|_| !passed);
        // The description = the always-shown banner (the resolved binding) plus,
        // on a failure, the reason — both in the header, PASS or FAIL.
        let description = match (banner, reason) {
            (Some(b), Some(r)) => Some(format!("{b} — {r}")),
            (Some(b), None) => Some(b.to_string()),
            (None, r) => r.map(str::to_string),
        };
        let mut extra: Vec<seq_report::Anomaly> = match reason {
            Some(d) => vec![seq_report::Anomaly {
                check: "call-result".to_string(),
                detail: d.to_string(),
                lane: None,
                endpoint: None,
                advisory: Some(false),
                row_seqs: Vec::new(),
                rule_sourced: false, // the call's own verdict, not an audit rule
            }],
            None => Vec::new(),
        };
        // Test-case check verdicts, PASS and FAIL alike, so a sampled page shows
        // the case's oracle next to the flow (a passed check is advisory-styled).
        for c in checks {
            extra.push(seq_report::Anomaly {
                check: c.name.clone(),
                detail: if c.passed {
                    format!("PASS: {}", c.detail)
                } else {
                    format!("FAIL: {}", c.detail)
                },
                lane: None,
                endpoint: None,
                advisory: Some(c.passed),
                row_seqs: Vec::new(),
                rule_sourced: false, // a case check verdict, not an audit rule
            });
        }
        // The load binder records on `Clock::system()`, so `sent_ms` is real
        // wall-clock epoch ms → `wall_clock: true` renders absolute UTC.
        let overlay = crate::report::project::TimelineOverlay { wall_clock: true };
        Some(crate::report::project::sip_doc_with_overlay(
            title,
            description.as_deref(),
            &entries,
            &scenario,
            passed,
            &extra,
            &overlay,
        ))
    }
}
