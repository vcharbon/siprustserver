//! The driver — the thin "interpreter" that drives a scenario (ADR-0006).
//!
//! This driver maintains **no trace and no dialog state**. Its only job is to
//! bind each agent on the recording-wrapped simulated
//! [`SignalingNetwork`](sip_net::SignalingNetwork) and replay the step list.
//! Every `send_to` / `recv` flows through the recording decorator, so the
//! `layer-harness` `Recorder` *is* the trace — the reports are projected from
//! its channel snapshot afterwards (`sip_net_testkit::to_sip_entries`), exactly the
//! "have pseudo alice and bob do the recording" design.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use http_net_testkit::{to_http_entries, HttpNetworkEvent, RecordedHttpEntry, HTTP_TAG};
use layer_harness::{NetworkTag, RecordedScenario, Recorder, RunContext, Stamped, TransportKind};
use sip_clock::Clock;
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser};
use sip_net::{BindUdpOpts, UdpEndpoint};
use sip_net_testkit::{
    to_sip_entries, with_all_contracts, RecordedSipEntry, ScopedAuditOptions,
    SignalingAuditViolation, SignalingNetworkEvent, SimulatedSignalingNetwork,
};

use crate::anchors::AnchorTag;
use crate::dsl::{Match, Scenario, Step};

/// Default per-`Expect` wait. Generous because the simulated fabric delivers
/// via a spawned task; a real failure trips long before this.
const EXPECT_TIMEOUT: Duration = Duration::from_secs(2);

/// The outcome of one `Expect` step.
#[derive(Clone, Debug)]
pub struct ExpectOutcome {
    pub agent: String,
    /// What was asked for (`Match::describe`).
    pub expected: String,
    pub passed: bool,
    /// What happened — the matched summary, or the reason it failed.
    pub detail: String,
}

/// Everything a run produced. The recording is the source of truth: call
/// [`RunReport::entries`] for the wire trace and [`RunReport::scenario`] for
/// lanes + anomalies.
pub struct RunReport {
    pub scenario_name: String,
    pub description: Option<String>,
    pub expects: Vec<ExpectOutcome>,
    /// The audit verdict from the recording layer's `close()` (informational;
    /// a basic harness run does not fail on it).
    pub audit: Result<(), SignalingAuditViolation>,
    /// Findings the caller adds to the report beside the RFC fold — a
    /// scripted HTTP service's verdicts among them. A gating one fails the
    /// rendered doc; none is rule-sourced.
    pub extra_anomalies: Vec<seq_report::Anomaly>,
    recorder: Recorder,
    events: Vec<Stamped<SignalingNetworkEvent>>,
    /// `(agent, anchor)` message labels the scenario attached via
    /// [`Harness::tag_anchor`](crate::agent::Harness::tag_anchor) (the data-DSL
    /// driver tags nothing). See [`crate::anchors`].
    anchors: Vec<AnchorTag>,
    /// The full RFC-suite finding set over `events`, computed at most once per
    /// report — the suite re-parses every recorded frame, so every consumer
    /// (gate, report projection) shares this set via [`Self::rfc_findings`].
    rfc_findings: std::sync::OnceLock<Vec<sip_net_testkit::RfcFinding>>,
    /// Per rule, the findings charged to the SUT that a waiver naming it
    /// covered at `finish`.
    waived_sut_findings: std::collections::BTreeMap<String, usize>,
    /// The media trace, read from the recorder at the first ask.
    media: std::sync::OnceLock<rtp_trace::MediaTrace>,
    /// How the report's artifacts read the run's RTP streams.
    stream_options: rtp_trace::StreamOptions,
    /// What the media rules found at `finish`, advisory findings included.
    media_findings: Vec<rtp_rules::Finding>,
    /// What the media rules counted of each hop in to an element.
    media_forwarding: Vec<rtp_rules::Hop>,
}

impl RunReport {
    /// Build a report straight from a recording — the fluent
    /// [`crate::agent::Harness`] `finish`/`snapshot_report` path and its
    /// Drop-time artifact writer. The constructor sets `expects` empty, so
    /// `passed()` starts vacuously true; a caller reporting a failure (the
    /// Drop-path writer stamping a panic) pushes a failed [`ExpectOutcome`].
    pub(crate) fn from_recording(
        scenario_name: String,
        description: Option<String>,
        recorder: Recorder,
        events: Vec<Stamped<SignalingNetworkEvent>>,
        audit: Result<(), SignalingAuditViolation>,
        anchors: Vec<AnchorTag>,
    ) -> Self {
        Self {
            scenario_name,
            description,
            expects: Vec::new(),
            audit,
            extra_anomalies: Vec::new(),
            recorder,
            events,
            anchors,
            rfc_findings: std::sync::OnceLock::new(),
            waived_sut_findings: std::collections::BTreeMap::new(),
            media: std::sync::OnceLock::new(),
            stream_options: rtp_trace::StreamOptions::default(),
            media_findings: Vec::new(),
            media_forwarding: Vec::new(),
        }
    }

    /// Seed the media trace with the one the media rules read at `finish`
    /// from the SAME recorder, and keep their findings.
    pub(crate) fn seed_media(
        &mut self,
        trace: rtp_trace::MediaTrace,
        findings: Vec<rtp_rules::Finding>,
        forwarding: Vec<rtp_rules::Hop>,
    ) {
        let _ = self.media.set(trace);
        self.media_findings = findings;
        self.media_forwarding = forwarding;
    }

    /// What became of the packets sent to each element that does not touch
    /// RTP (a relay's ports, bound through
    /// [`Harness::media_element`](crate::Harness::media_element)), per hop
    /// in: the sender's address and the element's, ordered by hop; empty for
    /// a run with no element.
    pub fn media_forwarding(&self) -> &[rtp_rules::Hop] {
        &self.media_forwarding
    }

    /// What the media rules found over the run's media plane at `finish`,
    /// advisory findings included; empty for a run with no media plane, and
    /// for a report not made by `finish`.
    pub fn media_findings(&self) -> &[rtp_rules::Finding] {
        &self.media_findings
    }

    /// The report with its artifacts reading the run's RTP streams with
    /// `options`.
    pub(crate) fn reading_streams_with(self, options: rtp_trace::StreamOptions) -> Self {
        Self { stream_options: options, ..self }
    }

    /// Seed the memoized finding set with one already evaluated over the
    /// SAME `events` this report carries (the `finish` paths run the suite for
    /// the hard gate and hand the result here, the listener judgement's
    /// findings after it). No-op if already seeded.
    pub(crate) fn seed_rfc_findings(&self, findings: Vec<sip_net_testkit::RfcFinding>) {
        let _ = self.rfc_findings.set(findings);
    }

    /// Record the per-rule count of waived SUT findings the `finish` gate
    /// computed.
    pub(crate) fn seed_waived_sut_findings(
        &mut self,
        waived: std::collections::BTreeMap<String, usize>,
    ) {
        self.waived_sut_findings = waived;
    }

    /// Per rule, how many findings charged to the SUT a waiver naming it
    /// covered: the accepted SUT deviations of the run.
    pub fn waived_sut_findings(&self) -> &std::collections::BTreeMap<String, usize> {
        &self.waived_sut_findings
    }

    /// The full RFC-suite finding set (advisory tags included) over the
    /// recorded events — `sip_net_testkit::evaluate_rfc_findings`, evaluated at most
    /// once per report and shared by every consumer — then, for a report a
    /// `finish` path made, the listener judgement's findings (rules
    /// `listener-heard` and `listener-degraded`).
    pub fn rfc_findings(&self) -> &[sip_net_testkit::RfcFinding] {
        self.rfc_findings.get_or_init(|| sip_net_testkit::evaluate_rfc_findings(&self.events))
    }

    /// `true` when every `Expect` matched and no extra anomaly gates.
    pub fn passed(&self) -> bool {
        self.expects.iter().all(|e| e.passed)
            && !self.extra_anomalies.iter().any(seq_report::Anomaly::is_gating)
    }

    /// The wire trace, projected from the recording channel.
    pub fn entries(&self) -> Vec<RecordedSipEntry> {
        to_sip_entries(&self.events)
    }

    /// The HTTP exchanges recorded on the run's recorder (any
    /// `http_net_testkit::RecordingHttpNetwork` built on it), in request order.
    pub fn http_entries(&self) -> Vec<RecordedHttpEntry> {
        to_http_entries(&self.recorder.for_tag::<HttpNetworkEvent>(HTTP_TAG).snapshot())
    }

    /// The media trace of the run: one record per datagram between two of
    /// its media binds, in stamp order on the SIP events' sequence,
    /// queryable by flow; empty for a run that recorded no media. Read at
    /// the first ask, never at `finish`, and kept: a later ask returns the
    /// same trace.
    pub fn media(&self) -> &rtp_trace::MediaTrace {
        self.media.get_or_init(|| sip_net_testkit::media_trace(&self.recorder))
    }

    /// The stream view of each RTP flow of the run, read with `options`.
    pub fn streams(&self, options: &rtp_trace::StreamOptions) -> Vec<rtp_trace::StreamView> {
        self.media().streams(options)
    }

    /// How the report's artifacts read the run's RTP streams: the options
    /// the run named ([`Harness::read_streams_with`](crate::Harness::read_streams_with)),
    /// the defaults otherwise.
    pub fn stream_options(&self) -> rtp_trace::StreamOptions {
        self.stream_options
    }

    /// The recorder's drained scenario state (lanes + anomalies).
    pub fn scenario(&self) -> RecordedScenario {
        self.recorder.snapshot()
    }

    /// Raw recorded events, for tests that assert on the channel directly.
    pub fn events(&self) -> &[Stamped<SignalingNetworkEvent>] {
        &self.events
    }

    /// The scenario's `(agent, anchor)` message labels, in tag order — the E2E
    /// check engine resolves `<agent>.<anchor>` through these (ADR-0019).
    pub fn anchors(&self) -> &[AnchorTag] {
        &self.anchors
    }
}

fn matches(msg: &SipMessage, matcher: &Match) -> bool {
    match (msg, matcher) {
        (SipMessage::Request(r), Match::Method(m)) => r.method().as_str() == m,
        (SipMessage::Response(r), Match::Status(s)) => r.status() == *s,
        (_, Match::Any) => true,
        _ => false,
    }
}

fn summarize(msg: &SipMessage) -> String {
    match msg {
        SipMessage::Request(r) => format!("{} {}", r.method(), r.request_uri().text()),
        SipMessage::Response(r) => format!("{} {} ({})", r.status(), r.reason(), r.cseq().method()),
    }
}

/// Run a scenario end to end and return its [`RunReport`].
///
/// Binds each agent on
/// `ParanoidSignalingNetwork(RecordingSignalingNetwork(SimulatedSignalingNetwork))`
/// (the canonical contract stack), registers a lane per agent so the reports
/// carry names, replays the steps, then closes the recording layer.
pub async fn run(scenario: &Scenario) -> RunReport {
    // Timestamps ride a monotonic-anchored `Clock` constructed *inside* the
    // runtime, so under `#[tokio::test(start_paused = true)]` the recorded
    // `at_ms` (and thus the report's relative-time labels) advance in lockstep
    // with every `Advance` step. Anchor at 0 → the first event sits at
    // `T+0.000s`. See sip-clock crate docs.
    let recorder = Recorder::with_clock(TransportKind::Fake, Clock::test_at(0));
    let sim = Arc::new(SimulatedSignalingNetwork::new(crate::SIMULATED_TRANSIT_DELAY_MS));
    let wrapped = with_all_contracts(
        sim,
        recorder.clone(),
        RunContext::TestWithRecorder,
        ScopedAuditOptions::default(),
        true,
    );

    // Bind one endpoint per agent and register its lane (name → address) so
    // the renderer labels columns instead of falling back to bare ip:port.
    let mut endpoints: HashMap<usize, Box<dyn UdpEndpoint>> = HashMap::new();
    for (i, agent) in scenario.agents.iter().enumerate() {
        recorder.register_lane(agent.addr, agent.name.clone(), NetworkTag::Ext);
        let ep = wrapped
            .network
            .bind_udp(BindUdpOpts::new(agent.addr, 64))
            .await
            .unwrap_or_else(|e| panic!("bind {} failed: {e}", agent.addr));
        endpoints.insert(i, ep);
    }

    let parser = CustomParser::built();
    let mut expects = Vec::new();

    for step in &scenario.steps {
        match step {
            Step::Send { from, to, raw } => {
                let dst = scenario.agent_at(*to).addr;
                endpoints[&from.0]
                    .send_to(raw, dst)
                    .await
                    .unwrap_or_else(|e| panic!("send failed: {e}"));
            }
            Step::Expect { agent, matcher } => {
                let outcome = run_expect(
                    endpoints[&agent.0].as_ref(),
                    scenario.agent_at(*agent),
                    matcher,
                    &parser,
                )
                .await;
                expects.push(outcome);
            }
            Step::Advance { ms } => {
                // Requires a paused runtime; in-flight deliveries land at
                // their own instants inside the span.
                sip_clock::testkit::advance_settled(Duration::from_millis(*ms)).await;
            }
        }
    }

    // Capture the channel before dropping endpoints (drop only appends
    // BindRelease, which the projection ignores), then close the layer.
    let events = wrapped.recording.channel().snapshot();
    drop(endpoints);
    let audit = wrapped.recording.close().await;

    let name = scenario.name.clone();
    let description = scenario.description.clone();
    let report = RunReport::from_recording(name, description, recorder, events, audit, Vec::new());
    RunReport { expects, ..report }
}

async fn run_expect(
    endpoint: &dyn UdpEndpoint,
    agent: &crate::dsl::Agent,
    matcher: &Match,
    parser: &CustomParser,
) -> ExpectOutcome {
    let expected = matcher.describe();
    match tokio::time::timeout(EXPECT_TIMEOUT, endpoint.recv()).await {
        Err(_) => ExpectOutcome {
            agent: agent.name.clone(),
            expected,
            passed: false,
            detail: format!("timed out after {EXPECT_TIMEOUT:?} waiting for a datagram"),
        },
        Ok(None) => ExpectOutcome {
            agent: agent.name.clone(),
            expected,
            passed: false,
            detail: "endpoint queue closed".to_string(),
        },
        Ok(Some(pkt)) => match parser.parse(&pkt.raw) {
            Ok(msg) => {
                let passed = matches(&msg, matcher);
                ExpectOutcome {
                    agent: agent.name.clone(),
                    expected,
                    passed,
                    detail: if passed {
                        format!("received {}", summarize(&msg))
                    } else {
                        format!("received {} (no match)", summarize(&msg))
                    },
                }
            }
            Err(e) => ExpectOutcome {
                agent: agent.name.clone(),
                expected,
                passed: false,
                detail: format!("unparseable datagram: {e}"),
            },
        },
    }
}
