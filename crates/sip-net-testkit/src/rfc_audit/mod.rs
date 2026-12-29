//! **TEST-ONLY.** The RFC 3261 / 3262 / 3264 audit over the recorded signaling
//! layer.
//!
//! It runs at layer close (when wired into
//! [`ScopedAuditOptions`](crate::ScopedAuditOptions)) or directly over a channel
//! snapshot via [`rfc_cross_message_rules`], and flags on-wire protocol
//! invariants that a real UAC/UAS enforces but the test UAs (which answer
//! whatever they are handed, regardless of CSeq / tags / Route) do not — so the
//! recording itself, not the per-step `expect`, is where those invariants are
//! checked. Wiring the full set into the default options gives every harness run
//! the same "post-run all clean" RFC check the live SIPp endpoints apply in
//! endurance.
//!
//! **Every rule body lives once in `rfc-rules`**; [`wire_adapter`] is the only
//! thing here that runs one, surfacing it under this layer's vantage and
//! advisory policy. Cross-message and per-message rules alike: a per-message
//! rule's occasion is one message at one vantage, so its vantage policy is the
//! plain reading of the two the adapter already has — charged at the emitter for
//! what a sender MINTS, at the taker for what the recording checks about a
//! lane's peer. A sender that is no recorded bind is still charged for what it
//! mints, reported on the lane that took it, and every detail names its sender.
//!
//! [`msg_reads`] holds the per-message accessors the adapter builds a
//! `rfc_rules::Msg` from; [`relay_lanes`] classifies which lanes forward rather
//! than author, the one policy input the adapter needs beyond the rule bodies;
//! [`capture_index`] parses a capture once for the predicates that read what
//! surrounds an offending message; [`AuditPass`] builds the projections every
//! rule of one pass reads once for the whole rule list.
//!
//! SDP grammar is NOT here: a description is read as a document by
//! [`sip_message::sdp_doc`], the one home for it.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, LazyLock};

use layer_harness::Stamped;
use sip_message::parser::custom::CustomParser;
use sip_message::SipParserLimits;

use crate::contracts::{CrossMessageAuditRule, SignalingNetworkEvent};
use crate::types::{all_ua_roles, UaRole};

/// The audit layer's reading of the recorded bytes: a tool's reading, lenient
/// (`wire_grammar = false`, ADR-0053 §6) with every bound and value gate off. A
/// strict reading refuses a malformed message before a rule sees it (a `Via`
/// branch lacking the magic cookie, say), and the grammar rules would never
/// fire; read leniently, the rule, not the parser, flags the violation. A
/// request a stack under test refused at ingress for a value (an unreadable
/// `Expires`) is read too: its CSeq and branch are what the refusal answers
/// and what the dialog's next request follows. What crossed the wire is judged
/// whatever its size: a deployment's bounds decide only what it accepts.
pub(crate) fn lenient_parser() -> CustomParser {
    CustomParser::tool(SipParserLimits {
        wire_grammar: false,
        value_gates: false,
        max_header_length: usize::MAX,
        max_uri_length: usize::MAX,
        max_header_lines: usize::MAX,
        ..SipParserLimits::DEFAULT
    })
}

// Shared helpers.
pub mod capture_index;
pub mod msg_reads;
pub mod relay_lanes;

// The rfc-rules live adapter: merged rule bodies surfaced as cross-message
// findings.
pub mod wire_adapter;

// The per-rule population an audit pass notes.
mod occasions;

// The parties the recording holds a lane for.
mod recorded;

// The recording's loss facts, the provider of the loss explanations.
mod loss_facts;

/// The loss facts of the recorded `events` ([`rfc_rules::loss`]): every copy
/// the record shows of every message one record shows a copy of lost.
pub fn recorded_loss_facts(
    events: &[Stamped<SignalingNetworkEvent>],
) -> rfc_rules::loss::LossFacts {
    loss_facts::of(events)
}

// The projection builds a pass made, for the tests that bound them.
#[cfg(test)]
mod builds;

/// A list of cross-message rules, shared: the rules are stateless, so one list
/// serves every recorded network that audits with it.
pub type CrossMessageRules = Arc<[Arc<dyn CrossMessageAuditRule>]>;

pub use wire_adapter::{AuditPass, Projections};

/// The default cross-message rule list, built once per process.
static CROSS_MESSAGE_RULES: LazyLock<CrossMessageRules> =
    LazyLock::new(|| wire_adapter::cross_rules().into());

/// The full default set of **cross-message** RFC rules every test harness
/// installs by default, one list shared by every caller. One pass over the
/// whole recorded channel at layer close; each finding carries its originating
/// bind so subject dispatch and the hard gate can filter it.
pub fn rfc_cross_message_rules() -> CrossMessageRules {
    CROSS_MESSAGE_RULES.clone()
}

/// [`rfc_cross_message_rules`] over a view a consumer took the binds of
/// `scoped_out` out of: they are recorded parties, so what they sent is never
/// judged at the lane that took it.
pub fn rfc_cross_message_rules_scoped(
    scoped_out: HashSet<String>,
) -> Vec<Arc<dyn CrossMessageAuditRule>> {
    wire_adapter::cross_rules_scoped(scoped_out)
}

// ---------------------------------------------------------------------------
// Shared role-aware evaluator
// ---------------------------------------------------------------------------

/// One RFC-suite finding over a recorded trace, post subject dispatch: the rule
/// only fired against a bind whose declared roles intersect the rule's
/// `subject()`. `advisory` mirrors the rule's `force_advisory()` — an advisory
/// finding is surfaced (reports, the e2e findings table) but never gates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RfcFinding {
    /// The rule id (e.g. `proxy-100-within-grace`).
    pub rule: String,
    /// The bind (lane) the finding is attributed to.
    pub lane: String,
    /// Human-readable explanation.
    pub detail: String,
    /// `true` ⇒ informational only; `false` ⇒ a gating violation.
    pub advisory: bool,
    /// The 1-based wire-entry index of the OFFENDING message (into
    /// [`audit_wire_entries`]) when the rule can pinpoint it — the structural
    /// reference a scoped waiver attributes on (emitter = that entry's sender,
    /// position = the index). `None` ⇒ the rule does not (yet) populate it; such
    /// a finding is unattributable to a party/position and stays gated.
    pub offending: Option<usize>,
    /// The bind the rule holds RESPONSIBLE: the one that emitted the offending
    /// message, or owed the one never emitted. `lane` is where the finding is
    /// REPORTED, which for a taker-vantage rule is the other party. `None` ⇒
    /// the rule names no culprit.
    pub charged: Option<String>,
    /// The bind at the other end of the charged party's hop: the one that
    /// took the offending message, or was owed the one never emitted. `None`
    /// ⇒ the rule names none.
    pub counterpart: Option<String>,
    /// When the message at fault crossed, on the recording's clock. `None` ⇒
    /// the finding names no message.
    pub at_ms: Option<u64>,
}

impl RfcFinding {
    /// Whether the finding is informative to a consumer whose parties under
    /// test `is_sut` names: its rule is informative inside the system under
    /// test and both ends of its hop are under test
    /// ([`rfc_finding_inside_sut`](wire_adapter::rfc_finding_inside_sut)).
    pub fn inside_sut(&self, is_sut: impl Fn(&str) -> bool) -> bool {
        wire_adapter::rfc_finding_inside_sut(
            &self.rule,
            self.charged.as_deref(),
            self.counterpart.as_deref(),
            is_sut,
        )
    }
}

/// The recorded wire entries THE AUDIT SEES — `to_sip_entries` over the
/// audit-visible events, the SAME view [`evaluate_rfc_findings`] hands the rules,
/// so a finding's [`RfcFinding::offending`] index lines up with this list.
/// Consumers scoping waivers on a message position index into it.
pub fn audit_wire_entries(
    events: &[Stamped<SignalingNetworkEvent>],
) -> Vec<crate::report::RecordedSipEntry> {
    let visible: Vec<Stamped<SignalingNetworkEvent>> = events
        .iter()
        .filter(|s| crate::contracts::audit_visible_event(&s.event))
        .cloned()
        .collect();
    crate::report::to_sip_entries(&visible)
}

/// The declared roles of every bind in a recorded trace, reconstructed from the
/// `BindAcquire` summaries (a bind that declared none defaults to all roles).
/// This is what lets a consumer apply subject dispatch with no harness-private
/// state — the trace itself carries the role tags.
pub fn bind_roles_of(
    events: &[Stamped<SignalingNetworkEvent>],
) -> HashMap<String, HashSet<UaRole>> {
    let mut roles = HashMap::new();
    for s in events {
        if let SignalingNetworkEvent::BindAcquire { bind_key, summary } = &s.event {
            roles.insert(bind_key.clone(), summary.roles.clone());
        }
    }
    roles
}

/// Run the FULL default RFC suite over a recorded trace, applying **subject
/// dispatch** per finding: a finding is kept only when its rule's `subject()`
/// intersects the declared roles of the party it charges — the binds naming
/// that party, by key or by address; every role for a party no bind declared
/// (default = all roles, so this only narrows when roles were declared at
/// `bind_udp`). A finding that charges no party is dispatched on its lane. This is THE single evaluator — the harness hard gate panics on
/// the non-advisory subset, and the report projection lists the whole set with
/// its `advisory` tags — so the gate and the report can never disagree on
/// which endpoint a rule applies to.
pub fn evaluate_rfc_findings(events: &[Stamped<SignalingNetworkEvent>]) -> Vec<RfcFinding> {
    evaluate_rfc_audit(events).findings
}

/// The RFC suite over one recorded trace: its findings and, per rule token,
/// the population the trace gave the rule.
#[derive(Debug, Clone, Default)]
pub struct RfcAudit {
    /// The findings, as [`evaluate_rfc_findings`] returns them.
    pub findings: Vec<RfcFinding>,
    /// Per rule token, the occasions met at the vantages the suite surfaces
    /// findings at, on binds the rule's subject covers: how often the trace
    /// exercised the rule, violated or not.
    pub population: BTreeMap<&'static str, rfc_rules::Population>,
}

/// The audit view of `events`: consumption markers and infra-absorbed arrivals
/// are projection-only, left out here so EVERY caller (harness hard gate, layer
/// close, e2e collector, report projection) hands the rules the same view of
/// the wire; modeled-loss arrivals stay as evidence the rules never judge.
pub(crate) fn audit_view(
    events: impl IntoIterator<Item = Stamped<SignalingNetworkEvent>>,
) -> Vec<Stamped<SignalingNetworkEvent>> {
    events.into_iter().filter(|s| crate::contracts::cross_audit_event(&s.event)).collect()
}

/// What each rule of a list found over one audit view, in list order, before
/// subject dispatch, with the occasions it noted.
pub(crate) struct Judged {
    pub(crate) rules: Vec<(Vec<crate::contracts::PositionedFinding>, occasions::Tally)>,
    /// How many events were judged: a recording only appends, so its view of
    /// the same length is the same view.
    pub(crate) events: usize,
}

/// Run every rule of `rules` over the audit view `events`, on one pass.
pub(crate) fn judge(
    rules: &CrossMessageRules,
    events: &[Stamped<SignalingNetworkEvent>],
) -> Judged {
    let projections = Projections::default();
    let pass = AuditPass::new(&projections, events);
    let rules = rules.iter().map(|r| occasions::tallied(|| r.check_pass(&pass))).collect();
    Judged { rules, events: events.len() }
}

/// [`evaluate_rfc_findings`] with the rule population of the same pass.
pub fn evaluate_rfc_audit(events: &[Stamped<SignalingNetworkEvent>]) -> RfcAudit {
    let events = audit_view(events.iter().cloned());
    dispatched(&events, &judge(&rfc_cross_message_rules(), &events))
}

/// `judged`, the default list's findings over the audit view `events`, under
/// subject dispatch.
pub(crate) fn dispatched(events: &[Stamped<SignalingNetworkEvent>], judged: &Judged) -> RfcAudit {
    let roles = bind_roles_of(events);
    let roles_of = |party: &str| -> HashSet<UaRole> {
        if let Some(declared) = roles.get(party) {
            return declared.clone();
        }
        let addr = crate::report::lane_addr(party);
        let named: Vec<&HashSet<UaRole>> = roles
            .iter()
            .filter(|(bind, _)| addr.is_some() && crate::report::lane_addr(bind) == addr)
            .map(|(_, declared)| declared)
            .collect();
        if named.is_empty() {
            all_ua_roles()
        } else {
            named.into_iter().flatten().copied().collect()
        }
    };
    let subject_hits = |subject: &HashSet<UaRole>, party: &str| {
        let r = roles_of(party);
        subject.iter().any(|s| r.contains(s))
    };

    let mut findings = Vec::new();
    let mut population: BTreeMap<&'static str, rfc_rules::Population> = BTreeMap::new();

    for (rule, (positioned, tally)) in rfc_cross_message_rules().iter().zip(&judged.rules) {
        let subject = rule.subject();
        for ((token, bind), noted) in tally {
            if subject_hits(&subject, bind) {
                population.entry(token).or_default().add(*noted);
            }
        }
        for (bind, detail, offending, charged, counterpart) in positioned {
            if subject_hits(&subject, charged.as_deref().unwrap_or(bind)) {
                findings.push(RfcFinding {
                    rule: rule.name().to_string(),
                    lane: bind.clone(),
                    detail: detail.clone(),
                    advisory: rule.force_advisory(),
                    offending: *offending,
                    charged: charged.clone(),
                    counterpart: counterpart.clone(),
                    at_ms: None,
                });
            }
        }
    }
    date(&mut findings, events);

    RfcAudit { findings, population }
}

/// Dates each finding that names a message of `events` at the instant that
/// message left.
fn date(findings: &mut [RfcFinding], events: &[Stamped<SignalingNetworkEvent>]) {
    if findings.iter().all(|f| f.offending.is_none()) {
        return;
    }
    let entries = audit_wire_entries(events);
    for f in findings {
        let entry = f.offending.and_then(|i| entries.get(i.checked_sub(1)?));
        f.at_ms = entry.map(|e| e.sent_ms);
    }
}
