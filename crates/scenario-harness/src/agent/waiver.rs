//! Scoped RFC-audit waivers. A [`WaiverScope`] waives exactly one named
//! violation on a chosen emitting party and/or message position; every other
//! finding — and the SAME rule on any other party — stays gated.
//!
//! Party attribution is a MECHANISM, not a convention: it references the
//! offending message STRUCTURALLY. A finding carries
//! [`RfcFinding::offending`](sip_net_testkit::RfcFinding) — the wire-entry index of the
//! exact message that violated the rule — and the party is the finding's
//! `charged` bind (who sent it, or for an omission who owed it), else that
//! entry's `from_lane` party. A party-scoped waiver filters a finding only
//! when the party matches, so a finding attributed to any other party — in a
//! SUT-full lane, the SUT — is never filtered by it.
//!
//! A finding charged to the system under test (a party the harness bound as
//! SUT, or a finding no simulated party is charged with) is covered only by a
//! waiver that names that SUT party: a party-less waiver
//! ([`Harness::allow_violation`](super::Harness::allow_violation),
//! [`WaiverScope::rule`] alone) covers simulated-party findings only.
//!
//! A finding of a rule informative inside the system under test
//! ([`RfcFinding::inside_sut`](sip_net_testkit::RfcFinding::inside_sut)) whose
//! charged party and hop's other end are both lanes bound as SUT never gates,
//! and no waiver is needed for it.
//!
//! A position-scoped waiver needs the finding's `offending` entry: a finding
//! that does not carry one stays gated and such a waiver goes unused-loud.
//!
//! A declared waiver that filtered nothing is an ERROR at `finish()` by default
//! (it catches a position-dependent waiver that stopped matching); a waiver
//! whose shape is legitimately conditional opts out via [`WaiverScope::conditional`].

use std::cell::Cell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;

use layer_harness::Stamped;
use sip_net_testkit::{audit_wire_entries, RecordedSipEntry, RfcFinding, SignalingNetworkEvent};

/// A data-constructible RFC-audit waiver scoped to `(rule, party, position)`.
/// Scenario-file portable (plain data). Without a party it covers the rule on
/// any SIMULATED party; a finding charged to the SUT needs
/// [`on_party`](Self::on_party) naming the SUT. Narrow it further with
/// [`at_position`](Self::at_position).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaiverScope {
    /// The audit rule id waived (e.g. `"cseq-in-dialog-order"`).
    pub(crate) rule: String,
    /// The EMITTING party (a bind/lane name) whose non-compliance is waived;
    /// `None` = any simulated party (never the SUT). A finding emitted by a
    /// different party is never filtered by this waiver.
    pub(crate) party: Option<String>,
    /// The 1-based wire-entry index of the OFFENDING message (into the audit
    /// view, `Harness::wire_entries()`); `None` = any message. Scopes a waiver to
    /// one occurrence so a second one elsewhere still gates. Matched against the
    /// finding's `offending` index, so it pins the exact offender — a compliant
    /// neighbour's position does NOT cover a violation.
    pub(crate) position: Option<usize>,
    /// When `true`, a waiver that filters nothing is NOT an error at `finish()`
    /// (a legitimately conditional shape). Default `false` (unused ⇒ loud).
    pub(crate) conditional: bool,
    /// The waiver's method: only the dialog verdicts on requests of it, and
    /// the audit findings whose offending message is a request of it or a
    /// response to one, are covered. `None` = any method.
    pub(crate) method: Option<String>,
    /// A dialog-verdict waiver's start: only verdicts recorded from this
    /// instant on are covered. Set by a live run, never by a scenario file.
    pub(crate) since: Option<tokio::time::Instant>,
    /// A dialog-verdict waiver that covers at most one verdict per dialog.
    pub(crate) once_per_dialog: bool,
    /// A dialog-verdict waiver that covers only a request ending its
    /// subscription (a NOTIFY stating `terminated`).
    pub(crate) terminating: bool,
    /// A media waiver's finding kind, as the media report names it
    /// (`unstated`), or a figure of the media measure (`cut-at-start`,
    /// `lost-in-middle`); `None` = any kind. A waiver naming a kind or a
    /// stream covers media findings alone.
    pub(crate) kind: Option<String>,
    /// A media waiver's stream: the SSRC the packets of the finding's flow
    /// carry; `None` = any stream.
    pub(crate) ssrc: Option<u32>,
    /// A cut waiver's transaction, whose final response opens the way the
    /// system under test was right to withhold until
    /// ([`cut_until_answered`](Self::cut_until_answered)); `None` for any
    /// other waiver.
    pub(crate) opened_by: Option<Transaction>,
    /// A cut waiver's bound: the trace's instant, in milliseconds, up to
    /// which, inclusive, the packets of a cut at the start it covers reached
    /// the element that kept them, derived by the harness from `opened_by`
    /// as it registers the waiver; `None` until then, and a cut waiver
    /// without it covers no cut.
    pub(crate) cut_until_ms: Option<u64>,
    /// A media waiver's start: the trace's instant, in milliseconds, before
    /// which no finding it covers was first seen; `None` = the run's.
    pub(crate) seen_from_ms: Option<u64>,
    /// Human-readable reason (surfaced on registration / in the report).
    pub(crate) justification: String,
}

impl WaiverScope {
    /// A rule-scoped waiver (any simulated party, any message), unused-loud by
    /// default.
    pub fn rule(rule: impl Into<String>, justification: impl Into<String>) -> Self {
        WaiverScope {
            rule: rule.into(),
            party: None,
            position: None,
            conditional: false,
            method: None,
            since: None,
            once_per_dialog: false,
            terminating: false,
            kind: None,
            ssrc: None,
            opened_by: None,
            cut_until_ms: None,
            seen_from_ms: None,
            justification: justification.into(),
        }
    }

    /// The audit rule id it waives.
    pub fn rule_id(&self) -> &str {
        &self.rule
    }

    /// Why it waives what it covers.
    pub fn justification(&self) -> &str {
        &self.justification
    }

    /// Whether filtering nothing is no error at the run's end
    /// ([`conditional`](Self::conditional)).
    pub fn is_conditional(&self) -> bool {
        self.conditional
    }

    /// The party it is scoped to ([`on_party`](Self::on_party)); `None`
    /// covers any simulated party.
    pub fn party(&self) -> Option<&str> {
        self.party.as_deref()
    }

    /// The method it is narrowed to ([`on_method`](Self::on_method)); `None`
    /// covers any.
    pub fn method(&self) -> Option<&str> {
        self.method.as_deref()
    }

    /// Narrow a media waiver to the findings of `kind`, its name in the
    /// media report (`unstated`, `invented`), or the media measure's loss in
    /// the middle (`lost-in-middle`). A cut at the start is waived by
    /// [`cut_until_answered`](Self::cut_until_answered) alone, so a cut
    /// waiver always has its bound.
    pub fn of_kind(mut self, kind: impl Into<String>) -> Self {
        let kind = kind.into();
        assert!(
            kind != CUT_AT_START,
            "a cut at the start is waived up to the answer that opens the way: \
             WaiverScope::cut_until_answered"
        );
        self.kind = Some(kind);
        self
    }

    /// Narrow a media waiver to the media measure's cut at the start, of the
    /// packets that reached the element that kept them up to the instant,
    /// inclusive, the first final response of `transaction` reached the
    /// system under test: the answer that opens the way it was right to
    /// withhold until. The harness derives that instant from the run's wire
    /// as the waiver is registered, which is once that response has reached
    /// it. A packet that reached the element after it is outside the waiver
    /// and is judged as any packet owed.
    pub fn cut_until_answered(mut self, transaction: Transaction) -> Self {
        self.kind = Some(CUT_AT_START.to_string());
        self.opened_by = Some(transaction);
        self
    }

    /// [`cut_until_answered`](Self::cut_until_answered) with its bound given
    /// as the trace's instant `until_ms`.
    #[cfg(test)]
    pub(crate) fn cut_until(mut self, until_ms: u64) -> Self {
        self.kind = Some(CUT_AT_START.to_string());
        self.cut_until_ms = Some(until_ms);
        self
    }

    /// This waiver with its cut's bound derived from the run's wire
    /// `entries`, the system under test receiving at the addresses `sut`:
    /// unchanged for a waiver of no transaction.
    pub(crate) fn bounded(
        mut self,
        entries: &[RecordedSipEntry],
        sut: &HashSet<SocketAddr>,
    ) -> Self {
        if let Some(transaction) = &self.opened_by {
            let Some(at_ms) = transaction.answered_ms(entries, sut) else {
                panic!(
                    "the cut waiver of {:?} names {transaction}, which no final response \
                     reaching the system under test answers yet: give the waiver once one has",
                    self.rule
                );
            };
            self.cut_until_ms = Some(at_ms);
        }
        self
    }

    /// Narrow a media waiver to the flow whose packets carry `ssrc`: a test
    /// that gives a shape of its own stream its own SSRC waives that shape
    /// and nothing else of the same party.
    pub fn on_stream(mut self, ssrc: u32) -> Self {
        self.ssrc = Some(ssrc);
        self
    }

    /// Narrow a media waiver to the findings first seen at the trace's instant
    /// `at_ms`, in milliseconds, or later: what one step of a run is known to
    /// do, and no step before it. A flow's findings of one kind are one
    /// finding, seen when the first was.
    pub fn seen_from(mut self, at_ms: u64) -> Self {
        self.seen_from_ms = Some(at_ms);
        self
    }

    /// Narrow to `method`: the dialog verdicts on its requests, the audit
    /// findings on its requests and their responses.
    pub fn on_method(mut self, method: impl Into<String>) -> Self {
        self.method = Some(method.into());
        self
    }

    /// Narrow a dialog-verdict waiver to the requests ending their
    /// subscription.
    pub fn terminating(mut self) -> Self {
        self.terminating = true;
        self
    }

    /// Narrow a dialog-verdict waiver to the verdicts recorded from now on.
    pub fn from_now(mut self) -> Self {
        self.since = Some(tokio::time::Instant::now());
        self
    }

    /// Narrow a dialog-verdict waiver to the verdicts recorded from now on,
    /// at most one per dialog.
    pub fn from_now_once_per_dialog(mut self) -> Self {
        self.since = Some(tokio::time::Instant::now());
        self.once_per_dialog = true;
        self
    }

    /// Narrow to the emitting party (a bind/lane name).
    pub fn on_party(mut self, party: impl Into<String>) -> Self {
        self.party = Some(party.into());
        self
    }

    /// Narrow to the offending message's 1-based wire position.
    pub fn at_position(mut self, position: usize) -> Self {
        self.position = Some(position);
        self
    }

    /// Opt out of the unused-waiver error (a legitimately conditional shape).
    pub fn conditional(mut self) -> Self {
        self.conditional = true;
        self
    }
}

/// A registered waiver plus whether it has filtered a finding this run.
pub(crate) struct WaiverState {
    pub scope: WaiverScope,
    pub used: Cell<bool>,
}

impl WaiverState {
    pub(crate) fn new(scope: WaiverScope) -> Self {
        WaiverState { scope, used: Cell::new(false) }
    }
}

/// How a finding's OFFENDING message maps to an emitting party (ADR-0024 §6).
/// Attribution always references the offending wire-entry's `from_lane`
/// structurally — never a detail string — differing only in how a bind key
/// resolves to a party name.
pub(crate) enum Attribution<'a> {
    /// Functional lane: resolve the `from_lane` addr through the recorder's
    /// addr→first-name map (one logical endpoint per socket); `sut` holds the
    /// names of the lanes the harness bound as SUT.
    AddrNames { names: &'a HashMap<SocketAddr, String>, sut: &'a HashSet<String> },
    /// Load lane: the `from_lane` sub-lane suffix (`ip:port#name` → `name`). Mux
    /// sockets carry SEVERAL logical legs, so the addr→first-name map would
    /// mis-attribute every co-socketed leg to the first bind — the sub-lane key
    /// is the leg's true identity. Every sub-lane is a simulated party; a peer
    /// the recording never bound is the system under test ([`UNRECORDED`]).
    SubLane,
}

/// The party a load-lane finding names when its charged address, or its
/// offending entry's sender, is an end of that entry with no recorded lane:
/// the system under test, the far end of every mux leg.
const UNRECORDED: &str = "(unrecorded)";

impl Attribution<'_> {
    /// Whether `party` is a simulated party: named, and not a SUT lane. An
    /// unattributed finding is not known to be a simulated party's.
    fn is_simulated(&self, party: Option<&str>) -> bool {
        match (party, self) {
            (None, _) => false,
            (Some(p), Attribution::AddrNames { sut, .. }) => !sut.contains(p),
            (Some(p), Attribution::SubLane) => p != UNRECORDED,
        }
    }

    /// Whether `party` is a lane the harness bound as SUT.
    fn is_sut(&self, party: Option<&str>) -> bool {
        match (party, self) {
            (Some(p), Attribution::AddrNames { sut, .. }) => sut.contains(p),
            (Some(p), Attribution::SubLane) => p == UNRECORDED,
            _ => false,
        }
    }
}

/// The party name of a `from_lane` bind key under an [`Attribution`].
fn party_of(from_lane: &Option<String>, attr: &Attribution) -> Option<String> {
    let key = from_lane.as_ref()?;
    match attr {
        Attribution::AddrNames { names: map, .. } => {
            let addr: SocketAddr = key.split('#').next()?.parse().ok()?;
            map.get(&addr).filter(|n| !n.is_empty()).cloned()
        }
        Attribution::SubLane => {
            key.split_once('#').map(|(_, name)| name.to_string()).filter(|n| !n.is_empty())
        }
    }
}

/// The wire entry of `f`'s offending message, when it names one.
fn offending_entry<'e>(
    f: &RfcFinding,
    entries: &'e [RecordedSipEntry],
) -> Option<&'e RecordedSipEntry> {
    f.offending.and_then(|idx| entries.get(idx.checked_sub(1)?))
}

/// The party a finding holds responsible: its `charged` bind where the rule
/// names one — the emitter of the offending message, or for an omission the
/// party that owed the message never sent — else the `from_lane` party of its
/// offending wire entry. `None` when the rule pinpoints neither.
fn finding_party(
    f: &RfcFinding,
    entries: &[RecordedSipEntry],
    attr: &Attribution,
) -> Option<String> {
    let entry = offending_entry(f, entries);
    if let Some(charged) = &f.charged {
        return bind_party(charged, entry, attr);
    }
    let entry = entry?;
    match (&entry.from_lane, attr) {
        (None, Attribution::SubLane) => Some(UNRECORDED.to_string()),
        (lane, _) => party_of(lane, attr),
    }
}

/// The party a charged bind names at the offending `entry`: its lane's
/// party, or on the load lane [`UNRECORDED`] when it is an end of the entry
/// the recording never bound.
fn bind_party(bind: &str, entry: Option<&RecordedSipEntry>, attr: &Attribution) -> Option<String> {
    let unrecorded = entry.is_some_and(|e| {
        (e.from_lane.is_none() && e.from.to_string() == bind)
            || (e.to_lane.is_none() && e.to.to_string() == bind)
    });
    match attr {
        Attribution::SubLane if unrecorded => Some(UNRECORDED.to_string()),
        _ => party_of(&Some(charged_lane(bind, entry)?), attr),
    }
}

/// The bind key a `charged` value names. A rule judged at the taker charges
/// the sender by the bare source address it saw; that address is the
/// offending entry's sender or taker, whose lane carries the sub-lane a mux
/// socket shares between legs. An address naming two different legs at the
/// entry's two ends (legs on one socket talking to each other) names no lane:
/// `None`, so the finding stays unattributed.
fn charged_lane(charged: &str, entry: Option<&RecordedSipEntry>) -> Option<String> {
    if charged.contains('#') {
        return Some(charged.to_string());
    }
    let mut ends = entry
        .into_iter()
        .flat_map(|e| [&e.from_lane, &e.to_lane])
        .flatten()
        .filter(|lane| lane.split('#').next() == Some(charged));
    match (ends.next(), ends.next()) {
        (Some(a), Some(b)) if a != b => None,
        (Some(a), _) => Some(a.clone()),
        (None, _) => Some(charged.to_string()),
    }
}

/// Whether `f` lies on a hop inside the system under test: its rule is
/// informative there and both its charged bind and the other end of its hop
/// resolve to lanes bound as SUT.
fn inside_sut(f: &RfcFinding, entries: &[RecordedSipEntry], attr: &Attribution) -> bool {
    let entry = offending_entry(f, entries);
    f.inside_sut(|bind| attr.is_sut(bind_party(bind, entry, attr).as_deref()))
}

/// The media measure's shape of a cut at the start.
pub(crate) const CUT_AT_START: &str = "cut-at-start";

/// The media measure's shape of a loss in the middle.
pub(crate) const LOST_IN_MIDDLE: &str = "lost-in-middle";

/// What a media finding is beside its rule: its kind's name, the SSRC its
/// flow's packets carry, and, for the measure's cut at the start, the
/// instant its last packet reached the element that kept it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MediaShape<'a> {
    pub kind: &'a str,
    pub ssrc: Option<u32>,
    pub arrived_until_ms: Option<u64>,
    /// The instant it was first seen; `None` for one of the media measure.
    pub seen_at_ms: Option<u64>,
}

/// Whether `w`'s kind, stream and start narrowings admit a finding of `shape`: a
/// waiver with none admits any finding but the media measure's; one naming
/// any admits a media finding of that kind and stream, seen since, alone. A
/// finding of the measure is admitted by a waiver naming its shape alone,
/// and a cut at the start by one whose bound its last packet reached the
/// element by.
fn admits(w: &WaiverScope, shape: Option<MediaShape>) -> bool {
    match shape {
        Some(shape) => {
            let measured = shape.kind == CUT_AT_START || shape.kind == LOST_IN_MIDDLE;
            let kind = match w.kind.as_deref() {
                Some(kind) => kind == shape.kind,
                None => !measured,
            };
            let bounded = shape.kind != CUT_AT_START
                || w.cut_until_ms
                    .zip(shape.arrived_until_ms)
                    .is_some_and(|(until, arrived)| arrived <= until);
            let since =
                w.seen_from_ms.is_none_or(|from| shape.seen_at_ms.is_some_and(|seen| seen >= from));
            kind && bounded && since && w.ssrc.is_none_or(|ssrc| shape.ssrc == Some(ssrc))
        }
        None => w.kind.is_none() && w.ssrc.is_none() && w.seen_from_ms.is_none(),
    }
}

/// Whether `w` covers `finding`, charged to `party`, whose offending message
/// is `offending`, of `shape` when it is a media finding: the rule matches,
/// the kind and stream (when scoped) are the finding's, the position (when
/// scoped) is the offending entry, the method (when scoped) is the one the
/// offending message's CSeq names, and the party is the one the waiver names
/// — or, for a party-less waiver, a simulated party.
fn covers(
    w: &WaiverScope,
    finding: &RfcFinding,
    party: Option<&str>,
    offending: Option<&RecordedSipEntry>,
    attr: &Attribution,
    shape: Option<MediaShape>,
) -> bool {
    if w.rule != finding.rule || !admits(w, shape) {
        return false;
    }
    if let Some(pos) = w.position {
        if finding.offending != Some(pos) {
            return false;
        }
    }
    if let Some(method) = &w.method {
        if offending.and_then(RecordedSipEntry::cseq_method).as_ref() != Some(method) {
            return false;
        }
    }
    match &w.party {
        Some(named) => party == Some(named.as_str()),
        None => attr.is_simulated(party),
    }
}

/// The findings a waiver set lets through, and the SUT findings it covered.
pub(crate) struct Waived<T> {
    /// The gating findings no waiver covers: the non-advisory ones, and the
    /// advisory ones of a rule that gates the SUT
    /// ([`rfc_rule_gates_sut`](sip_net_testkit::rfc_rule_gates_sut)) charged
    /// to it, less those on a hop inside the SUT of a rule informative there.
    pub gating: Vec<T>,
    /// Per rule, how many findings charged to the SUT a waiver covered.
    pub sut: BTreeMap<String, usize>,
    /// Per rule, how many findings charged to a simulated party a waiver
    /// covered.
    pub simulated: BTreeMap<String, usize>,
}

/// [`waive`] over the audit's wire entries of `events`.
fn survivors(
    findings: &[RfcFinding],
    events: &[Stamped<SignalingNetworkEvent>],
    waivers: &[WaiverState],
    attr: &Attribution,
) -> Waived<(RfcFinding, Option<String>)> {
    waive(findings, &[], &audit_wire_entries(events), waivers, attr)
}

/// The gating findings ([`Waived::gating`]) that SURVIVE the waivers (marking each covering
/// waiver used) — the shared core of both apply variants. Attribution
/// references each finding's `offending` index into `entries` directly. Takes
/// the PRE-EVALUATED suite output and wire entries so a caller that already
/// built them (the finish gate) never builds them twice. `shapes` holds the
/// shape of each media finding, in the order of `findings`; a finding past
/// its end is no media finding.
fn waive(
    findings: &[RfcFinding],
    shapes: &[MediaShape],
    entries: &[RecordedSipEntry],
    waivers: &[WaiverState],
    attr: &Attribution,
) -> Waived<(RfcFinding, Option<String>)> {
    let mut out = Waived { gating: Vec::new(), sut: BTreeMap::new(), simulated: BTreeMap::new() };
    for (i, f) in findings.iter().enumerate() {
        let party = finding_party(f, entries, attr);
        let gates = !f.advisory
            || (sip_net_testkit::rfc_rule_gates_sut(&f.rule) && attr.is_sut(party.as_deref()));
        if !gates || inside_sut(f, entries, attr) {
            continue;
        }
        let shape = shapes.get(i).copied();
        let offending = offending_entry(f, entries);
        let mut waived = false;
        for w in waivers {
            if covers(&w.scope, f, party.as_deref(), offending, attr, shape) {
                w.used.set(true);
                waived = true;
            }
        }
        if !waived {
            out.gating.push((f.clone(), party));
        } else if attr.is_simulated(party.as_deref()) {
            *out.simulated.entry(f.rule.clone()).or_default() += 1;
        } else {
            *out.sut.entry(f.rule.clone()).or_default() += 1;
        }
    }
    out
}

/// Apply the waivers to the PRE-EVALUATED audit findings: drop every
/// gating finding a waiver covers (marking that waiver used), returning
/// each remaining gating finding with the party it charges, and the waived SUT
/// findings per rule — the functional-lane (addr→name) attribution. `entries`
/// are the audit's wire entries of the events the findings judge
/// ([`audit_wire_entries`]).
pub(super) fn apply_waivers(
    findings: &[RfcFinding],
    entries: &[RecordedSipEntry],
    waivers: &[WaiverState],
    names: &HashMap<SocketAddr, String>,
    sut: &HashSet<String>,
) -> Waived<(RfcFinding, Option<String>)> {
    waive(findings, &[], entries, waivers, &Attribution::AddrNames { names, sut })
}

/// [`apply_waivers`] over media findings, `shapes` the shape of each in
/// their order: a waiver narrowed to a kind or a stream covers those of
/// that kind and stream alone.
pub(super) fn apply_media_waivers(
    findings: &[RfcFinding],
    shapes: &[MediaShape],
    waivers: &[WaiverState],
    names: &HashMap<SocketAddr, String>,
    sut: &HashSet<String>,
) -> Waived<(RfcFinding, Option<String>)> {
    waive(findings, shapes, &[], waivers, &Attribution::AddrNames { names, sut })
}

/// The finding-preserving apply variant (ADR-0024 §6): the surviving structured
/// [`RfcFinding`]s, so the load driver can bucket them by rule id (not by "first
/// error seen"). Marks each covering waiver used (read `WaiverState::used`
/// after, per campaign). `attr` is the lane's party attribution. Evaluates the
/// suite itself — the load lane has no shared report to reuse a set from.
pub(crate) fn apply_waivers_findings(
    events: &[Stamped<SignalingNetworkEvent>],
    waivers: &[WaiverState],
    attr: &Attribution,
) -> Vec<RfcFinding> {
    let findings = sip_net_testkit::evaluate_rfc_findings(events);
    survivors(&findings, events, waivers, attr).gating.into_iter().map(|(f, _)| f).collect()
}

/// The declared waivers that filtered NOTHING and are not `conditional` — an
/// error at `finish()`.
pub(super) fn unused_waivers(waivers: &[WaiverState]) -> Vec<&WaiverScope> {
    waivers
        .iter()
        .filter(|w| {
            crate::dialogs::is_partyless_dialog_waiver(&w.scope)
                || (!w.used.get() && !w.scope.conditional)
        })
        .map(|w| &w.scope)
        .collect()
}

#[cfg(test)]
mod tests;
mod transaction;

pub use transaction::Transaction;
