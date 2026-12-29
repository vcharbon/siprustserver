//! **RFC-audit acceptance scoping** for the failover harness: which recorded
//! deviations gate the run, which are accepted and which are explained.
//!
//! Three scopes:
//! - a **lifetime waiver** — the rule is not judged at all on this run (no
//!   baseline left in the recording);
//! - an **acceptance window** — the rule is accepted only on messages captured
//!   inside the window (opened at a strike), and gates everywhere else,
//!   so establishment and every fault-free scenario still judge it in full;
//! - a **promise** of an ADR, in every tier, recorded as explained: a
//!   caller's extra 100 Trying a change of serving node explains (ADR-0055 §11,
//!   `serving_node_trying`), a response the proxy sends to the call's owner
//!   past its Via (ADR-0055 §8, `call_owner`), the owner that Via names gone or
//!   the response a dialling INVITE's, a CSeq a request lost with its connection
//!   leaves out (ADR-0089 §2, `lost_request`), a worker's answers to two copies
//!   of a health probe (ADR-0050 §2, `health_answer`), the ACK of a refused
//!   INVITE its sender never sent and holds nothing of (ADR-0055 §12, `unheld_ack`).
//!
//! A window is anchored on the recording's **capture order** (`seq`), not on a
//! timestamp: under a paused clock many messages share one `at_ms`/`sent_ms`, so
//! only `seq` can say "before the arm" exactly (`layer_harness::EventSequencer`).
//!
//! A finding is placed in a window through its `RfcFinding::offending` wire-entry
//! index; a finding the rule cannot pin to an entry is unattributable and gates.
//! Every window is opened by one row of the window table ([`crate::windows`]),
//! and an accepted finding names it.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::ops::RangeInclusive;
use std::sync::{Arc, OnceLock};

use layer_harness::Stamped;
use sip_message::Method;
use sip_net_testkit::{CaptureIndex, CrossMessageAuditRule, DialogKey, SignalingNetworkEvent};

use crate::windows::{Kind, Row, TABLE};

mod audited;
mod call_owner;
mod health_answer;
mod lost_request;
mod serving_node_trying;
mod unheld_ack;

pub use audited::AuditedEvents;
pub use call_owner::OwnerFacts;

/// What a run did that may explain a caller's 100 beyond one per INVITE: a
/// change of the node serving it.
#[derive(Clone, Copy, Debug, Default)]
pub struct ServingChanges<'a> {
    /// A node asked a call's routing decision again (ADR-0047 D4, ADR-0070).
    pub reasked: bool,
    /// A node relayed a routed message to the worker holding its call
    /// (ADR-0047 D1).
    pub relayed: bool,
    /// The addresses whose process was started again in place, each with the
    /// capture instant from which the node there is another.
    pub restarts: &'a [(SocketAddr, u64)],
}

/// One RFC-audit rule accepted over a bounded slice of the run, in capture
/// order, by one row of the window table.
struct AcceptanceWindow {
    /// The window-table row that opened it.
    row: &'static str,
    /// The row's place in the window table: windows take findings in it.
    order: usize,
    /// The audit rule `name()` accepted inside the window.
    rule: &'static str,
    /// Recording `seq` of the last event captured BEFORE the window opened, so
    /// the window covers strictly-later captures only.
    from_seq: u64,
    /// Recording `seq` the window closed at; `None` ⇒ open to the end of the run.
    until_seq: Option<u64>,
    /// At most one offending request per dialog is accepted when set; a
    /// second request of a dialog the window already accepted one of gates.
    once_per_dialog: bool,
    /// What the window admits of an offending message beyond its rule and
    /// span; `None` admits every one.
    admits: Option<Admits>,
    /// The window closes when the test declares its incident over.
    closes_when_over: bool,
}

/// A window's test of an offending message: the message's index in the
/// capture, the capture, and the capture `seq` the window opened after (an
/// entry at or below it was captured before the window).
pub type Admits = fn(usize, &CaptureIndex, u64) -> bool;

impl AcceptanceWindow {
    /// Whether the message captured at `seq` falls inside this window.
    fn covers(&self, seq: u64) -> bool {
        seq > self.from_seq && self.until_seq.is_none_or(|until| seq <= until)
    }

    /// Whether the window takes the offending message at index `i` of
    /// `capture`: inside its span and admitted by its test.
    fn takes(&self, i: usize, capture: &CaptureIndex) -> bool {
        let Some(entry) = capture.entry(i) else { return false };
        self.covers(entry.seq) && self.admits.is_none_or(|admits| admits(i, capture, self.from_seq))
    }
}

/// One audit finding as the failover gate carries it: `(rule, lane, detail)`.
pub type Finding = (String, String, String);

/// A finding a window accepted, with the window-table row that took it.
pub type Accepted = (Finding, &'static str);

/// A finding a promise of ADR-0055 explains, with the promise.
pub type Explained = (Finding, &'static str);

/// The cross-message audit of one run, classified.
#[derive(Default)]
pub struct Partitioned {
    /// The findings that fail the run.
    pub gating: Vec<Finding>,
    /// The findings a window took, each with its row.
    pub accepted: Vec<Accepted>,
    /// The findings a promise explains, each with the promise: recorded,
    /// never gating.
    pub explained: Vec<Explained>,
    /// The findings of a rule informative inside the system under test, on a
    /// hop whose two ends are both under test: recorded, never gating.
    pub informative: Vec<Finding>,
}

/// `(rule, lane, detail)` findings reduced to the `(lane, detail)` pairs the
/// assertion messages render.
pub fn lane_details(findings: Vec<Finding>) -> Vec<(String, String)> {
    findings.into_iter().map(|(_, lane, detail)| (lane, detail)).collect()
}

/// The declared RFC-audit scoping of one harness run: the lifetime waivers plus
/// the acceptance windows, and the classification they imply.
#[derive(Default)]
pub struct RfcAcceptance {
    /// Rule `name()`s waived for the whole run, each with its justification.
    waived: BTreeMap<String, String>,
    /// Window-scoped acceptances, in the order their rows stand in the window
    /// table; outside every window the rule gates in full.
    windows: Vec<AcceptanceWindow>,
    /// When a message may be lost with its connection, in ms
    /// ([`excuse_what_connections_lose`](Self::excuse_what_connections_lose)).
    lost_with_connections: OnceLock<RangeInclusive<u64>>,
}

impl RfcAcceptance {
    /// A message sent in `sent_ms` and read by nobody was lost with the connection it was on,
    /// as one a loss model drops is: what the audit explains by that loss, it does. The first
    /// span given holds for the run.
    pub fn excuse_what_connections_lose(&self, sent_ms: RangeInclusive<u64>) {
        self.lost_with_connections.get_or_init(|| sent_ms);
    }

    /// `events`, with what this run excuses told as lost.
    pub fn with_what_is_lost(
        &self,
        events: Vec<Stamped<SignalingNetworkEvent>>,
    ) -> Vec<Stamped<SignalingNetworkEvent>> {
        match self.lost_with_connections.get() {
            Some(sent_ms) => audited::with_unread_sends_lost(events, sent_ms),
            None => events,
        }
    }

    /// Stop judging `rule` for the rest of the run (the coarse scope), for
    /// the reason `justification` states.
    pub fn waive_lifetime(&mut self, rule: &str, justification: &str) {
        self.waived.insert(rule.to_string(), justification.to_string());
    }

    /// The lifetime waivers, each rule with its justification.
    pub fn lifetime_waivers(&self) -> &BTreeMap<String, String> {
        &self.waived
    }

    /// Open the windows of `row`, an RFC-window row, over every message
    /// captured AFTER `from_seq` (the recording's high-water mark at the
    /// strike): one per rule it names.
    pub fn open_row(&mut self, row: &'static Row, from_seq: u64) {
        let Kind::Rfc { rules, once_per_dialog, admits } = row.kind else { return };
        let order = TABLE.iter().position(|r| std::ptr::eq(r, row)).unwrap_or(usize::MAX);
        for rule in rules {
            let at = self.windows.partition_point(|w| w.order <= order);
            self.windows.insert(
                at,
                AcceptanceWindow {
                    row: row.id,
                    order,
                    rule,
                    from_seq,
                    until_seq: None,
                    once_per_dialog,
                    admits,
                    closes_when_over: row.closes_when_over,
                },
            );
        }
    }

    /// Close at `until_seq` every open window whose row closes when its
    /// incident is over.
    pub fn close_over(&mut self, until_seq: u64) {
        for w in self.windows.iter_mut().filter(|w| w.closes_when_over && w.until_seq.is_none()) {
            w.until_seq = Some(until_seq);
        }
    }

    /// Whether `rule` carries a lifetime waiver.
    pub fn waived(&self, rule: &str) -> bool {
        self.waived.contains_key(rule)
    }

    /// The row whose window takes the finding of `rule` whose offending
    /// message is the 1-based `offending` index into `capture`, the first in
    /// table order. A finding with no pinned message is never accepted — it
    /// cannot be placed in the run.
    pub fn accepts(
        &self,
        rule: &str,
        offending: Option<usize>,
        capture: &CaptureIndex,
    ) -> Option<&'static str> {
        self.taker(rule, offending, capture, &mut DialogRequests::default())
    }

    /// The row whose window takes the finding, the first in table order. The
    /// windows of `rule` that take one request per dialog share it: they take
    /// only the first request of a dialog any of them took (`per_dialog`).
    fn taker(
        &self,
        rule: &str,
        offending: Option<usize>,
        capture: &CaptureIndex,
        per_dialog: &mut DialogRequests,
    ) -> Option<&'static str> {
        let i = offending.and_then(|i| i.checked_sub(1))?;
        let mut first = None;
        self.windows.iter().filter(|w| w.rule == rule && w.takes(i, capture)).find_map(|w| {
            let taken = !w.once_per_dialog
                || *first.get_or_insert_with(|| per_dialog.first_of_its_dialog(offending, capture));
            taken.then_some(w.row)
        })
    }

    /// The full-suite findings of `events` that gate: judged (`judged`),
    /// not waived for the run, taken by no window, not informative inside the
    /// system under test (`is_sut` holding both ends of the hop), and
    /// explained by no promise (`promise`) in a run that did what `run` and
    /// `owners` state — the same classification [`partition`](Self::partition) applies.
    pub fn full_suite_gating(
        &self,
        events: &[Stamped<SignalingNetworkEvent>],
        is_sut: impl Fn(&str) -> bool,
        run: ServingChanges<'_>,
        owners: &OwnerFacts,
    ) -> Vec<sip_net_testkit::RfcFinding> {
        let capture = CaptureIndex::new(sip_net_testkit::audit_wire_entries(events));
        let explained = |f: &sip_net_testkit::RfcFinding| {
            promise(&f.rule, f.offending, (&capture, &capture), run, owners).is_some()
        };
        sip_net_testkit::evaluate_rfc_findings(events)
            .into_iter()
            .filter(|f| judged(&f.rule, f.advisory, f.charged.as_deref(), &is_sut))
            .filter(|f| !self.waived(&f.rule))
            .filter(|f| self.accepts(&f.rule, f.offending, &capture).is_none())
            .filter(|f| !f.inside_sut(&is_sut) && !explained(f))
            .collect()
    }

    /// Run the cross-message audit over `audited` and classify the findings it
    /// judges (`judged`). A rule decided at one node reads every bind's
    /// events, a rule that compares two messages of one transaction the same
    /// with the workers as one sender; every other one those of the endpoints, what a scoped-out bind
    /// sent not judged at its taker.
    ///
    /// A finding is accepted, by the row of the first window taking it, when
    /// its OFFENDING message was captured inside a window for its rule; else
    /// explained by the promise (`promise`) that covers it in a run that did
    /// what `run` and `owners` state; else informative when its rule is
    /// informative inside the system under test and `is_sut` holds both ends of
    /// its hop ([`sip_net_testkit::rfc_finding_inside_sut`]); else it gates. A
    /// lifetime-waived rule is dropped outright; an unattributable finding
    /// gates.
    pub fn partition(
        &self,
        audited: &AuditedEvents,
        is_sut: impl Fn(&str) -> bool,
        run: ServingChanges<'_>,
        owners: &OwnerFacts,
    ) -> Partitioned {
        let mut out = Partitioned::default();
        let whole = CaptureIndex::new(sip_net_testkit::audit_wire_entries(&audited.every_node));
        let all = sip_net_testkit::rfc_cross_message_rules();
        let at_every_node = all.iter().filter(|r| audited::at_every_node(r.name()));
        self.classify(at_every_node, (&audited.every_node, &whole), &is_sut, run, owners, &mut out);
        let across = all.iter().filter(|r| audited::across_workers(r.name()));
        self.classify(across, (&audited.one_worker, &whole), &is_sut, run, owners, &mut out);
        let scoped = sip_net_testkit::rfc_cross_message_rules_scoped(audited.scoped_out.clone());
        let at_endpoints = scoped
            .iter()
            .filter(|r| !audited::at_every_node(r.name()) && !audited::across_workers(r.name()));
        self.classify(at_endpoints, (&audited.endpoints, &whole), &is_sut, run, owners, &mut out);
        out
    }

    /// Classify into `out` the findings of `rules` over `events`, part of the run
    /// whose capture at every node is `whole`, as
    /// [`partition`](Self::partition) states.
    fn classify<'r>(
        &self,
        rules: impl Iterator<Item = &'r Arc<dyn CrossMessageAuditRule>>,
        (events, whole): (&[Stamped<SignalingNetworkEvent>], &CaptureIndex),
        is_sut: impl Fn(&str) -> bool,
        run: ServingChanges<'_>,
        owners: &OwnerFacts,
        out: &mut Partitioned,
    ) {
        let capture = CaptureIndex::new(sip_net_testkit::audit_wire_entries(events));
        let projections = sip_net_testkit::Projections::default();
        let pass = sip_net_testkit::AuditPass::new(&projections, events);
        for rule in rules.filter(|r| !self.waived(r.name())) {
            let mut per_dialog = DialogRequests::default();
            for (lane, detail, offending, charged, counterpart) in rule.check_pass(&pass) {
                if !judged(rule.name(), rule.force_advisory(), charged.as_deref(), &is_sut) {
                    continue;
                }
                let finding = (rule.name().to_string(), lane, detail);
                let inside = sip_net_testkit::rfc_finding_inside_sut(
                    rule.name(),
                    charged.as_deref(),
                    counterpart.as_deref(),
                    &is_sut,
                );
                if let Some(row) = self.taker(rule.name(), offending, &capture, &mut per_dialog) {
                    out.accepted.push((finding, row));
                } else if let Some(promise) =
                    promise(rule.name(), offending, (&capture, whole), run, owners)
                {
                    out.explained.push((finding, promise));
                } else if inside {
                    out.informative.push(finding);
                } else {
                    out.gating.push(finding);
                }
            }
        }
    }
}

/// The promise that explains the finding of `rule` whose offending
/// message is the 1-based `offending` index into `capture`, in a run whose capture
/// at every node is `whole` and that did what `run` and `owners` state.
fn promise(
    rule: &str,
    offending: Option<usize>,
    (capture, whole): (&CaptureIndex, &CaptureIndex),
    run: ServingChanges<'_>,
    owners: &OwnerFacts,
) -> Option<&'static str> {
    if serving_node_trying::explained(rule, offending, (capture, whole), run, &owners.proxies) {
        return Some(serving_node_trying::PROMISE);
    }
    if lost_request::explained(rule, offending, capture, whole) {
        return Some(lost_request::PROMISE);
    }
    if unheld_ack::explained(rule, offending, capture, whole) {
        return Some(unheld_ack::PROMISE);
    }
    if health_answer::explained(rule, offending, capture) {
        return Some(health_answer::PROMISE);
    }
    call_owner::explained(rule, offending, capture, owners).then_some(call_owner::PROMISE)
}

/// Whether the failover audit judges a finding of `rule` charged to `charged`:
/// every finding of a rule that is not `advisory`, and, of an advisory rule
/// that gates the system under test ([`sip_net_testkit::rfc_rule_gates_sut`]),
/// those charged to a party `is_sut` holds. Any other advisory finding is
/// dropped.
fn judged(
    rule: &str,
    advisory: bool,
    charged: Option<&str>,
    is_sut: impl Fn(&str) -> bool,
) -> bool {
    !advisory || (sip_net_testkit::rfc_rule_gates_sut(rule) && charged.is_some_and(is_sut))
}

/// The one accepted request of each dialog: its method and CSeq number.
#[derive(Default)]
struct DialogRequests(HashMap<DialogKey, (Method, u32)>);

impl DialogRequests {
    /// Whether the request at `offending` is the first of its dialog accepted,
    /// or a copy of it on another hop; an unreadable entry is not.
    fn first_of_its_dialog(&mut self, offending: Option<usize>, capture: &CaptureIndex) -> bool {
        let message = offending.and_then(|i| i.checked_sub(1)).and_then(|i| capture.message(i));
        let Some((req, method)) = message.and_then(|m| Some((m, m.method()?))) else {
            return false;
        };
        let request = (method.clone(), req.cseq);
        let first = self.0.entry(req.dialog()).or_insert_with(|| request.clone());
        *first == request
    }
}

#[cfg(test)]
mod tests;
