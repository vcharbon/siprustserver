//! **RFC-audit acceptance scoping** for the failover harness: which recorded
//! deviations gate the run, which are accepted and which are explained.
//!
//! Three scopes:
//! - a **lifetime waiver** — the rule is not judged at all on this run (no
//!   baseline left in the recording);
//! - an **acceptance window** — the rule is accepted only on messages captured
//!   inside the window (opened at a strike), and gates everywhere else,
//!   so establishment and every fault-free scenario still judge it in full;
//! - a **promise** of ADR-0055, in every tier, recorded as explained: a
//!   caller's extra 100 Trying a change of serving node explains (§11,
//!   `serving_node_trying`), a response the proxy sends to the call's owner
//!   past its Via (§8, `call_owner`), the owner that Via names gone or the
//!   response a dialling INVITE's.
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
use std::sync::Arc;

use layer_harness::Stamped;
use sip_message::Method;
use sip_net_testkit::{CaptureIndex, CrossMessageAuditRule, DialogKey, SignalingNetworkEvent};

use crate::windows::{Kind, Row, TABLE};

mod audited;
mod call_owner;
mod serving_node_trying;

pub use audited::AuditedEvents;
pub use call_owner::OwnerFacts;

/// What a run did that may explain a caller's 100 beyond one per INVITE: a
/// change of the node serving it.
#[derive(Clone, Copy, Debug, Default)]
pub struct ServingChanges {
    /// A node asked a call's routing decision again (ADR-0047 D4, ADR-0070).
    pub reasked: bool,
    /// A node relayed a routed message to the worker holding its call
    /// (ADR-0047 D1).
    pub relayed: bool,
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
}

impl RfcAcceptance {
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
        run: ServingChanges,
        owners: &OwnerFacts,
    ) -> Vec<sip_net_testkit::RfcFinding> {
        let capture = CaptureIndex::new(sip_net_testkit::audit_wire_entries(events));
        let explained = |f: &sip_net_testkit::RfcFinding| {
            promise(&f.rule, f.offending, &capture, run, owners).is_some()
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
    /// events; every other one those of the endpoints, what a scoped-out bind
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
        run: ServingChanges,
        owners: &OwnerFacts,
    ) -> Partitioned {
        let mut out = Partitioned::default();
        let all = sip_net_testkit::rfc_cross_message_rules();
        let at_every_node = all.iter().filter(|r| audited::at_every_node(r.name()));
        self.classify(at_every_node, &audited.every_node, &is_sut, run, owners, &mut out);
        let scoped = sip_net_testkit::rfc_cross_message_rules_scoped(audited.scoped_out.clone());
        let at_endpoints = scoped.iter().filter(|r| !audited::at_every_node(r.name()));
        self.classify(at_endpoints, &audited.endpoints, &is_sut, run, owners, &mut out);
        out
    }

    /// Classify into `out` the findings of `rules` over `events`, as
    /// [`partition`](Self::partition) states.
    fn classify<'r>(
        &self,
        rules: impl Iterator<Item = &'r Arc<dyn CrossMessageAuditRule>>,
        events: &[Stamped<SignalingNetworkEvent>],
        is_sut: impl Fn(&str) -> bool,
        run: ServingChanges,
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
                } else if let Some(promise) = promise(rule.name(), offending, &capture, run, owners)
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

/// The promise of ADR-0055 that explains the finding of `rule` whose offending
/// message is the 1-based `offending` index into `capture`, in a run that did
/// what `run` and `owners` state.
fn promise(
    rule: &str,
    offending: Option<usize>,
    capture: &CaptureIndex,
    run: ServingChanges,
    owners: &OwnerFacts,
) -> Option<&'static str> {
    if serving_node_trying::explained(rule, offending, capture, run) {
        return Some(serving_node_trying::PROMISE);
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
mod tests {
    use std::collections::HashSet;

    use sip_net_testkit::RecordedSipEntry;

    use super::*;
    use crate::proxy_reads::ProxyReads;
    use crate::windows::row;

    fn entry(seq: u64, raw: String) -> RecordedSipEntry {
        RecordedSipEntry {
            seq,
            from: "127.0.0.1:5080".parse().unwrap(),
            to: "127.0.0.1:5070".parse().unwrap(),
            raw: raw.into_bytes(),
            sent_ms: seq,
            received_ms: None,
            delivered: true,
            recv_note: None,
            reemit: None,
            from_lane: None,
            to_lane: None,
        }
    }

    fn request(method: &str, cseq: u32, branch: &str) -> String {
        format!(
            "{method} sip:b@x SIP/2.0\r\nContact: <sip:fixture@192.0.2.99>\r\nVia: SIP/2.0/UDP 127.0.0.1:5080;branch={branch}\r\n\
             From: <sip:a@x>;tag=a\r\nTo: <sip:b@x>;tag=b\r\nCall-ID: c1\r\n\
             CSeq: {cseq} {method}\r\nContent-Length: 0\r\n\r\n"
        )
    }

    fn opened(ids: &[&str], from_seq: u64) -> RfcAcceptance {
        let mut acceptance = RfcAcceptance::default();
        for id in ids {
            acceptance.open_row(row(id).expect("a row of the table"), from_seq);
        }
        acceptance
    }

    /// `events` with every bind an endpoint.
    fn audited(events: &[Stamped<SignalingNetworkEvent>]) -> AuditedEvents {
        AuditedEvents::of(events.to_vec(), HashSet::new())
    }

    const PROXY: &str = "127.0.0.1:5080";
    const WORKER: &str = "127.0.0.1:5091";
    const OTHER_WORKER: &str = "127.0.0.1:5092";
    const UNACKED_NON_2XX: &str = "unacked-invite-non-2xx-final";

    fn sent(raw: String, to: &str, seq: u64) -> Stamped<SignalingNetworkEvent> {
        sent_at(PROXY, raw, to, seq)
    }

    fn taken(raw: String, src: &str, seq: u64) -> Stamped<SignalingNetworkEvent> {
        taken_at(PROXY, raw, src, seq)
    }

    fn sent_at(bind: &str, raw: String, to: &str, seq: u64) -> Stamped<SignalingNetworkEvent> {
        let event = SignalingNetworkEvent::SendCalled {
            bind_key: bind.to_string(),
            to: to.parse().unwrap(),
            msg: raw.into_bytes(),
        };
        Stamped { event, seq, at_ms: seq }
    }

    fn taken_at(bind: &str, raw: String, src: &str, seq: u64) -> Stamped<SignalingNetworkEvent> {
        let event = SignalingNetworkEvent::RecvItem {
            bind_key: bind.to_string(),
            disposition: sip_net::types::RecvDisposition::Delivered,
            wire: sip_net_testkit::WireStamp::of_bytes(raw.as_bytes()),
            packet: sip_net::types::UdpPacket::unparsed(
                raw.into_bytes(),
                src.parse().unwrap(),
                seq,
            ),
        };
        Stamped { event, seq, at_ms: seq }
    }

    /// The proxy INVITEs a worker, takes its 486 and ACKs another worker,
    /// where RFC 3261 §17.1.1.3 owes the ACK at the INVITE's destination.
    fn acked_at_another_worker() -> Vec<Stamped<SignalingNetworkEvent>> {
        let head = |start: &str, cseq: &str, to_tag: &str| {
            format!(
                "{start}\r\nVia: SIP/2.0/UDP {PROXY};branch=z9hG4bK-w1\r\nMax-Forwards: 70\r\n\
                 From: <sip:a@x>;tag=a\r\nTo: <sip:b@x>{to_tag}\r\nCall-ID: c1\r\nCSeq: {cseq}\r\n"
            )
        };
        let invite = head("INVITE sip:b@x SIP/2.0", "1 INVITE", "")
            + &format!("Contact: <sip:a@{PROXY}>\r\nAllow: INVITE, ACK, CANCEL, BYE\r\n")
            + "Supported: timer\r\nContent-Length: 0\r\n\r\n";
        let busy =
            head("SIP/2.0 486 Busy Here", "1 INVITE", ";tag=b") + "Content-Length: 0\r\n\r\n";
        let ack = head("ACK sip:b@x SIP/2.0", "1 ACK", ";tag=b") + "Content-Length: 0\r\n\r\n";
        vec![sent(invite, WORKER, 1), taken(busy, WORKER, 2), sent(ack, OTHER_WORKER, 3)]
    }

    #[test]
    fn an_ack_at_another_worker_is_informative_only_inside_the_sut() {
        let acceptance = RfcAcceptance::default();
        let events = acked_at_another_worker();
        let rules = |findings: &[Finding]| -> Vec<String> {
            findings.iter().map(|(rule, ..)| rule.clone()).collect()
        };
        let run = ServingChanges::default();
        let inside = acceptance.partition(&audited(&events), |_| true, run, &OwnerFacts::default());
        assert_eq!(rules(&inside.gating), Vec::<String>::new());
        assert_eq!(rules(&inside.informative), [UNACKED_NON_2XX]);

        let border = acceptance.partition(
            &audited(&events),
            |bind| bind == PROXY,
            run,
            &OwnerFacts::default(),
        );
        assert_eq!(rules(&border.gating), [UNACKED_NON_2XX]);
        assert!(border.informative.is_empty(), "a hop to a simulated party gates");
    }

    const CALLER: &str = "127.0.0.1:5060";
    const EXTRA_TRYING: &str = "proxy-100-trying-not-forwarded";

    /// A caller sends an initial INVITE to the proxy, which forwards it to a
    /// worker and relays that worker's 100, then relays a 100 of the same
    /// INVITE from another worker: the caller takes two 100s for her one
    /// INVITE. Both binds record each message they sent or took, so the
    /// proxy, taking and sending the one establishing INVITE, is a relay lane
    /// the rule does not judge as the 100s' taker.
    fn a_100_from_each_of_two_workers() -> Vec<Stamped<SignalingNetworkEvent>> {
        let caller_via = format!("Via: SIP/2.0/UDP {CALLER};branch=z9hG4bK-c1\r\n");
        let proxy_via = format!("Via: SIP/2.0/UDP {PROXY};branch=z9hG4bK-p1\r\n");
        let dialog = "From: <sip:a@x>;tag=a\r\nTo: <sip:b@x>\r\nCall-ID: c1\r\nCSeq: 1 INVITE\r\n";
        let invite = |vias: &str| {
            format!(
                "INVITE sip:b@x SIP/2.0\r\n{vias}Max-Forwards: 70\r\n{dialog}\
                 Contact: <sip:a@{CALLER}>\r\nContent-Length: 0\r\n\r\n"
            )
        };
        let trying =
            |vias: &str| format!("SIP/2.0 100 Trying\r\n{vias}{dialog}Content-Length: 0\r\n\r\n");
        let both = format!("{proxy_via}{caller_via}");
        vec![
            sent_at(CALLER, invite(&caller_via), PROXY, 1),
            taken(invite(&caller_via), CALLER, 2),
            sent(invite(&both), WORKER, 3),
            taken(trying(&both), WORKER, 4),
            sent(trying(&caller_via), CALLER, 5),
            taken_at(CALLER, trying(&caller_via), PROXY, 6),
            taken(trying(&both), OTHER_WORKER, 7),
            sent(trying(&caller_via), CALLER, 8),
            taken_at(CALLER, trying(&caller_via), PROXY, 9),
        ]
    }

    fn of_rule<'a, T>(findings: &'a [T], finding: impl Fn(&'a T) -> &'a Finding) -> Vec<&'a T> {
        findings.iter().filter(|f| finding(f).0 == EXTRA_TRYING).collect()
    }

    #[test]
    fn a_callers_100_a_change_of_serving_node_explains_is_explained() {
        let acceptance = RfcAcceptance::default();
        let events = a_100_from_each_of_two_workers();
        let at_the_proxy = |bind: &str| bind == PROXY;

        let unexplained = acceptance.partition(
            &audited(&events),
            at_the_proxy,
            ServingChanges::default(),
            &OwnerFacts::default(),
        );
        assert_eq!(of_rule(&unexplained.gating, |f| f).len(), 1, "a run that changed no node");
        assert!(of_rule(&unexplained.explained, |(f, _)| f).is_empty());

        for run in [
            ServingChanges { reasked: true, relayed: false },
            ServingChanges { reasked: false, relayed: true },
        ] {
            let out =
                acceptance.partition(&audited(&events), at_the_proxy, run, &OwnerFacts::default());
            let explained = of_rule(&out.explained, |(f, _)| f);
            assert_eq!(explained.len(), 1, "{run:?}");
            let ((_, lane, _), promise) = explained[0];
            assert_eq!(
                (lane.as_str(), *promise),
                (CALLER, "ADR-0055 §11 (a change of serving node)")
            );
            assert!(of_rule(&out.gating, |f| f).is_empty(), "{run:?}");
            assert!(of_rule(&out.informative, |f| f).is_empty(), "{run:?}");
        }
    }

    #[test]
    fn the_full_suite_gates_an_ack_at_another_worker_only_at_the_border() {
        let acceptance = RfcAcceptance::default();
        let events = acked_at_another_worker();
        let rules = |findings: Vec<sip_net_testkit::RfcFinding>| -> Vec<String> {
            findings.into_iter().map(|f| f.rule).collect()
        };
        let run = ServingChanges::default();
        let inside = acceptance.full_suite_gating(&events, |_| true, run, &OwnerFacts::default());
        assert!(rules(inside).iter().all(|r| r != UNACKED_NON_2XX), "both ends under test");
        let border = acceptance.full_suite_gating(
            &events,
            |bind| bind == PROXY,
            run,
            &OwnerFacts::default(),
        );
        assert!(rules(border).iter().any(|r| r == UNACKED_NON_2XX), "a simulated worker gates");
    }

    const TIER_RULE: &str = "response-destination";
    const ELSEWHERE: &str = "127.0.0.1:5999";

    /// A 200 carrying `vias`, topmost first.
    fn ok_through(vias: &[&str]) -> String {
        let vias: String = vias.iter().map(|v| format!("Via: SIP/2.0/UDP {v}\r\n")).collect();
        format!(
            "SIP/2.0 200 OK\r\n{vias}From: <sip:a@x>;tag=a\r\nTo: <sip:b@x>;tag=b\r\n\
             Call-ID: c1\r\nCSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n"
        )
    }

    /// How the findings of [`TIER_RULE`] over a run classify.
    #[derive(Debug, Default, PartialEq)]
    struct Tier {
        gating: usize,
        explained: usize,
        informative: usize,
        full_suite: usize,
    }

    /// The findings of [`TIER_RULE`] over `events`, the proxy and both workers
    /// under test, the proxy holding every worker but `gone` at its address.
    fn tier(events: &[Stamped<SignalingNetworkEvent>], gone: &[&str]) -> Tier {
        let acceptance = RfcAcceptance::default();
        let ours = |bind: &str| [PROXY, WORKER, OTHER_WORKER].contains(&bind);
        let mut proxy = ProxyReads::on([PROXY.to_string()]);
        let mut owners = OwnerFacts::default();
        for (ordinal, at) in [("b1", WORKER), ("b2", OTHER_WORKER)] {
            proxy.read(at.parse().unwrap(), !gone.contains(&at), 0, 0);
            owners.workers.insert(ordinal.into(), HashSet::from([at.parse().unwrap()]));
        }
        owners.proxies.push(proxy);
        let run = ServingChanges::default();
        let out = acceptance.partition(&audited(events), ours, run, &owners);
        let full = acceptance.full_suite_gating(events, ours, run, &owners);
        let of_tier = |(rule, ..): &&Finding| rule == TIER_RULE;
        Tier {
            gating: out.gating.iter().filter(of_tier).count(),
            explained: out.explained.iter().map(|(f, _)| f).filter(of_tier).count(),
            informative: out.informative.iter().filter(of_tier).count(),
            full_suite: full.iter().filter(|f| f.rule == TIER_RULE).count(),
        }
    }

    #[test]
    fn a_rule_gating_the_sut_gates_our_server_at_the_border() {
        let events = [sent_at(PROXY, ok_through(&[CALLER]), ELSEWHERE, 1)];
        assert_eq!(tier(&events, &[]), Tier { gating: 1, full_suite: 1, ..Tier::default() });
    }

    #[test]
    fn a_rule_gating_the_sut_drops_a_simulated_partys_finding() {
        let events = [sent_at(CALLER, ok_through(&[PROXY]), ELSEWHERE, 1)];
        assert_eq!(tier(&events, &[]), Tier::default());
    }

    #[test]
    fn a_response_relayed_to_the_other_owner_is_explained_only_with_the_named_one_gone() {
        let ours = format!("{PROXY};branch=z9hG4bK-p;w_pri=b1;w_bak=b2");
        let next = format!("{WORKER};branch=z9hG4bK-w");
        let events = [
            taken(ok_through(&[&ours, &next]), CALLER, 1),
            sent(ok_through(&[&next]), OTHER_WORKER, 2),
        ];
        assert_eq!(tier(&events, &[WORKER]), Tier { explained: 1, ..Tier::default() });
        assert_eq!(tier(&events, &[]), Tier { gating: 1, full_suite: 1, ..Tier::default() });
    }

    #[test]
    fn a_response_sent_to_another_worker_with_no_owner_named_gates() {
        let events = [sent(ok_through(&[WORKER]), OTHER_WORKER, 1)];
        assert_eq!(tier(&events, &[]), Tier { gating: 1, full_suite: 1, ..Tier::default() });
    }

    /// The proxy offers a worker a stream it only sends on; the worker answers
    /// that it sends too (RFC 3264 §6.1).
    fn a_sendrecv_answer_to_a_sendonly_offer() -> Vec<Stamped<SignalingNetworkEvent>> {
        let message = |start: &str, to_tag: &str, party: &str, direction: &str| {
            let sdp = format!(
                "v=0\r\no=x 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
                 m=audio 10000 RTP/AVP 0\r\na={direction}\r\n"
            );
            format!(
                "{start}\r\nVia: SIP/2.0/UDP {PROXY};branch=z9hG4bK-o\r\nMax-Forwards: 70\r\n\
                 From: <sip:a@x>;tag=a\r\nTo: <sip:b@x>{to_tag}\r\nCall-ID: c1\r\n\
                 CSeq: 1 INVITE\r\nContact: <sip:x@{party}>\r\n\
                 Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp}",
                sdp.len()
            )
        };
        let offer = message("INVITE sip:b@x SIP/2.0", "", PROXY, "sendonly");
        let answer = message("SIP/2.0 200 OK", ";tag=b", WORKER, "sendrecv");
        vec![sent(offer, WORKER, 1), taken(answer, WORKER, 2)]
    }

    #[test]
    fn a_tier_rule_informative_inside_the_sut_gates_only_at_its_border() {
        let events = a_sendrecv_answer_to_a_sendonly_offer();
        let classified = |ours: &[&str]| {
            let is_sut = |bind: &str| ours.contains(&bind);
            let (run, owners) = (ServingChanges::default(), OwnerFacts::default());
            let out = RfcAcceptance::default().partition(&audited(&events), is_sut, run, &owners);
            let of = |findings: &[Finding]| {
                findings.iter().filter(|f| f.0 == "answer-direction-matches-offer").count()
            };
            (of(&out.gating), of(&out.informative))
        };
        assert_eq!(classified(&[PROXY, WORKER]), (0, 1), "inside");
        assert_eq!(classified(&[WORKER]), (1, 0), "at the border");
        assert_eq!(classified(&[PROXY]), (0, 0), "a simulated party's");
    }

    #[test]
    fn a_scoped_out_worker_is_judged_by_the_rules_decided_at_one_node_alone() {
        let without_max_forwards = request("INFO", 5, "z9hG4bK-i");
        let events = vec![
            sent_at(WORKER, ok_through(&[PROXY]), ELSEWHERE, 1),
            sent_at(WORKER, without_max_forwards, PROXY, 2),
        ];
        let gating = |scoped_out: &[&str]| -> Vec<String> {
            let scoped_out = scoped_out.iter().map(|b| b.to_string()).collect();
            let view = AuditedEvents::of(events.clone(), scoped_out);
            let (run, owners) = (ServingChanges::default(), OwnerFacts::default());
            let out = RfcAcceptance::default().partition(&view, |b| b == WORKER, run, &owners);
            out.gating.into_iter().map(|(rule, ..)| rule).collect()
        };
        assert!(gating(&[]).contains(&"max-forwards".to_string()), "{:?}", gating(&[]));
        assert_eq!(gating(&[WORKER]), [TIER_RULE]);
    }

    #[test]
    fn the_first_row_in_table_order_takes_a_finding() {
        // Struck in the other order: the table, not the strikes, orders them.
        let acceptance = opened(&["W-split-cseq", "W-split-two-byes"], 0);
        let capture = CaptureIndex::new(vec![
            entry(1, request("BYE", 4, "z9hG4bK-a")),
            entry(2, request("BYE", 4, "z9hG4bK-b")),
            entry(3, request("INFO", 4, "z9hG4bK-c")),
        ]);
        let rule = crate::RULE_CSEQ_IN_DIALOG_ORDER;
        assert_eq!(acceptance.accepts(rule, Some(2), &capture), Some("W-split-two-byes"));
        assert_eq!(acceptance.accepts(rule, Some(3), &capture), Some("W-split-cseq"));
    }

    #[test]
    fn a_window_takes_only_what_its_row_admits_and_from_the_strike_on() {
        let acceptance = opened(&["W-split-two-byes"], 1);
        let capture = CaptureIndex::new(vec![
            entry(1, request("BYE", 4, "z9hG4bK-a")),
            entry(2, request("INFO", 4, "z9hG4bK-b")),
            entry(3, request("BYE", 4, "z9hG4bK-c")),
        ]);
        let rule = crate::RULE_CSEQ_IN_DIALOG_ORDER;
        assert_eq!(acceptance.accepts(rule, Some(1), &capture), None, "before the strike");
        assert_eq!(acceptance.accepts(rule, Some(2), &capture), None, "not a BYE");
        assert_eq!(acceptance.accepts(rule, Some(3), &capture), Some("W-split-two-byes"));
        assert_eq!(acceptance.accepts("other-rule", Some(3), &capture), None);
    }

    #[test]
    fn a_once_per_dialog_row_takes_the_first_request_of_a_dialog() {
        let acceptance = opened(&["W-kill-cseq"], 0);
        let capture = CaptureIndex::new(vec![
            entry(1, request("INFO", 4, "z9hG4bK-a")),
            entry(2, request("INFO", 4, "z9hG4bK-b")),
            entry(3, request("UPDATE", 5, "z9hG4bK-c")),
        ]);
        let rule = crate::RULE_CSEQ_IN_DIALOG_ORDER;
        let mut per_dialog = DialogRequests::default();
        let mut take = |i| acceptance.taker(rule, Some(i), &capture, &mut per_dialog);
        assert_eq!(take(1), Some("W-kill-cseq"));
        assert_eq!(take(2), Some("W-kill-cseq"), "a copy of the same request");
        assert_eq!(take(3), None, "a second request of the dialog");
    }

    #[test]
    fn two_once_per_dialog_rows_of_one_rule_take_one_request_of_a_dialog() {
        // A stall's split row and its kill's row both take a CANCEL of an
        // answered INVITE once per dialog: together, still once.
        let acceptance = opened(&["W-split-cancel-answered", "W-kill-cancel-answered"], 0);
        let answered = |cseq| {
            format!(
                "SIP/2.0 200 OK\r\nContact: <sip:fixture@192.0.2.98>\r\nVia: SIP/2.0/UDP 127.0.0.1:5080;branch=z9hG4bK-i{cseq}\r\n\
                 From: <sip:a@x>;tag=a\r\nTo: <sip:b@x>;tag=b\r\nCall-ID: c1\r\n\
                 CSeq: {cseq} INVITE\r\nContent-Length: 0\r\n\r\n"
            )
        };
        let capture = CaptureIndex::new(vec![
            entry(1, answered(2)),
            entry(2, answered(3)),
            entry(3, request("CANCEL", 2, "z9hG4bK-c2")),
            entry(4, request("CANCEL", 3, "z9hG4bK-c3")),
        ]);
        let rule = crate::RULE_NO_CANCEL_AFTER_FINAL;
        let mut per_dialog = DialogRequests::default();
        let mut take = |i| acceptance.taker(rule, Some(i), &capture, &mut per_dialog);
        assert_eq!(take(3), Some("W-split-cancel-answered"));
        assert_eq!(take(4), None, "the dialog's second CANCEL, whichever row would take it");
    }

    #[test]
    fn a_row_that_closes_when_its_incident_is_over_takes_nothing_after() {
        let mut acceptance = opened(&["T-lag-copy-acts", "W-split-two-byes"], 0);
        acceptance.close_over(2);
        let capture = CaptureIndex::new(vec![
            entry(1, request("BYE", 4, "z9hG4bK-a")),
            entry(2, request("CANCEL", 1, "z9hG4bK-b")),
            entry(3, request("CANCEL", 1, "z9hG4bK-c")),
            entry(4, request("BYE", 4, "z9hG4bK-d")),
        ]);
        let rule = crate::RULE_NO_CANCEL_AFTER_FINAL;
        assert_eq!(acceptance.accepts(rule, Some(2), &capture), Some("T-lag-copy-acts"));
        assert_eq!(acceptance.accepts(rule, Some(3), &capture), None, "closed when over");
        let cseq = crate::RULE_CSEQ_IN_DIALOG_ORDER;
        assert_eq!(acceptance.accepts(cseq, Some(4), &capture), Some("W-split-two-byes"));
    }
}
