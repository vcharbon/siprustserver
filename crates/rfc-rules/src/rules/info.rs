//! What an INFO and the answers to it must state (RFC 6086). TWO obligations
//! judge one message on its own, each charging the endpoint that EMITTED it:
//!
//!   - [`InfoInsideDialog`] (RFC 6086 §4.2.1): an INFO rides an invite dialog
//!     usage, so it carries a To tag.
//!   - [`BadInfoPackageRecvInfo`] (RFC 6086 §4.2.2): a 469 to an INFO states
//!     the set its sender is willing to receive in a `Recv-Info`.
//!
//! **The occasion is one FRESH message the endpoint emitted.** A
//! retransmission is the same act again and opens nothing. A 469 relayed
//! onward is marked relayed ([`Relayed469`]): where its emitter took, no
//! later, a 469 to an INFO stating the same set (or none) that it had not yet
//! passed on, the offence is its sender's. An INFO carries no mark: a B2BUA
//! answers a tagless INFO itself.
//!
//! ONE more reads the set the INFO's taker stated on the dialog
//! ([`recv_info`]): the 469 it owes an INFO naming a package outside that set
//! ([`UndeclaredInfoPackage469`]).

use sip_message::sniff;

use crate::verdict::{Decision, Evidence, Finding, InfoPackageUnlisted, RuleId};
use crate::wire::{Msg, WireView};

use super::charge::charge;
use super::correlation::Parties;
use super::subscription_reading::SubscriptionReading;
use super::Obligation;
use recv_info::{stated, Stated};

mod recv_info;

crate::registry::rules! {
    /// RFC 6086 §4.2.1: an INFO is sent inside an invite dialog usage, so it carries a To tag.
    /// Charges the sender.
    InfoInsideDialog = "info-inside-dialog", one_message, relayable;
    /// RFC 6086 §4.2.2: a 469 to an INFO carries a Recv-Info, empty or not. Charges the sender; a
    /// copy it relayed is marked relayed.
    BadInfoPackageRecvInfo = "bad-info-package-recv-info", one_message, relayable;
    /// RFC 6086 §4.2.2: an INFO naming a package its taker's stated Recv-Info does not list draws a
    /// 469. Charges the taker; one that relayed it and passed the answer back is undecided.
    UndeclaredInfoPackage469 = "undeclared-info-package-469", relayable;
}

/// "the charged party relayed the request and passed its answer back".
const RELAYED: &str = "the charged party relayed the request and passed its answer back";

/// **RFC 6086 §4.2.1 — an INFO rides an invite dialog usage.** "A UA MUST NOT
/// send an INFO request outside an invite dialog usage": an INFO with no To
/// tag names no dialog.
///
/// The occasion is one fresh INFO the endpoint sent. Charges the sender.
pub struct InfoInsideDialog;

impl Obligation for InfoInsideDialog {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let fresh = wire.msgs.iter().enumerate().filter(|(_, m)| !m.repeat && m.is_request("INFO"));
        fresh
            .map(|(mi, msg)| {
                let tagged = msg.to_tag.as_deref().is_some_and(|t| !t.is_empty());
                let decision = if tagged {
                    Decision::Compliant
                } else {
                    Decision::Violated(Evidence::RequiredHeaderAbsent {
                        absent_msg: mi,
                        absent_hop: msg.hop,
                        absent_ts_us: msg.at_us,
                        on: "INFO".to_string(),
                        header: "To;tag".to_string(),
                    })
                };
                charge(RuleId::InfoInsideDialog, msg, mi, decision)
            })
            .collect()
    }
}

/// **RFC 6086 §4.2.2 — a 469 states the receiver's set.** A UA refusing an
/// INFO for a package it never indicated "MUST send a 469 (Bad Info Package)
/// response ..., which contains a Recv-Info header field with Info Packages
/// for which the UA is willing to receive INFO requests"; an empty
/// `Recv-Info` states that set is empty.
///
/// The occasion is one fresh 469 to an INFO the endpoint sent. Charges the
/// sender, unless the 469 carries onward one it took.
pub struct BadInfoPackageRecvInfo;

impl Obligation for BadInfoPackageRecvInfo {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let mut relayed = Relayed469::of(wire.msgs);
        let mut out = Vec::new();
        for (mi, msg) in wire.msgs.iter().enumerate().filter(|(_, m)| is_fresh_469(m)) {
            let Some(head) = msg.head.as_deref() else {
                let d = Decision::Undecidable("no header block at this vantage");
                out.push(charge(RuleId::BadInfoPackageRecvInfo, msg, mi, d));
                continue;
            };
            let decision = if sniff::recv_info(head).is_some() {
                Decision::Compliant
            } else {
                Decision::Violated(Evidence::RequiredHeaderAbsent {
                    absent_msg: mi,
                    absent_hop: msg.hop,
                    absent_ts_us: msg.at_us,
                    on: "469".to_string(),
                    header: "Recv-Info".to_string(),
                })
            };
            let mut finding = charge(RuleId::BadInfoPackageRecvInfo, msg, mi, decision);
            finding.relayed = finding.violated() && relayed.relays(mi);
            out.push(finding);
        }
        out
    }
}

fn is_fresh_469(msg: &Msg) -> bool {
    !msg.repeat && msg.status() == Some(469) && msg.cseq_method.eq_ignore_ascii_case("INFO")
}

/// The 469s to an INFO an endpoint took and passed on: a B2BUA relaying the
/// far party's refusal carries the `Recv-Info` that party wrote, or its
/// absence. A copy taken reached the endpoint no later than it sent its own,
/// on another Call-ID, or on this one from a party other than the one it now
/// sends to; each carries onward one 469 at most.
struct Relayed469<'m> {
    msgs: &'m [Msg],
    parties: Parties<'m>,
    paired: Vec<usize>,
}

impl<'m> Relayed469<'m> {
    fn of(msgs: &'m [Msg]) -> Self {
        Relayed469 { msgs, parties: Parties::of(msgs), paired: Vec::new() }
    }

    /// Whether the 469 at `at` carries onward one its emitter took with the
    /// same `Recv-Info` and no earlier ask paired: that copy is paired with it.
    fn relays(&mut self, at: usize) -> bool {
        let sent = &self.msgs[at];
        let set = |m: &Msg| m.head.as_deref().map(sniff::recv_info);
        let emitter = self.parties.held_on(&sent.call_id, &sent.src);
        let pair = self.msgs.iter().enumerate().position(|(i, took)| {
            i != at
                && !self.paired.contains(&i)
                && is_fresh_469(took)
                && took.at_us <= sent.at_us
                && emitter.iter().any(|ep| self.parties.same(&took.call_id, &took.dst, ep))
                && (took.call_id != sent.call_id
                    || !self.parties.same(&sent.call_id, &took.src, &sent.dst))
                && set(took).is_some()
                && set(took) == set(sent)
        });
        pair.inspect(|&i| self.paired.push(i)).is_some()
    }
}

/// **RFC 6086 §4.2.2 — an INFO for a package its taker never listed draws a
/// 469.** "If a UA receives an INFO request associated with an Info Package
/// that the UA has not indicated willingness to receive, the UA MUST send a
/// 469 (Bad Info Package) response".
///
/// The occasion is one fresh INFO naming a package that the set its taker
/// last stated on the dialog ([`recv_info`]) does not list; charged to the
/// taker of the copy that drew the first final (a proxy's copies are one
/// INFO), owed to its sender. A 469 complies, a 2xx breaks it. `Undecidable`
/// where the view did not witness the dialog's creation, the taker stated no
/// set (it supports no Info Package, §5.2.2), its latest set rides an
/// exchange no final closed (it may roll back, §5.2.4), it sent no final or
/// another refusal (the rule judges no other code), or it relayed the INFO
/// and passed the answer back.
pub struct UndeclaredInfoPackage469;

impl Obligation for UndeclaredInfoPackage469 {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let seen = SubscriptionReading::of(wire.msgs);
        let mut out = Vec::new();
        for (at, msg) in wire.msgs.iter().enumerate() {
            if msg.repeat || !msg.is_request("INFO") || seen.first_copy(at) != at {
                continue;
            }
            let Some(package) = msg.head.as_deref().and_then(sniff::info_package) else {
                continue;
            };
            let Some(tag) = msg.to_tag.as_deref().filter(|t| !t.is_empty()) else { continue };
            let peer = msg.from_tag.as_deref().unwrap_or_default();
            let copy = seen.answered_copy(at);
            let taken = seen.msg(copy);
            let stated_msg = match stated(wire.msgs, &msg.call_id, (tag, peer), copy) {
                Stated::Set(_, set) if set.contains(&package) => continue,
                Stated::Set(stated_msg, _) => Ok(stated_msg),
                Stated::Nothing => Err("its taker stated no Recv-Info: it takes no Info Package"),
                Stated::Unsettled => Err("its taker's latest Recv-Info may still roll back"),
            };
            let status = seen.final_to(copy).and_then(|f| seen.msg(f).status());
            let decision = match (stated_msg, status) {
                _ if !seen.witnessed(msg) => {
                    Decision::Undecidable("the observation did not witness the dialog's creation")
                }
                (Err(reason), _) => Decision::Undecidable(reason),
                (Ok(_), None) => Decision::Undecidable("the taker sent no final"),
                (Ok(_), Some(_)) if seen.passed_on(copy).is_some() => {
                    Decision::Undecidable(RELAYED)
                }
                (Ok(_), Some(469)) => Decision::Compliant,
                (Ok(stated_msg), Some(answered_status))
                    if (200..300).contains(&answered_status) =>
                {
                    Decision::Violated(Evidence::InfoPackageUnlisted(InfoPackageUnlisted {
                        unlisted_msg: copy,
                        unlisted_hop: taken.hop,
                        unlisted_ts_us: taken.at_us,
                        package,
                        stated_msg,
                        answered_status,
                    }))
                }
                (Ok(_), Some(_)) => {
                    Decision::Undecidable("another refusal: only a 469 or a 2xx is judged")
                }
            };
            out.push(Finding {
                rule: RuleId::UndeclaredInfoPackage469,
                emitter: taken.dst.clone(),
                taker: taken.src.clone(),
                cseq: taken.cseq,
                relayed: false,
                anchor: copy,
                decision,
            });
        }
        out
    }
}

#[cfg(test)]
mod tests;
