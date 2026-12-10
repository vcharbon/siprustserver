//! A back-to-back user agent's two legs state one session (RFC 3264 §5-6 on
//! each leg, RFC 7092 §3): what the relay tells the party that called it is
//! what the party it called agreed, and the other way round.
//!
//! **The relay and its legs are read off the wire.** A relay is an agent
//! ([`Parties`]) that TOOK an initial INVITE on one call and SENT one on
//! another. Its inbound dialog is live from the 2xx it sent to that INVITE, an
//! outbound one from the 2xx it took to its own INVITE, each keyed by its 2xx's
//! tags (so forks, early dialogs that never confirmed and parties sharing a
//! socket stay apart) and live until a BYE on it. A relay judges only with its
//! inbound dialog live and exactly ONE outbound dialog live: with two (a held party beside a media resource, a
//! transfer in flight) the wire does not say which one the session follows.
//!
//! A rest can begin as a round closes, as a request opening a round takes a
//! final that closes none (a refused update), as a leg confirms, or as another
//! outbound leg ends (the relay releasing a media resource once the called
//! party answered). A rest that begins as the far end's BYE ends an outbound
//! leg is no occasion when the relay's own BYE gives the inbound leg up within
//! T1 (§15): the session its last round mirrors ended with that leg.
//!
//! **A session plan is judged at rest.** Each dialog's agreed session is its
//! last closed offer/answer round, whichever messages carried it: an offer in
//! an `INVITE` or `UPDATE` answered in the response (§13.2.1, RFC 3311), an
//! offer in a 2xx answered in the ACK (§13.2.1), or an offer in a reliable
//! provisional to an `INVITE` that carried none, answered in the PRACK (RFC
//! 3262 §5). The two legs are at rest when both rounds are closed and no
//! request opening a round (a re-INVITE, with or without an offer, or an
//! `UPDATE` carrying one) awaits its final on either; a rest is judged when it
//! ends, unless the relay's own offer or opening request ends it: a relay
//! updating one leg after the other passes through a rest where the legs
//! legitimately differ, whether its update closes a round or is refused.
//!
//! **What agrees:** a leg's plan is the streams its round's offer put up, in
//! `m=` order, each as its answer states it. A slot offered at port 0 carries
//! no stream (§5, §8.2): a leg keeps it for its own table alone (§8), so two
//! legs' tables may differ by such slots. An answer line past its offer
//! answers no stream (§6). The k-th stream of one leg's plan pairs with the
//! k-th of the other's, and each pair holds the same media type, a stream
//! rejected (port 0) on one leg rejected on the other, and, on a stream live
//! on both, the same payload formats: a format agreed on one leg only has no
//! counterpart to flow to. A stream only one leg's plan holds is rejected
//! there: a stream the other leg never had stays as a rejected slot. A
//! finding names a stream by its position on the calling leg, the called
//! leg's beside it where the two differ. The relay's own
//! answer rejecting every stream (§6) leaves its leg no plan to agree with in
//! two cases, whose rests are no occasion: it gives the leg up (its own BYE on
//! that leg within T1, §13.2.2.4), or the other leg had agreed no session yet when it
//! answered, so it had no description to answer with. Otherwise it dropped a
//! session it could have carried, and the rest is judged; a peer's rejection
//! of every stream always is.

use std::collections::BTreeSet;

use sip_message::sdp_answer::payload_formats;
use sip_message::sdp_doc::MediaLine;
use sip_message::sniff;

use crate::rules::correlation::Parties;
use crate::rules::{Obligation, T1_US};
use crate::verdict::{Decision, Evidence, Finding, RelayedPlan, RuleId};
use crate::wire::{Msg, WireView};

use super::doc::Doc;
use super::reading::Reading;

/// **RFC 3264 §5-6 / RFC 7092 §3 — a relay's two legs at rest agree one
/// session plan.** Charges the relay, anchored at its description on the leg it
/// took the call on; the evidence names the other leg's agreed answer.
pub struct RelayedSessionPlanAgrees;

impl Obligation for RelayedSessionPlanAgrees {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let msgs = wire.msgs;
        let parties = Parties::of(msgs);
        let seen = Reading::of(msgs);
        let mut out: Vec<Finding> = relays(msgs, &parties, &seen)
            .into_iter()
            .flat_map(|r| r.judge(msgs, &seen, &parties))
            .collect();
        out.sort_by_key(|f| f.anchor);
        out
    }
}

/// One closed offer/answer round: the indexes of its offer and its answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Round {
    offer: usize,
    answer: usize,
}

/// One request opening a round on a dialog, whatever its fate: its index and
/// its final's (the view's length while it has none).
#[derive(Debug, Clone, Copy)]
struct Opening {
    at: usize,
    until: usize,
}

/// One dialog of the relay: when it is live, the rounds closed on it, the
/// requests that opened a round on it, and the relay's own tag on it.
struct Leg {
    confirmed: usize,
    ended: usize,
    rounds: Vec<Round>,
    openings: Vec<Opening>,
    own: String,
}

impl Leg {
    /// Whether the relay's side sent `m` on this dialog: a request under its
    /// From tag, a response under its To tag. Tags, not addresses, so a relay
    /// answering from another address (a node taking over its dialogs, a
    /// proxy between) is still the relay.
    fn relay_sent(&self, m: &Msg) -> bool {
        let tag = if m.status().is_none() { &m.from_tag } else { &m.to_tag };
        tag.as_deref() == Some(self.own.as_str())
    }

    /// Whether the relay ends this dialog with its BYE within T1 of its
    /// answer at `at` (RFC 3261 §13.2.2.4: a valid answer, then a BYE at once).
    fn given_up_after(&self, msgs: &[Msg], at: usize) -> bool {
        let since = msgs[at].at_us;
        msgs[at..]
            .iter()
            .take_while(|m| m.at_us <= since + T1_US)
            .any(|m| m.is_request("BYE") && self.relay_sent(m) && self.ended < msgs.len())
    }

    fn live_at(&self, t: usize) -> bool {
        self.confirmed <= t && t < self.ended
    }

    /// The last round closed at or before `t`.
    fn agreed_at(&self, t: usize) -> Option<Round> {
        self.rounds.iter().filter(|r| r.answer <= t).max_by_key(|r| r.answer).copied()
    }

    /// Whether a round is in flight at `t`: an opening request awaiting its
    /// final, or a closed round between its offer and its answer.
    fn open_at(&self, t: usize) -> bool {
        self.rounds.iter().any(|r| r.offer <= t && t < r.answer)
            || self.openings.iter().any(|o| o.at <= t && t < o.until)
    }
}

/// A relay: its agent, its inbound leg and its outbound legs.
struct Relay<'m> {
    agent: &'m str,
    inbound: Leg,
    outbound: Vec<Leg>,
}

fn is_initial_invite(m: &Msg) -> bool {
    !m.repeat && m.is_request("INVITE") && m.to_tag.is_none()
}

/// Whether `m` is a 2xx to the INVITE `invite`.
fn confirms(m: &Msg, invite: &Msg) -> bool {
    m.status().is_some_and(|s| (200..300).contains(&s))
        && m.call_id == invite.call_id
        && m.cseq == invite.cseq
        && m.cseq_method.eq_ignore_ascii_case("INVITE")
}

/// Whether `m` rides the dialog of the tags `a` and `b`, in either direction.
fn on_dialog(m: &Msg, call: &str, a: &str, b: &str) -> bool {
    let (from, to) = (m.from_tag.as_deref(), m.to_tag.as_deref());
    m.call_id == call && ((from, to) == (Some(a), Some(b)) || (from, to) == (Some(b), Some(a)))
}

/// Every closed offer/answer round of the view: the ones [`Reading`] reads off
/// a request's offer, a delayed offer answered in the ACK, and an offer in a
/// reliable provisional answered in the PRACK.
fn closed_rounds(msgs: &[Msg], seen: &Reading<'_>) -> Vec<Round> {
    let requested = seen.answers.iter().map(|a| Round { offer: a.offer, answer: a.msg });
    let delayed = seen
        .delayed_acks
        .iter()
        .filter(|a| a.answered)
        .map(|a| Round { offer: a.offer, answer: a.msg });
    let early = msgs.iter().enumerate().filter_map(|(answer, m)| {
        let offer = early_offer_answered_by(msgs, answer, m)?;
        Some(Round { offer, answer })
    });
    let mut all: Vec<Round> = requested.chain(delayed).chain(early).collect();
    all.sort();
    all.dedup();
    all
}

/// The reliable provisional whose offer the PRACK `m` (at `at`) answers: the
/// one its RAck names, on its dialog, carrying a description, to an INVITE
/// that carried none (RFC 3262 §5).
fn early_offer_answered_by(msgs: &[Msg], at: usize, m: &Msg) -> Option<usize> {
    if m.repeat || !m.is_request("PRACK") || m.sdp().is_none() {
        return None;
    }
    let head = m.head.as_deref()?;
    let (rseq, cseq) = (sniff::rack_rseq(head)?, sniff::rack_cseq(head)?);
    let (a, b) = (m.from_tag.as_deref()?, m.to_tag.as_deref()?);
    let offerless = msgs.iter().any(|i| {
        i.is_request("INVITE") && i.call_id == m.call_id && i.cseq == cseq && i.sdp().is_none()
    });
    if !offerless {
        return None;
    }
    msgs[..at].iter().position(|p| {
        p.status().is_some_and(|s| (101..200).contains(&s))
            && p.cseq == cseq
            && p.cseq_method.eq_ignore_ascii_case("INVITE")
            && on_dialog(p, &m.call_id, a, b)
            && p.sdp().is_some()
            && p.head.as_deref().and_then(sniff::rseq_of) == Some(rseq)
    })
}

/// Every request opening a round on the dialog of `call` and the tags `a`
/// and `b`: a re-INVITE, with or without an offer, or an UPDATE carrying one.
fn openings(msgs: &[Msg], call: &str, a: &str, b: &str) -> Vec<Opening> {
    msgs.iter()
        .enumerate()
        .filter(|(_, m)| {
            !m.repeat
                && (m.is_request("INVITE") || (m.is_request("UPDATE") && m.sdp().is_some()))
                && on_dialog(m, call, a, b)
        })
        .map(|(at, req)| {
            let until = msgs[at..]
                .iter()
                .position(|r| {
                    r.status().is_some_and(|s| s >= 200)
                        && r.call_id == req.call_id
                        && r.cseq == req.cseq
                        && r.cseq_method.eq_ignore_ascii_case(&req.cseq_method)
                })
                .map_or(msgs.len(), |i| at + i);
            Opening { at, until }
        })
        .collect()
}

/// Every relay of `msgs` with a confirmed inbound leg.
fn relays<'m>(msgs: &'m [Msg], parties: &Parties<'m>, seen: &Reading<'_>) -> Vec<Relay<'m>> {
    let closed = closed_rounds(msgs, seen);
    let rounds_where = |pred: &dyn Fn(&Msg) -> bool| -> Vec<Round> {
        closed.iter().filter(|r| pred(&msgs[r.answer])).copied().collect()
    };
    let ended = |call: &str, a: &str, b: &str| {
        msgs.iter()
            .position(|m| m.is_request("BYE") && on_dialog(m, call, a, b))
            .unwrap_or(msgs.len())
    };
    let mut agents: BTreeSet<&str> = BTreeSet::new();
    for m in msgs.iter().filter(|m| is_initial_invite(m)) {
        agents.insert(parties.took(m));
    }
    let mut out = Vec::new();
    for agent in agents {
        let took: Vec<&Msg> =
            msgs.iter().filter(|m| is_initial_invite(m) && parties.took(m) == agent).collect();
        let [invite] = took.as_slice() else { continue };
        let call = invite.call_id.as_str();
        let Some(confirmed) =
            msgs.iter().position(|m| confirms(m, invite) && parties.sent_by(m) == agent)
        else {
            continue;
        };
        let (Some(own), Some(peer)) =
            (msgs[confirmed].to_tag.as_deref(), msgs[confirmed].from_tag.as_deref())
        else {
            continue;
        };
        let inbound = Leg {
            confirmed,
            ended: ended(call, own, peer),
            rounds: rounds_where(&|m: &Msg| on_dialog(m, call, own, peer)),
            openings: openings(msgs, call, own, peer),
            own: own.to_string(),
        };
        let mut outbound = Vec::new();
        for placed in msgs
            .iter()
            .filter(|m| is_initial_invite(m) && parties.sent_by(m) == agent && m.call_id != call)
        {
            let Some(at) =
                msgs.iter().position(|m| confirms(m, placed) && parties.took(m) == agent)
            else {
                continue;
            };
            let (Some(own), Some(peer)) =
                (msgs[at].from_tag.as_deref(), msgs[at].to_tag.as_deref())
            else {
                continue;
            };
            let y = placed.call_id.as_str();
            outbound.push(Leg {
                confirmed: at,
                ended: ended(y, own, peer),
                rounds: rounds_where(&|m: &Msg| on_dialog(m, y, own, peer)),
                openings: openings(msgs, y, own, peer),
                own: own.to_string(),
            });
        }
        if !outbound.is_empty() {
            out.push(Relay { agent, inbound, outbound });
        }
    }
    out
}

impl Relay<'_> {
    fn judge(&self, msgs: &[Msg], seen: &Reading<'_>, parties: &Parties<'_>) -> Vec<Finding> {
        let mut events: Vec<usize> = std::iter::once(&self.inbound)
            .chain(&self.outbound)
            .flat_map(|l| {
                let finals = l.openings.iter().map(|o| o.until);
                l.rounds.iter().map(|r| r.answer).chain(finals).chain([l.confirmed, l.ended])
            })
            .filter(|&t| t < msgs.len())
            .collect();
        events.sort_unstable();
        events.dedup();
        let mut judged: BTreeSet<(Round, Round)> = BTreeSet::new();
        let mut out = Vec::new();
        for t in events {
            if !self.inbound.live_at(t) {
                continue;
            }
            let live: Vec<&Leg> = self.outbound.iter().filter(|l| l.live_at(t)).collect();
            let [other] = live.as_slice() else { continue };
            let (Some(inr), Some(outr)) = (self.inbound.agreed_at(t), other.agreed_at(t)) else {
                continue;
            };
            if self.inbound.open_at(t) || other.open_at(t) || judged.contains(&(inr, outr)) {
                continue;
            }
            let hung_up = self.outbound.iter().any(|l| l.ended == t && !l.relay_sent(&msgs[t]));
            if hung_up && self.inbound.given_up_after(msgs, t) {
                continue;
            }
            let end = self.rest_end(t, other, msgs.len());
            let own_offer = msgs.get(end).is_some_and(|m| {
                [&self.inbound, *other]
                    .iter()
                    .any(|l| l.relay_sent(m) && l.openings.iter().any(|o| o.at == end))
                    || (self.offers(other).contains(&end) && parties.sent_by(m) == self.agent)
            });
            let refused = |r: Round, leg: &Leg, across: &Leg| {
                leg.relay_sent(&msgs[r.answer])
                    && seen.docs[r.answer].as_ref().is_some_and(rejects_every_stream)
                    && (leg.given_up_after(msgs, r.answer) || across.agreed_at(r.answer).is_none())
            };
            if own_offer
                || refused(inr, &self.inbound, other)
                || refused(outr, other, &self.inbound)
            {
                continue;
            }
            judged.insert((inr, outr));
            out.push(self.verdict(msgs, seen, parties, (inr, outr), (t, end)));
        }
        out
    }

    /// Every offer index closed on the inbound leg or on `other`.
    fn offers(&self, other: &Leg) -> BTreeSet<usize> {
        self.inbound.rounds.iter().chain(&other.rounds).map(|r| r.offer).collect()
    }

    /// Where the rest that holds at `t` ends: the next offer or opening
    /// request on either leg, a leg ending, another outbound leg going live,
    /// or the view's end.
    fn rest_end(&self, t: usize, other: &Leg, len: usize) -> usize {
        let opened =
            [&self.inbound, other].into_iter().flat_map(|l| l.openings.iter().map(|o| o.at));
        let offers = self.offers(other).into_iter().chain(opened).filter(|&o| o > t);
        let changes = [self.inbound.ended, other.ended]
            .into_iter()
            .chain(self.outbound.iter().map(|l| l.confirmed))
            .filter(|&c| c > t);
        offers.chain(changes).min().unwrap_or(len).min(len)
    }

    fn verdict(
        &self,
        msgs: &[Msg],
        seen: &Reading<'_>,
        parties: &Parties<'_>,
        (inr, outr): (Round, Round),
        (judged_msg, rest_end_msg): (usize, usize),
    ) -> Finding {
        let sent = |i: usize| parties.sent_by(&msgs[i]) == self.agent;
        let own_in = if sent(inr.offer) { inr.offer } else { inr.answer };
        let m = &msgs[own_in];
        let finding = |decision| Finding {
            rule: RuleId::RelayedSessionPlanAgrees,
            emitter: m.src.clone(),
            taker: m.dst.clone(),
            cseq: m.cseq,
            relayed: false,
            anchor: own_in,
            decision,
        };
        let (Some(a_in), Some(a_out)) =
            (seen.docs[inr.answer].as_ref(), seen.docs[outr.answer].as_ref())
        else {
            return finding(Decision::Undecidable("an agreed answer does not read"));
        };
        let calling = agreed_streams(seen.docs[inr.offer].as_ref(), a_in);
        let called = agreed_streams(seen.docs[outr.offer].as_ref(), a_out);
        let mut differences = shape_differences(&calling, &called);
        differences.extend(formats_beyond(&calling, &called, Side::Calling));
        differences.extend(formats_beyond(&calling, &called, Side::Called));
        if differences.is_empty() {
            return finding(Decision::Compliant);
        }
        finding(Decision::Violated(Evidence::RelayedPlanDiverged(RelayedPlan {
            relayed_plan_msg: own_in,
            relayed_plan_hop: m.hop,
            relayed_plan_ts_us: m.at_us,
            other_leg_msg: outr.answer,
            judged_msg,
            rest_end_msg,
            plan_differences: differences,
        })))
    }
}

/// Whether an answer rejects every stream it lists (port 0 on each, §6).
fn rejects_every_stream(d: &Doc) -> bool {
    d.doc.media.iter().all(|m| m.port == Some(0))
}

/// One stream of a leg's plan: its position on that leg's `m=` table and the
/// answer's line there.
struct Stream<'d> {
    at: usize,
    line: &'d MediaLine,
}

/// The streams a round agreed, in table order: each `m=` line its `offer`
/// put up (a port other than 0, or `bundle-only`, RFC 8843 §6) as `answer`
/// states it. A slot offered at port 0 carries no stream (RFC 3264 §5, §8.2)
/// and an answer line past the offer answers none (§6). An offer that does
/// not read puts up every line of the answer.
fn agreed_streams<'d>(offer: Option<&Doc>, answer: &'d Doc) -> Vec<Stream<'d>> {
    let put_up = |at: usize| {
        offer.is_none_or(|o| {
            o.doc.media.get(at).is_some_and(|m| {
                m.port != Some(0) || m.attributes.iter().any(|a| a == "bundle-only")
            })
        })
    };
    answer
        .doc
        .media
        .iter()
        .enumerate()
        .filter(|&(at, _)| put_up(at))
        .map(|(at, line)| Stream { at, line })
        .collect()
}

/// How a finding names a pair: the calling leg's position, the called leg's
/// beside it where the two differ.
fn pair_label(calling: &Stream<'_>, called: &Stream<'_>) -> String {
    if calling.at == called.at {
        format!("stream {}", calling.at)
    } else {
        format!("stream {} (the called leg's {})", calling.at, called.at)
    }
}

/// How the two legs' plans differ in shape: stream count, media type and
/// rejection per pair.
fn shape_differences(calling: &[Stream<'_>], called: &[Stream<'_>]) -> Vec<String> {
    let mut out = Vec::new();
    for (a, b) in calling.iter().zip(called) {
        let at = pair_label(a, b);
        if !a.line.r#type.eq_ignore_ascii_case(&b.line.r#type) {
            out.push(format!(
                "{at}: {} on the calling leg, {} on the called leg",
                a.line.r#type, b.line.r#type
            ));
        }
        if (a.line.port == Some(0)) != (b.line.port == Some(0)) {
            let rejected = if a.line.port == Some(0) { "calling" } else { "called" };
            out.push(format!("{at}: rejected on the {rejected} leg only"));
        }
    }
    let (longer, leg) =
        if calling.len() > called.len() { (calling, "calling") } else { (called, "called") };
    for s in longer.iter().skip(calling.len().min(called.len())) {
        if s.line.port != Some(0) {
            out.push(format!("stream {}: live on the {leg} leg, absent from the other", s.at));
        }
    }
    out
}

/// The leg whose agreed formats [`formats_beyond`] reads.
#[derive(Clone, Copy)]
enum Side {
    Calling,
    Called,
}

/// The payload formats agreed on `side`'s leg beyond the ones agreed on the
/// other, on each pair live on both.
fn formats_beyond(calling: &[Stream<'_>], called: &[Stream<'_>], side: Side) -> Vec<String> {
    let (leg, other_leg) = match side {
        Side::Calling => ("calling", "called"),
        Side::Called => ("called", "calling"),
    };
    let mut out = Vec::new();
    for (c, d) in calling.iter().zip(called) {
        let (a, o) = match side {
            Side::Calling => (c.line, d.line),
            Side::Called => (d.line, c.line),
        };
        if a.port == Some(0) || o.port == Some(0) {
            continue;
        }
        let there: BTreeSet<String> = payload_formats(o).into_iter().collect();
        let beyond: Vec<String> =
            payload_formats(a).into_iter().filter(|f| !there.contains(f)).collect();
        if !beyond.is_empty() {
            out.push(format!(
                "{}: {} agreed on the {leg} leg, not on the {other_leg} leg",
                pair_label(c, d),
                beyond.join(", ")
            ));
        }
    }
    out
}
