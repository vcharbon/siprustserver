//! The steps a call's audio starts at, read off the datagrams its parties
//! send and are delivered. A step is never read off what the system under
//! test states of its media, which the audio judges: a system that answers
//! without a description loses its parties' audio. Pure.

use std::collections::BTreeSet;
use std::net::SocketAddr;

use sip_message::sdp_stream::first_audio_stream;
use sip_message::sniff;

use super::signalled::Signalled;

/// The step at which the call is answered and its media agreed as far as its
/// parties are concerned: the caller was delivered a 2xx to its INVITE, and
/// each party has stated its own description, wherever its offer or answer
/// rides (RFC 3261 §13.2.1).
pub(super) const ANSWERED: &str = "answered";

/// The step at which the callee first describes its media before the answer,
/// in a provisional response.
pub(super) const ANNOUNCED: &str = "announced";

/// The steps at which the re-INVITEs that move a party's audio, one after
/// another, are accepted: that party was delivered the 2xx.
pub(super) const MOVES: [&str; 4] = ["moved", "moved-2", "moved-3", "moved-4"];

/// The first of them.
pub(super) const MOVED: &str = MOVES[0];

/// The step at which it is refused, for another reason than a glare, after
/// which it is sent again (RFC 3261 §14.1).
pub(super) const KEPT: &str = "kept";

/// Met once a REFER was refused; no stream starts there.
pub(super) const REFERRED: &str = "referred";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Party {
    Caller,
    Callee,
}

impl Party {
    fn peer(self) -> Self {
        match self {
            Party::Caller => Party::Callee,
            Party::Callee => Party::Caller,
        }
    }
}

/// What a datagram is to the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Read {
    /// It belongs to no dialog of its party's INVITE.
    Beside,
    Held,
    /// It is the call's, and meets this step.
    Meets(&'static str),
}

/// Where a call stands against its steps.
#[derive(Debug, Default)]
pub(super) struct Steps {
    caller: Side,
    callee: Side,
    accepted: bool,
    answered: bool,
    moving: Option<Moving>,
    met: BTreeSet<&'static str>,
    refusals: Refusals,
    signalled: Signalled,
}

/// The refusals of the requests each party sent since the answer, by their
/// method and final: those its peer gave, and those it was delivered.
#[derive(Debug, Default)]
struct Refusals {
    given: BTreeSet<(Party, String, u16)>,
    taken: BTreeSet<(Party, String, u16)>,
}

impl Refusals {
    fn datagram(&mut self, party: Party, sent: bool, wire: &[u8]) {
        let refusal = sniff::resp_status(wire).filter(|status| *status >= 300);
        let Some((status, method)) = refusal.zip(sniff::cseq_method_token(wire)) else { return };
        let (refusals, asked) = match sent {
            true => (&mut self.given, party.peer()),
            false => (&mut self.taken, party),
        };
        refusals.insert((asked, method, status));
    }
}

/// The moves of a party's audio, each to an address: how many were accepted,
/// how many asked for, and the CSeq of the latest re-INVITE that states the
/// next one.
#[derive(Debug, Clone)]
struct Moving {
    party: Party,
    to: Vec<SocketAddr>,
    accepted: usize,
    asked_for: usize,
    asked: Option<u32>,
}

impl Moving {
    /// The step `wire`, sent by `party` or delivered to it, meets.
    fn datagram(&mut self, party: Party, sent: bool, wire: &[u8]) -> Option<&'static str> {
        if party != self.party || sniff::cseq_method_token(wire).as_deref() != Some("INVITE") {
            return None;
        }
        let cseq = sniff::cseq_number(wire);
        if sent {
            let stated = sniff::session_description(wire).and_then(first_audio_stream);
            let next = self.to.get(self.accepted).copied();
            let states = stated.is_some_and(|stream| next.is_some() && stream.rtp == next);
            if states && sniff::req_method(wire).is_some() {
                (self.asked, self.asked_for) = (cseq, self.accepted + 1);
            }
            return None;
        }
        let asked = self.asked.is_some() && cseq == self.asked;
        let status = sniff::resp_status(wire).filter(|_| asked)?;
        match status {
            200..300 => {
                (self.asked, self.accepted) = (None, self.accepted + 1);
                MOVES.get(self.accepted - 1).copied()
            }
            300.. if status != 491 => Some(KEPT),
            _ => None,
        }
    }
}

/// One party of the call.
#[derive(Debug, Default)]
struct Side {
    dialog: Dialog,
    described: bool,
}

impl Steps {
    /// The steps of a call in which `moving`, where one does, moves its audio
    /// to each address in turn.
    pub(super) fn of(moving: Option<(Party, Vec<SocketAddr>)>) -> Self {
        let moving =
            moving.map(|(party, to)| Moving { party, to, accepted: 0, asked_for: 0, asked: None });
        Self { moving, ..Self::default() }
    }

    /// Whether the call met `step`.
    pub(super) fn met(&self, step: &str) -> bool {
        self.met.contains(step)
    }

    /// Whether what a party says from `step` on, one of a move, is owed no one: the
    /// move came out the other way, or was never asked for. Of one asked for
    /// that met neither step both are owed.
    pub(super) fn is_unowed(&self, step: &str) -> bool {
        let asked_for = self.moving.as_ref().map_or(0, |moving| moving.asked_for);
        match MOVES.iter().position(|moved| *moved == step) {
            _ if self.met(step) => false,
            Some(nth) => self.met(KEPT) || nth >= asked_for,
            None => step == KEPT && (self.met(MOVED) || asked_for == 0),
        }
    }

    /// Whether the call was answered.
    pub(super) fn answered(&self) -> bool {
        self.answered
    }

    /// Whether `party` was delivered the final `status` to a request of
    /// `method` of its own, which its peer never gave.
    pub(super) fn refused_by_the_system(&self, party: Party, method: &str, status: u16) -> bool {
        let refusal = (party, method.to_owned(), status);
        self.refusals.taken.contains(&refusal) && !self.refusals.given.contains(&refusal)
    }

    /// What the parties signalled of their session.
    pub(super) fn signalled(&self) -> &Signalled {
        &self.signalled
    }

    /// `party` sent `wire`, or was delivered it where not `sent`, at `now_ms`.
    pub(super) fn datagram(&mut self, party: Party, sent: bool, wire: &[u8], now_ms: u64) -> Read {
        let answered = self.answered;
        let read = self.read(party, sent, wire);
        if read != Read::Beside {
            self.signalled.datagram((party, sent), wire, (now_ms, answered));
        }
        if let Read::Meets(step) = read {
            self.met.insert(step);
        }
        if read == Read::Meets(ANSWERED) {
            self.signalled.answered(now_ms);
        }
        read
    }

    fn read(&mut self, party: Party, sent: bool, wire: &[u8]) -> Read {
        let side = match party {
            Party::Caller => &mut self.caller,
            Party::Callee => &mut self.callee,
        };
        if !side.dialog.holds(wire) {
            return Read::Beside;
        }
        let describes = sent && sniff::session_description(wire).is_some();
        let first = describes && !side.described;
        side.described |= describes;
        self.accepted |= party == Party::Caller && !sent && accepts(wire);
        let answered = self.accepted && self.caller.described && self.callee.described;
        if answered && !std::mem::replace(&mut self.answered, answered) {
            return Read::Meets(ANSWERED);
        }
        if self.answered {
            self.refusals.datagram(party, sent, wire);
        }
        let moving = self.moving.as_mut();
        if let Some(step) = moving.and_then(|moving| moving.datagram(party, sent, wire)) {
            return Read::Meets(step);
        }
        if !sent && refuses_refer(wire) {
            self.met.insert(REFERRED);
        }
        let provisional = sniff::resp_status(wire).is_some_and(|status| status < 200);
        match first && party == Party::Callee && provisional && !self.answered {
            true => Read::Meets(ANNOUNCED),
            false => Read::Held,
        }
    }
}

/// Whether `wire` is a 2xx to an INVITE.
fn accepts(wire: &[u8]) -> bool {
    sniff::resp_status(wire).is_some_and(|status| (200..300).contains(&status))
        && sniff::cseq_method_token(wire).as_deref() == Some("INVITE")
}

/// Whether `wire` refuses a REFER.
fn refuses_refer(wire: &[u8]) -> bool {
    sniff::resp_status(wire).is_some_and(|status| status >= 300)
        && sniff::cseq_method_token(wire).as_deref() == Some("REFER")
}

/// The dialogs a party's initial INVITE opened: its Call-ID, its From tag,
/// and the To tag of each response to it. A request sent beside them, on a
/// Call-ID or tags they do not hold, is none of the call's (RFC 3261
/// §12.2.2).
#[derive(Debug, Default)]
struct Dialog {
    call_id: Option<String>,
    from: String,
    to: Vec<String>,
}

impl Dialog {
    /// Whether `wire` belongs to the party's call.
    fn holds(&mut self, wire: &[u8]) -> bool {
        let (from, to) = (sniff::from_tag(wire), sniff::to_tag(wire));
        let invites = sniff::req_method(wire).as_deref() == Some("INVITE") && to.is_empty();
        if invites && self.call_id.is_none() {
            self.call_id = sniff::call_id(wire);
            self.from.clone_from(&from);
        }
        if self.call_id.is_none() || sniff::call_id(wire) != self.call_id {
            return false;
        }
        let answers_invite = sniff::resp_status(wire).is_some()
            && sniff::cseq_method_token(wire).as_deref() == Some("INVITE");
        if answers_invite && from == self.from && !to.is_empty() && !self.to.contains(&to) {
            self.to.push(to.clone());
        }
        let known = |tag: &String| self.to.contains(tag);
        (from == self.from && (to.is_empty() || known(&to))) || (to == self.from && known(&from))
    }
}

#[cfg(test)]
#[path = "steps_tests.rs"]
pub(super) mod tests;
