//! What a call's parties signal of their session once it is answered: each
//! change of it, by a re-INVITE or an UPDATE, that was accepted (RFC 3261 §14,
//! RFC 3311), and what each party's own descriptions stated then. Read off the
//! datagrams the parties send and are delivered. Pure.

use std::net::SocketAddr;

use sip_message::sdp_doc::SdpDirection;
use sip_message::sdp_stream::first_audio_stream;
use sip_message::sniff;

use super::steps::Party;

/// What a party's description states of its audio.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Stated {
    pub(super) at: SocketAddr,
    pub(super) sends: bool,
    pub(super) receives: bool,
}

impl Stated {
    /// What `wire` describes, where it describes audio to send somewhere.
    fn by(wire: &[u8]) -> Option<Self> {
        let stream = sniff::session_description(wire).and_then(first_audio_stream)?;
        let (sends, receives) = match stream.direction {
            SdpDirection::SendRecv => (true, true),
            SdpDirection::SendOnly => (true, false),
            SdpDirection::RecvOnly => (false, true),
            SdpDirection::Inactive => (false, false),
        };
        Some(Self { at: stream.rtp?, sends, receives })
    }

    fn holds(self) -> bool {
        !(self.sends && self.receives)
    }
}

/// The kind of the answer, the first of a call's changes.
pub(super) const ANSWER: &str = "answer";

/// A change of the session that was accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Turn {
    /// `move`, `hold`, `resume`, or `reoffer` for one that changes neither where
    /// its offerer takes its audio nor which way it flows; [`ANSWER`].
    pub(super) kind: &'static str,
    /// When its offer was sent, and when its offerer was delivered the 2xx: the
    /// change holds from there.
    pub(super) asked_ms: u64,
    pub(super) from_ms: u64,
    /// What the caller, then the callee, stated then.
    pub(super) stated: [Option<Stated>; 2],
}

/// An offer a party waits for the final of.
#[derive(Debug, Clone)]
struct Asked {
    cseq: Option<u32>,
    method: String,
    at_ms: u64,
    before: Option<Stated>,
}

/// The session as its parties signal it.
#[derive(Debug, Clone, Default)]
pub(super) struct Signalled {
    stated: [Option<Stated>; 2],
    asked: [Option<Asked>; 2],
    turns: Vec<Turn>,
}

impl Signalled {
    /// The answer, then the changes accepted, in the order they held.
    pub(super) fn turns(&self) -> &[Turn] {
        &self.turns
    }

    /// `party` sent `wire`, or was delivered it where not `sent`, at `now_ms`,
    /// in a call `answered` or not yet.
    pub(super) fn datagram(
        &mut self,
        (party, sent): (Party, bool),
        wire: &[u8],
        (now_ms, answered): (u64, bool),
    ) {
        let nth = usize::from(party == Party::Callee);
        let (cseq, method) = (sniff::cseq_number(wire), sniff::cseq_method_token(wire));
        let Some(method) = method else { return };
        if !sent {
            return self.delivered(nth, (cseq, &method), wire, now_ms);
        }
        let changes = ["INVITE", "UPDATE"].contains(&&*method) && answered;
        if changes && sniff::req_method(wire).is_some() {
            let again = self.asked[nth].as_ref().is_some_and(|asked| asked.cseq == cseq);
            if !again {
                let before = self.stated[nth];
                self.asked[nth] = Some(Asked { cseq, method, at_ms: now_ms, before });
            }
        }
        if let Some(stated) = Stated::by(wire) {
            self.stated[nth] = Some(stated);
        }
    }

    /// The call was answered at `now_ms`, each party having stated its session.
    pub(super) fn answered(&mut self, now_ms: u64) {
        let turn = Turn { kind: ANSWER, asked_ms: now_ms, from_ms: now_ms, stated: self.stated };
        self.turns.push(turn);
    }

    /// The final of the offer the party `nth` waits for: a refused one leaves
    /// the session as it was (RFC 3261 §14.1).
    fn delivered(&mut self, nth: usize, cseq: (Option<u32>, &str), wire: &[u8], now_ms: u64) {
        let Some(status) = sniff::resp_status(wire).filter(|status| *status >= 200) else { return };
        let its = |asked: &mut Asked| (asked.cseq, asked.method.as_str()) == cseq;
        let Some(asked) = self.asked[nth].take_if(its) else { return };
        if status >= 300 {
            self.stated[nth] = asked.before;
            return;
        }
        let kind = asked.before.zip(self.stated[nth]).map_or("reoffer", |(was, is)| kind(was, is));
        let turn = Turn { kind, asked_ms: asked.at_ms, from_ms: now_ms, stated: self.stated };
        self.turns.push(turn);
    }
}

/// What a party that stated `was` changes by stating `is`.
fn kind(was: Stated, is: Stated) -> &'static str {
    match (was.at == is.at, was.holds(), is.holds()) {
        (false, ..) => "move",
        (true, false, true) => "hold",
        (true, true, false) => "resume",
        _ => "reoffer",
    }
}

#[cfg(test)]
mod tests {
    use super::super::steps::tests::{answer, drawing, invite, reinvite, sdp};
    use super::*;

    /// The kinds of the changes of a caller that states each of `offers` in a
    /// re-INVITE of its own and is answered `status`.
    fn kinds(offers: &[(&str, &str, u16)]) -> Vec<(&'static str, u64, u64)> {
        let at = |port: &str| format!("192.0.2.1:{port}").parse().unwrap();
        let (own, peer) = (sdp(at("40000"), "sendrecv"), sdp(at("41000"), "sendrecv"));
        let mut signalled = Signalled::default();
        signalled.datagram((Party::Caller, true), &invite(Some(&own)), (0, false));
        signalled.datagram((Party::Callee, true), &answer(200, "b1", Some(&peer)), (1, false));
        signalled.datagram((Party::Caller, false), &answer(200, "b1", Some(&peer)), (2, false));
        for ((port, direction, status), cseq) in offers.iter().zip(2_u32..) {
            let offer = reinvite(cseq, Some(&sdp(at(port), direction)));
            let now_ms = u64::from(cseq) * 100;
            for again_ms in [0, 30] {
                signalled.datagram((Party::Caller, true), &offer, (now_ms + again_ms, true));
            }
            for again_ms in [50, 60] {
                let last = drawing(*status, cseq, Some(&peer));
                signalled.datagram((Party::Caller, false), &last, (now_ms + again_ms, true));
            }
        }
        signalled.turns().iter().map(|turn| (turn.kind, turn.asked_ms, turn.from_ms)).collect()
    }

    #[test]
    fn a_change_is_named_by_what_its_offerer_states_and_holds_from_its_2xx() {
        let offers = [
            ("40000", "sendonly", 200),
            ("40000", "sendrecv", 200),
            ("40004", "sendrecv", 200),
            ("40004", "sendrecv", 200),
            ("40004", "inactive", 200),
            ("40000", "sendrecv", 200),
        ];
        let named = ["hold", "resume", "move", "reoffer", "hold", "move"];
        let due = |(kind, nth): (_, u64)| (kind, nth * 100, nth * 100 + 50);
        assert_eq!(kinds(&offers), named.into_iter().zip(2..).map(due).collect::<Vec<_>>());
    }

    /// The offer after it states what the session was before the refused one.
    #[test]
    fn a_refused_offer_changes_nothing() {
        let offers =
            [("40004", "sendrecv", 488), ("40000", "sendonly", 491), ("40000", "sendonly", 200)];
        assert_eq!(kinds(&offers), [("hold", 400, 450)]);
    }
}
