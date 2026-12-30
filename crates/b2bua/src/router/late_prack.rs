//! The PRACKs a released call still answers (RFC 3262 §3): a PRACK's server
//! transaction is not the INVITE's and does not end with it, so a PRACK naming
//! a reliable provisional this stack showed and its party never acknowledged,
//! reaching it after the call was released, draws the 200 it draws in-call
//! rather than the 481 of a request naming nothing.
//!
//! A released call leaves here the `RAck` tokens a PRACK draws 200 for
//! ([`call::helpers::answerable_shown`]), keyed by the shown dialog's
//! `Call-ID`, this stack's tag in it and the authenticated peer or trust zone it is with, for
//! 64·T1 — the §3 bound past which no UAS waits for a PRACK. The first PRACK
//! naming one takes it, as it takes it off the unacknowledged list in-call: that PRACK's copies (its server
//! transaction, RFC 3261 §17.2.3) draw the same 200 until the window ends, and
//! any other PRACK naming it draws 481. A copy reaches the book when no
//! transaction absorbs it: the release forgot the transaction of a PRACK
//! queued behind it, which then leaves its 200 outside any. The book is
//! node-local: a late PRACK landing on another node after a failover draws
//! that node's 481.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use call::helpers::AnswerableShown;
use call::{CSeq, Call, RSeq};
use sip_message::header::RAck;
use sip_message::{Method, SipRequest, SipResponse};
use sip_txn::ServerTxnKey;

use super::responses::build_200;
use super::RouterCtx;

/// How long a released call's shown provisionals stay answerable: RFC 3262
/// §3's 64·T1 bound. A PRACK the release found queued left its first copy
/// before the release, so its UAC's Timer F ends inside the same window.
#[expect(clippy::cast_possible_wrap, reason = "a const: 64·T1 fits an i64")]
const WINDOW_MS: i64 = 64 * sip_retransmit::timers::T1 as i64;

type DialogKey = (String, String, Option<String>);

/// Which PRACK took a shown provisional's token.
#[derive(Debug, PartialEq, Eq)]
enum Taker {
    /// None yet: the first PRACK naming the token takes it.
    Open,
    /// The PRACK of this server transaction: its copies draw 200 again.
    Prack(ServerTxnKey),
    /// A PRACK with no branch, which no copy can be matched to.
    Unkeyed,
}

/// A shown provisional's `RAck` token and the PRACK that took it.
struct Token {
    rack: (RSeq, CSeq),
    taker: Taker,
}

/// How the book answered a PRACK: its first arrival, or a copy of the PRACK
/// that took the token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answered {
    First,
    Copy,
}

/// Each dialog's `RAck` tokens under the instant they stop being answerable,
/// and the expiries in the order they fall; a dialog kept again holds its
/// latest expiry, and an older queue entry for it removes nothing.
#[derive(Default)]
struct Inner {
    racks: HashMap<DialogKey, (i64, Vec<Token>)>,
    expiry: VecDeque<(i64, DialogKey)>,
}

impl Inner {
    fn prune(&mut self, now_ms: i64) {
        while self.expiry.front().is_some_and(|(at, _)| *at <= now_ms) {
            let Some((at, key)) = self.expiry.pop_front() else { break };
            if self.racks.get(&key).is_some_and(|(until, _)| *until == at) {
                self.racks.remove(&key);
            }
        }
    }
}

/// The released calls' unacknowledged shown provisionals, answerable for
/// [`WINDOW_MS`] after the release.
#[derive(Default)]
pub struct LatePrackBook {
    inner: Mutex<Inner>,
}

impl LatePrackBook {
    /// Keep what a PRACK to `call`, released at `now_ms`, draws 200 for.
    pub fn remember(&self, call: &Call, now_ms: i64) {
        self.keep(call::helpers::answerable_shown(call), now_ms);
    }

    /// How the book answers `req`, when it is a PRACK naming, on every §7.2
    /// token, a provisional a released call showed in the dialog the PRACK's
    /// `To` tag names with the authenticated `peer` that sent it, if any:
    /// the first PRACK naming it acknowledges it, and only that PRACK's copies are answered again.
    fn answers(&self, req: &SipRequest, peer: Option<&str>, now_ms: i64) -> Option<Answered> {
        if req.method() != Method::Prack {
            return None;
        }
        let tag = req.to().tag()?;
        let rack = req.header::<RAck>().and_then(Result::ok)?;
        if *rack.method() != Method::Invite {
            return None;
        }
        let token = (RSeq(rack.rseq()), CSeq(rack.seq()));
        let dialog = (req.call_id().as_str().into(), tag.into(), peer.map(str::to_string));
        self.take(dialog, token, ServerTxnKey::of(req), now_ms)
    }

    fn keep(&self, shown: Vec<AnswerableShown>, now_ms: i64) {
        if shown.is_empty() {
            return;
        }
        let mut inner = crate::poison::locked(&self.inner, crate::poison::LATE_PRACKS);
        inner.prune(now_ms);
        let until = now_ms.saturating_add(WINDOW_MS);
        for s in shown {
            let key = (s.call_id, s.tag, s.peer);
            let tokens = s.racks.into_iter().map(|rack| Token { rack, taker: Taker::Open });
            inner.racks.insert(key.clone(), (until, tokens.collect()));
            inner.expiry.push_back((until, key));
        }
    }

    /// Whether `rack` is answerable in the dialog `key` at `now_ms`
    /// to the PRACK of server transaction `prack`: an open token is taken by
    /// it, a taken one answers its taker's copies only.
    fn take(
        &self,
        key: DialogKey,
        rack: (RSeq, CSeq),
        prack: Option<ServerTxnKey>,
        now_ms: i64,
    ) -> Option<Answered> {
        let mut inner = crate::poison::locked(&self.inner, crate::poison::LATE_PRACKS);
        inner.prune(now_ms);
        let (_, tokens) = inner.racks.get_mut(&key)?;
        let token = tokens.iter_mut().find(|t| t.rack == rack)?;
        match &token.taker {
            Taker::Open => {
                token.taker = prack.map_or(Taker::Unkeyed, Taker::Prack);
                Some(Answered::First)
            }
            Taker::Prack(taker) if prack.as_ref() == Some(taker) => Some(Answered::Copy),
            Taker::Prack(_) | Taker::Unkeyed => None,
        }
    }
}

/// The 200 `req`, sent by the authenticated `peer`, if any, draws when it is a
/// PRACK the book answers, its first arrival counted (`b2bua_late_prack_answered_total`) and its copies not; `None` for
/// any other request, which takes the answer of a request naming no call, and
/// for a PRACK whose lines no response can echo.
pub(super) fn answer(ctx: &RouterCtx, req: &SipRequest, peer: Option<&str>) -> Option<SipResponse> {
    let answered = ctx.late_pracks.answers(req, peer, ctx.clock.now_ms())?;
    let ok = build_200(req).ok()?;
    if answered == Answered::First {
        ctx.metrics.bump_late_prack_answered();
    }
    Some(ok)
}

#[cfg(test)]
mod tests {
    use sip_message::parser::custom::CustomParser;
    use sip_message::{SipMessage, SipParser};

    use super::*;

    const RACK: (RSeq, CSeq) = (RSeq(7), CSeq(3));

    fn shown() -> Vec<AnswerableShown> {
        vec![AnswerableShown {
            call_id: "a-call".into(),
            tag: "shown".into(),
            peer: None,
            racks: vec![RACK],
        }]
    }

    /// A PRACK of [`RACK`] in the shown dialog, on top-Via branch `branch`.
    fn prack(branch: &str) -> SipRequest {
        let wire = format!(
            "PRACK sip:a@192.0.2.1 SIP/2.0\r\n\
             Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-{branch}\r\n\
             Max-Forwards: 70\r\n\
             From: <sip:caller@192.0.2.10>;tag=caller\r\n\
             To: <sip:a@192.0.2.1>;tag=shown\r\n\
             Call-ID: a-call\r\n\
             CSeq: 2 PRACK\r\n\
             RAck: 7 3 INVITE\r\n\
             Content-Length: 0\r\n\r\n"
        );
        match CustomParser::new().parse(wire.as_bytes()) {
            Ok(SipMessage::Request(req)) => req,
            other => panic!("a PRACK parses: {other:?}"),
        }
    }

    fn key(branch: &str) -> Option<ServerTxnKey> {
        ServerTxnKey::of(&prack(branch))
    }

    fn dialog(call_id: &str, tag: &str) -> DialogKey {
        (call_id.into(), tag.into(), None)
    }

    #[test]
    fn a_shown_provisional_is_answerable_inside_the_window_only() {
        let book = LatePrackBook::default();
        book.keep(shown(), 1_000);
        assert_eq!(book.take(dialog("a-call", "shown"), RACK, key("p1"), 1_000 + WINDOW_MS), None);
        book.keep(shown(), 1_000);
        let inside = book.take(dialog("a-call", "shown"), RACK, key("p1"), 1_000 + WINDOW_MS - 1);
        assert_eq!(inside, Some(Answered::First));
    }

    #[test]
    fn a_dialog_kept_again_keeps_its_later_window() {
        let book = LatePrackBook::default();
        book.keep(shown(), 0);
        book.keep(shown(), 1_000);
        let late = book.take(dialog("a-call", "shown"), RACK, key("p1"), WINDOW_MS + 1);
        assert_eq!(late, Some(Answered::First), "the later window holds");
    }

    #[test]
    fn the_first_prack_naming_a_provisional_acknowledges_it() {
        let book = LatePrackBook::default();
        book.keep(shown(), 0);
        let first = book.take(dialog("a-call", "shown"), RACK, key("p1"), 1);
        assert_eq!(first, Some(Answered::First), "the first PRACK is answered");
        let second = book.take(dialog("a-call", "shown"), RACK, key("p2"), 2);
        assert_eq!(second, None, "a second names nothing unacknowledged");
    }

    #[test]
    fn the_taking_pracks_copies_are_answered_inside_the_window_only() {
        let book = LatePrackBook::default();
        book.keep(shown(), 0);
        assert_eq!(book.take(dialog("a-call", "shown"), RACK, key("p1"), 1), Some(Answered::First));
        assert_eq!(book.take(dialog("a-call", "shown"), RACK, key("p1"), 2), Some(Answered::Copy));
        assert_eq!(book.take(dialog("a-call", "shown"), RACK, key("p2"), 3), None, "another PRACK");
        assert_eq!(book.take(dialog("a-call", "shown"), RACK, key("p1"), 4), Some(Answered::Copy));
        assert_eq!(
            book.take(dialog("a-call", "shown"), RACK, key("p1"), WINDOW_MS),
            None,
            "past it"
        );
    }

    #[test]
    fn a_branchless_takers_copy_is_not_answered() {
        let book = LatePrackBook::default();
        book.keep(shown(), 0);
        assert_eq!(book.take(dialog("a-call", "shown"), RACK, None, 1), Some(Answered::First));
        assert_eq!(book.take(dialog("a-call", "shown"), RACK, None, 2), None);
    }

    #[test]
    fn a_prack_is_known_again_by_its_server_transaction() {
        let book = LatePrackBook::default();
        book.keep(shown(), 0);
        assert_eq!(book.answers(&prack("p1"), None, 1), Some(Answered::First));
        assert_eq!(book.answers(&prack("p1"), None, 2), Some(Answered::Copy), "its copy");
        assert_eq!(book.answers(&prack("p2"), None, 3), None, "a PRACK of another transaction");
    }

    #[test]
    fn a_prack_of_another_peer_takes_nothing_from_the_dialogs_own() {
        let book = LatePrackBook::default();
        let its = AnswerableShown { peer: Some("carrier-a".into()), ..shown().remove(0) };
        book.keep(vec![its], 0);
        for other in [Some("carrier-b"), None] {
            assert_eq!(book.answers(&prack("p1"), other, 1), None, "{other:?}");
        }
        assert_eq!(book.answers(&prack("p2"), Some("carrier-a"), 2), Some(Answered::First));
    }

    #[test]
    fn a_prack_naming_anything_else_is_not_answerable() {
        let book = LatePrackBook::default();
        book.keep(shown(), 0);
        let take = |call_id, tag, rack| book.take(dialog(call_id, tag), rack, key("p1"), 1);
        assert_eq!(take("a-call", "shown", (RSeq(8), CSeq(3))), None, "another RSeq");
        assert_eq!(take("a-call", "shown", (RSeq(7), CSeq(2))), None, "another INVITE");
        assert_eq!(take("a-call", "other", RACK), None, "another dialog");
        assert_eq!(take("b-call", "shown", RACK), None, "another call");
    }
}
