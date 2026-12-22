//! The refusals the B2BUA gave a party's in-dialog request of its own
//! accord. A transparent relay passes the request on and its peer's final
//! back, so a non-2xx final is owed a cause the wire or the draw shows
//! ([`refused`]); one with none answered the request in the peer's place.

use std::net::SocketAddr;

use callfuzz::Drawn;
use layer_harness::Stamped;
use sip_message::sniff::{self, Identity};
use sip_net_testkit::SignalingNetworkEvent;

use super::overtaken::Overtaken;

/// An in-dialog request the B2BUA refused with no cause for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Unrelayed {
    pub(super) party: SocketAddr,
    pub(super) method: String,
    pub(super) code: u16,
}

/// One message as it left: when, its sender, its destination, its identity
/// and its bytes.
struct Sent<'a> {
    at_ms: u64,
    from: SocketAddr,
    to: SocketAddr,
    id: Identity<'a>,
    raw: &'a [u8],
}

/// The first in-dialog request of a party the B2BUA at `b2bua` refused with
/// no cause for it. The causes, each for the request's own method:
///
/// - the final another party gave a request of that method after this one
///   left: the peer's own refusal, relayed;
/// - a refusal `drawn` asks for, on the side of the call `caller` names;
/// - a 500 behind a higher CSeq after a loss (`overtaken`, RFC 3261 §12.2.2);
/// - a 481 or a 487 on a dialog that is over or never was ([`no_dialog`]);
/// - a 487 once a BYE or a CANCEL left on any leg: the request was terminated
///   with the leg it was relayed toward (§15.1.2, §21.4.25);
/// - a 491, or a 500 with a Retry-After, to a re-INVITE or UPDATE: the
///   session change of the other side was pending (§14.1, §14.2, RFC 3311
///   §5.2).
pub(super) fn refused(
    events: &[Stamped<SignalingNetworkEvent>],
    b2bua: SocketAddr,
    caller: SocketAddr,
    drawn: Option<&Drawn>,
    overtaken: &[Overtaken],
) -> Option<Unrelayed> {
    let sent: Vec<Sent<'_>> = events.iter().filter_map(sent).collect();
    sent.iter().enumerate().filter(|(_, f)| f.from == b2bua).find_map(|(at, answer)| {
        let code = answer.id.status.filter(|s| *s >= 300)?;
        let method = answer.id.cseq_method.filter(|m| !matches!(*m, "ACK" | "CANCEL" | "BYE"))?;
        let asked = sent[..at].iter().position(|r| asks(r, answer))?;
        let request = &sent[asked];
        request.id.to_tag?;
        let relayed = sent[asked..at].iter().any(|m| {
            m.from != b2bua
                && m.from != answer.to
                && m.id.status == Some(code)
                && m.id.cseq_method == Some(method)
        });
        let body = sniff::body(request.raw).and_then(sip_message::body_digest);
        let drawn = drawn.is_some_and(|d| d.refuses(answer.to == caller, method, code, body));
        let behind = code == 500 && overtaken.iter().any(|o| o.refused(method, answer.to));
        let over = matches!(code, 481 | 487) && no_dialog(&sent, at, request);
        let ends = |m: &Sent<'_>| matches!(m.id.method, Some("BYE" | "CANCEL"));
        let terminated = code == 487 && sent[..at].iter().any(ends);
        let pending = matches!(method, "INVITE" | "UPDATE")
            && (code == 491 || (code == 500 && sniff::has_header(answer.raw, "Retry-After")));
        let caused = relayed || drawn || behind || over || terminated || pending;
        (!caused).then(|| Unrelayed { party: answer.to, method: method.to_string(), code })
    })
}

/// Whether `request` names no live dialog as its final, the message at `at`,
/// leaves: no response to an INVITE stated its tag pair (RFC 3261 §12.1), a
/// BYE of it left by then, in the final's own instant included
/// (§15), or its Call-ID's initial INVITE drew a non-2xx final, which ends
/// every early dialog of it (§12.3).
fn no_dialog(sent: &[Sent<'_>], at: usize, request: &Sent<'_>) -> bool {
    let own = |m: &&Sent<'_>| m.id.call_id == request.id.call_id;
    let tags = (request.id.from_tag, request.id.to_tag);
    let same = |m: &&Sent<'_>| {
        own(m) && [(m.id.from_tag, m.id.to_tag), (m.id.to_tag, m.id.from_tag)].contains(&tags)
    };
    let opened = sent[..at].iter().filter(same).any(|m| {
        m.id.cseq_method == Some("INVITE") && m.id.status.is_some_and(|s| (101..300).contains(&s))
    });
    let left = |m: &&Sent<'_>| m.at_ms <= sent[at].at_ms;
    let bye = sent.iter().take_while(left).filter(same).any(|m| m.id.method == Some("BYE"));
    let initial = sent.iter().filter(own).find(|m| m.id.method == Some("INVITE"));
    let refused = initial.is_some_and(|invite| {
        sent[..at].iter().any(|m| m.id.status.is_some_and(|s| s >= 300) && asks(invite, m))
    });
    !opened || bye || refused
}

/// Whether `request` is the one `answer` is a response to: the same
/// transaction, sent by the party the answer goes to.
fn asks(request: &Sent<'_>, answer: &Sent<'_>) -> bool {
    request.from == answer.to
        && request.id.method.is_some()
        && request.id.method == answer.id.cseq_method
        && request.id.call_id == answer.id.call_id
        && request.id.cseq == answer.id.cseq
        && request.id.branch == answer.id.branch
}

/// The message of a `SendCalled`.
fn sent(e: &Stamped<SignalingNetworkEvent>) -> Option<Sent<'_>> {
    let SignalingNetworkEvent::SendCalled { bind_key, to, msg } = &e.event else { return None };
    let from = bind_key.parse().ok()?;
    Some(Sent { at_ms: e.at_ms, from, to: *to, id: sniff::identity(msg), raw: msg })
}

#[cfg(test)]
mod tests;
