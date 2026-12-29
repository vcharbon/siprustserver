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
/// no cause for it, read as the final first left: a later copy repeats it.
/// The causes, each for the request's own method:
///
/// - the final another party gave a request of that method after this one
///   left: the peer's own refusal, relayed;
/// - a refusal `drawn` asks for, on the side of the call `caller` names;
/// - a 500 behind a higher CSeq after a loss (`overtaken`, RFC 3261 §12.2.2);
/// - a 481 or a 487 on a dialog that is over or never was ([`no_dialog`]);
/// - a 500 with a Retry-After to a transferor while the B2BUA joins the
///   other two parties ([`transferred`]);
/// - a 487 once a BYE or a CANCEL left on its own leg, or reached or left the
///   B2BUA on another while it awaited its final (§15.1.2, §21.4.25);
/// - a 481 or a 487 on a dialog no 2xx confirmed, once a destination of the
///   call refused it and the dialog was left with it ([`moved_on`]; §12.3);
/// - a 491, or a 500 with a Retry-After, to a re-INVITE or UPDATE while
///   another session change of the call is open ([`change_open`]; §14.1,
///   §14.2, RFC 3311 §5.2).
pub(super) fn refused(
    events: &[Stamped<SignalingNetworkEvent>],
    b2bua: SocketAddr,
    caller: SocketAddr,
    drawn: Option<&Drawn>,
    overtaken: &[Overtaken],
) -> Option<Unrelayed> {
    let sent: Vec<Sent<'_>> = events.iter().filter_map(sent).collect();
    let seen: Vec<Sent<'_>> = events.iter().filter_map(|e| seen_by(b2bua, e)).collect();
    sent.iter().enumerate().filter(|(_, f)| f.from == b2bua).find_map(|(at, answer)| {
        let code = answer.id.status.filter(|s| *s >= 300)?;
        let method = answer.id.cseq_method.filter(|m| !matches!(*m, "ACK" | "CANCEL" | "BYE"))?;
        let asked = sent[..at].iter().position(|r| asks(r, answer))?;
        let request = &sent[asked];
        request.id.to_tag?;
        if sent[asked..at].iter().any(|m| m.from == b2bua && m.raw == answer.raw) {
            return None;
        }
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
        let retry_later = code == 500 && sniff::has_header(answer.raw, "Retry-After");
        let transferred = retry_later && transferred(&sent[..at], b2bua, request);
        let terminated = code == 487
            && seen.iter().take_while(|m| m.at_ms <= answer.at_ms).any(|m| {
                matches!(m.id.method, Some("BYE" | "CANCEL"))
                    && (m.id.call_id == request.id.call_id || m.at_ms >= request.at_ms)
            });
        let pending = matches!(method, "INVITE" | "UPDATE")
            && (code == 491 || retry_later)
            && change_open(&seen, request, answer.at_ms);
        let moved = matches!(code, 481 | 487) && moved_on(&seen, request, answer.at_ms);
        let caused =
            relayed || drawn || behind || over || moved || transferred || terminated || pending;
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

/// Whether by `now` a destination the B2BUA invited to the call had refused
/// it, no 2xx having confirmed the dialog `request` names.
fn moved_on(seen: &[Sent<'_>], request: &Sent<'_>, now: u64) -> bool {
    let tags = (request.id.from_tag, request.id.to_tag);
    let confirmed = seen.iter().take_while(|m| m.at_ms < now).any(|m| {
        m.id.call_id == request.id.call_id
            && [(m.id.from_tag, m.id.to_tag), (m.id.to_tag, m.id.from_tag)].contains(&tags)
            && m.id.cseq_method == Some("INVITE")
            && m.id.status.is_some_and(|s| (200..300).contains(&s))
    });
    if confirmed {
        return false;
    }
    let by_then = || seen.iter().take_while(|m| m.at_ms <= now);
    by_then()
        .filter(|m| m.id.method == Some("INVITE") && m.id.to_tag.is_none())
        .any(|invite| by_then().any(|m| m.id.status.is_some_and(|s| s >= 300) && asks(invite, m)))
}

/// Whether `request` comes from a transferor whose REFER the B2BUA at `b2bua`
/// accepted on that dialog (RFC 3515 §2.4.4), and the B2BUA has since invited
/// a party and re-INVITEd it: it is joining the transfer's target and the
/// other party, and holds the transferor's requests off until its BYE. `sent`
/// is what left before the final.
fn transferred(sent: &[Sent<'_>], b2bua: SocketAddr, request: &Sent<'_>) -> bool {
    let accepted = sent.iter().position(|m| {
        m.from == b2bua
            && m.to == request.from
            && m.id.call_id == request.id.call_id
            && m.id.cseq_method == Some("REFER")
            && m.id.status.is_some_and(|s| (200..300).contains(&s))
    });
    accepted.is_some_and(|at| {
        let invites =
            || sent[at..].iter().filter(|m| m.from == b2bua && m.id.method == Some("INVITE"));
        invites().filter(|first| first.id.to_tag.is_none()).any(|first| {
            invites().any(|m| m.id.to_tag.is_some() && m.id.call_id == first.id.call_id)
        })
    })
}

/// Whether an INVITE or UPDATE of the call other than `request` is open at
/// `now` as the B2BUA saw it (`seen`): it has no final before that instant,
/// or an INVITE's 2xx has no ACK before it. The order of one instant's
/// messages is not the order they were handled in.
fn change_open(seen: &[Sent<'_>], request: &Sent<'_>, now: u64) -> bool {
    let other = |m: &&Sent<'_>| {
        matches!(m.id.method, Some("INVITE" | "UPDATE"))
            && (m.id.call_id, m.id.cseq, m.id.branch)
                != (request.id.call_id, request.id.cseq, request.id.branch)
    };
    let before = || seen.iter().take_while(|m| m.at_ms < now);
    seen.iter().take_while(|m| m.at_ms <= now).filter(other).any(|change| {
        let last =
            before().filter(|m| asks(change, m)).find_map(|m| m.id.status.filter(|s| *s >= 200));
        let acked = || {
            before().any(|m| {
                m.id.method == Some("ACK")
                    && m.from == change.from
                    && (m.id.call_id, m.id.cseq) == (change.id.call_id, change.id.cseq)
            })
        };
        match last {
            None => true,
            Some(status) => status < 300 && change.id.method == Some("INVITE") && !acked(),
        }
    })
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

/// The message of `e` as the B2BUA at `b2bua` saw it: when it left there, or
/// reached its socket.
fn seen_by(b2bua: SocketAddr, e: &Stamped<SignalingNetworkEvent>) -> Option<Sent<'_>> {
    match &e.event {
        SignalingNetworkEvent::SendCalled { .. } => sent(e).filter(|m| m.from == b2bua),
        SignalingNetworkEvent::RecvItem { bind_key, packet, .. } => {
            let to = bind_key.parse().ok().filter(|to| *to == b2bua)?;
            let raw = &packet.raw[..];
            Some(Sent { at_ms: e.at_ms, from: packet.src, to, id: sniff::identity(raw), raw })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests;
