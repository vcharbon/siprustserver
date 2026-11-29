//! What ended a dialog at a UA, and where the wire record shows the sender
//! of a request reaching that dialog learned of the end (RFC 3261 §12.2.2,
//! §15.1.2, §17.1.2.2). The fact lives on the sender's lane only, so the
//! receiving UA's table reads it from the run's recording; whether the
//! request's loss explains it is the loss explanations' question
//! ([`super::LossVantage::ended_dialog`]).

use layer_harness::Stamped;
use sip_message::sniff::{self, Identity};
use sip_message::SipRequest;
use sip_net_testkit::SignalingNetworkEvent;

use crate::agent::top_via_branch;

/// The message that ended a dialog at a UA, and which side sent it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DialogEnd {
    pub ending: Ending,
    /// The peer, the sender of the request judged, sent it; else the UA did.
    pub by_peer: bool,
}

/// What ended a dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// The transaction of the BYE numbered `cseq` (RFC 3261 §15).
    Bye { cseq: u32 },
    /// The non-2xx final `status` to the initial INVITE numbered
    /// `invite_cseq`, which ends every early dialog of that INVITE (§12.1.2).
    Final { invite_cseq: u32, status: u16 },
}

/// The recorded events, in record order: where the lane that sent the first
/// copy of `request` (its Call-ID, CSeq, method and top-Via branch) learned
/// of `end`, as that lane shows it. An end the peer sent is the lane's first
/// `SendCalled` of it: a retransmission of the end (§17.1.2.2, §17.2.1) was
/// sent when its first copy left. An end the UA sent is learned at the close
/// of the instant the lane first took it from its socket (`RecvConsumed`):
/// an end that arrived but was not read yet is not known, and one read at
/// the instant a copy left is not ordered against that send (two lanes'
/// events of one instant have no order), so the copy left before it. An end
/// the UA sent and the lane never read is learned past the record. `None`
/// where the record shows no copy of `request`, or no end the peer sent.
pub(super) fn end_known_at(
    events: &[Stamped<SignalingNetworkEvent>],
    request: &SipRequest,
    end: DialogEnd,
) -> Option<u64> {
    let branch = top_via_branch(request);
    let is_request = |id: &Identity<'_>| {
        id.method == Some(request.method().as_str())
            && id.call_id == Some(request.call_id().as_str())
            && id.cseq == Some(request.cseq().seq())
            && id.branch == branch.as_deref()
    };
    let lane = events.iter().find_map(|s| match &s.event {
        SignalingNetworkEvent::SendCalled { bind_key, msg, .. }
            if is_request(&sniff::identity(msg)) =>
        {
            Some(bind_key)
        }
        _ => None,
    })?;
    let is_the_end = |raw: &[u8]| is_end_of(request, end, &sniff::identity(raw));
    if end.by_peer {
        return events.iter().find_map(|s| match &s.event {
            SignalingNetworkEvent::SendCalled { bind_key, msg, .. }
                if bind_key == lane && is_the_end(msg) =>
            {
                Some(s.seq)
            }
            _ => None,
        });
    }
    let past_the_record = events.last().map_or(0, |s| s.seq + 1);
    let read = events.iter().find(|s| {
        matches!(&s.event, SignalingNetworkEvent::RecvConsumed { bind_key, packet }
            if bind_key == lane && is_the_end(&packet.raw))
    });
    let Some(read) = read else { return Some(past_the_record) };
    let instant_closed = events.iter().find(|s| s.at_ms > read.at_ms);
    Some(instant_closed.map_or(past_the_record, |s| s.seq))
}

/// Whether `id` is the message that is `end` of `request`'s dialog: a BYE of
/// its Call-ID and number, addressed to the request's receiver when the peer
/// sent it and to its sender when the UA did; or the final of that status to
/// the INVITE of its Call-ID and number, whatever early dialog its To-tag
/// names.
fn is_end_of(request: &SipRequest, end: DialogEnd, id: &Identity<'_>) -> bool {
    let call_id = id.call_id == Some(request.call_id().as_str());
    match end.ending {
        Ending::Bye { cseq } => {
            let addressee = if end.by_peer { request.to().tag() } else { request.from().tag() };
            call_id && id.method == Some("BYE") && id.cseq == Some(cseq) && id.to_tag == addressee
        }
        Ending::Final { invite_cseq, status } => {
            call_id
                && id.status == Some(status)
                && id.cseq_method == Some("INVITE")
                && id.cseq == Some(invite_cseq)
        }
    }
}

#[cfg(test)]
mod tests;
