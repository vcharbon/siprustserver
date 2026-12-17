//! The run's recording as the provider of the loss facts its UAs' dialog
//! tables read, projected from the recorded channel at each question
//! (ADR-0006, ADR-0071 §4): its loss-fact view, where a request's sender
//! learned of its dialog's end, and where a UA first took a request numbered
//! above another. Only a run that declares a loss model hands it over.

use std::net::SocketAddr;
use std::sync::Arc;

use layer_harness::{Channel, Stamped};
use rfc_rules::loss::LossFacts;
use sip_message::sniff::{self, Identity};
use sip_message::SipRequest;
use sip_net::RecvDisposition;
use sip_net_testkit::SignalingNetworkEvent;

use super::dialog_end::{DialogEnd, Ending};
use super::loss_vantage::{LaneLosses, LossVantage};
use crate::agent::top_via_branch;

/// The recorded channel of a run, as a lane's provider of loss facts.
struct Recorded(Channel<SignalingNetworkEvent>);

impl LaneLosses for Recorded {
    fn facts(&self) -> LossFacts {
        sip_net_testkit::recorded_loss_facts(&self.0.snapshot())
    }

    fn stamp(&self) -> Option<u64> {
        None
    }

    fn end_known_at(&self, request: &SipRequest, end: DialogEnd) -> Option<u64> {
        end_known_at(&self.0.snapshot(), request, end)
    }

    fn higher_arrival(&self, local: SocketAddr, request: &SipRequest) -> Option<u64> {
        higher_arrival(&self.0.snapshot(), local, request)
    }
}

impl LossVantage {
    /// The vantage of the UA at `local` on the run's recording `channel`.
    pub fn from_wire(channel: Channel<SignalingNetworkEvent>, local: SocketAddr) -> Self {
        LossVantage::new(local, Arc::new(Recorded(channel)))
    }
}

/// The recorded events, in record order: the event `seq` of the first
/// request delivered on the lane of `local` that names `request`'s dialog
/// (its Call-ID, From-tag and To-tag) at a CSeq above its own, an ACK or a
/// CANCEL aside: its `RecvItem` at delivery.
fn higher_arrival(
    events: &[Stamped<SignalingNetworkEvent>],
    local: SocketAddr,
    request: &SipRequest,
) -> Option<u64> {
    let local = local.to_string();
    let tag = |t: Option<&str>| t.unwrap_or_default().to_string();
    let (from_tag, to_tag) = (tag(request.from().tag()), tag(request.to().tag()));
    let cseq = request.cseq().seq();
    events.iter().find_map(|s| {
        let SignalingNetworkEvent::RecvItem {
            bind_key,
            packet,
            disposition: RecvDisposition::Delivered,
            ..
        } = &s.event
        else {
            return None;
        };
        let id = sniff::identity(&packet.raw);
        let above = bind_key.split('#').next() == Some(local.as_str())
            && id.method.is_some_and(|m| !matches!(m, "ACK" | "CANCEL"))
            && id.call_id == Some(request.call_id().as_str())
            && id.cseq.is_some_and(|c| c > cseq)
            && id.to_tag.unwrap_or_default() == to_tag
            && sniff::from_tag(&packet.raw) == from_tag;
        above.then_some(s.seq)
    })
}

/// The recorded events, in record order: where the lane that sent the first
/// copy of `request` (its Call-ID, CSeq, method and top-Via branch) learned
/// of `end`, as that lane shows it (RFC 3261 §12.2.2, §15.1.2, §17.1.2.2).
/// An end the peer sent is the lane's first `SendCalled` of it: a
/// retransmission of the end (§17.1.2.2, §17.2.1) was sent when its first
/// copy left. An end the UA sent is learned at the close of the instant the
/// lane first took it from its socket (`RecvConsumed`): an end that arrived
/// but was not read yet is not known, and one read at the instant a copy
/// left is not ordered against that send (two lanes' events of one instant
/// have no order), so the copy left before it. An end the UA sent and the
/// lane never read is learned past the record. `None` where the record shows
/// no copy of `request`, or no end the peer sent.
fn end_known_at(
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

#[cfg(test)]
mod end_known_tests;
