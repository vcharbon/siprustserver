//! The run's recording as the provider of the loss facts its UAs' dialog
//! tables read, projected from the recorded channel at each question
//! (ADR-0006, ADR-0071 §4): its loss-fact view, where a request's sender
//! learned of its dialog's end, and where a UA first took a request numbered
//! above another. Only a run that declares a loss model hands it over.

use std::net::SocketAddr;
use std::sync::Arc;

use layer_harness::{Channel, Stamped};
use rfc_rules::loss::LossFacts;
use sip_message::sniff;
use sip_message::SipRequest;
use sip_net::RecvDisposition;
use sip_net_testkit::SignalingNetworkEvent;

use super::loss_vantage::{LaneLosses, LossVantage};
use super::wire_crossing::{end_known_at, DialogEnd};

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

#[cfg(test)]
mod tests;
