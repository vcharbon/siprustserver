//! One case of the lane: a datagram through every reader of the crate, as
//! the receiver of a port RTP and RTCP share runs them.

use rtp_wire::rtcp::{self, RtcpView};
use rtp_wire::{demux, Demux, RtpPacket, TelephoneEvent};

/// What the readers made of one datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    pub demux: Demux,
    /// The CSRCs and the payload's length, when the datagram reads as RTP.
    pub rtp: Option<(usize, usize)>,
    /// The telephone events the RTP payload reads as.
    pub events: usize,
    /// The RTCP packets walked before the end or an error.
    pub rtcp_packets: usize,
    /// The views read without an error.
    pub rtcp_views: usize,
    /// The report blocks, SDES items, BYE sources and BYE reasons of those
    /// views.
    pub rtcp_entries: usize,
}

/// `d` through the classifier, the RTP reader and the event reader of its
/// payload, the RTCP walk and the view of every packet walked.
pub fn case(d: &[u8]) -> Seen {
    let rtp = RtpPacket::parse(d).ok();
    let mut seen = Seen {
        demux: demux(d),
        rtp: rtp.map(|p| (p.csrcs().count(), p.payload().len())),
        events: rtp
            .map_or(0, |p| TelephoneEvent::parse_all(p.payload()).map_or(0, Iterator::count)),
        rtcp_packets: 0,
        rtcp_views: 0,
        rtcp_entries: 0,
    };
    for packet in rtcp::packets(d).map_while(Result::ok) {
        seen.rtcp_packets += 1;
        if let Ok(view) = packet.view() {
            seen.rtcp_entries += entries(view);
            seen.rtcp_views += 1;
        }
    }
    seen
}

/// The entries of `view`, every list in it walked to its end.
fn entries(view: RtcpView<'_>) -> usize {
    match view {
        RtcpView::SenderReport(sr) => sr.reports().count(),
        RtcpView::ReceiverReport(rr) => rr.reports().count(),
        RtcpView::SourceDescription(sdes) => sdes.chunks().map(|c| c.items().count()).sum(),
        RtcpView::Goodbye(bye) => bye.sources().count() + usize::from(bye.reason().is_some()),
        RtcpView::Opaque => 0,
    }
}
