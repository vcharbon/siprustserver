//! The receiving side: a listener that reads every datagram of an
//! endpoint's two flows into what it heard.
//!
//! An RTP packet is read by its payload type: G.711 is decoded to PCM, the
//! listener's event payload type read as RFC 4733 events, any other type
//! counted; where the configuration asks for it, each G.711 packet is kept
//! on the [`crate::Tape`] too. A datagram on the RTP flow may be RTCP, told apart by its second
//! octet (RFC 5761 §4). Every RTCP compound packet is walked: SRs, CNAMEs and
//! BYEs are kept per source. The state is bounded by the configuration's
//! [`Limits`]: a packet naming an SSRC past the bound is counted and not read
//! further, so a flood of SSRCs grows no state.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use rtp_wire::rtcp::{self, ReportBlock, RtcpView};
use rtp_wire::{demux, Demux, RtpPacket, Ssrc, TelephoneEvent};

use crate::codec::Codec;
use crate::heard::{Flow, Heard, HeardEvent, Limits, ListenConfig};
use crate::source::Source;
use crate::tape::{Tape, Taped};

/// One endpoint's reception.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listener {
    config: ListenConfig,
    heard: Heard,
    sources: BTreeMap<Ssrc, Source>,
}

impl Listener {
    pub fn new(config: ListenConfig) -> Self {
        Self { config, heard: Heard::default(), sources: BTreeMap::new() }
    }

    /// `datagram`, read at `at` from `from` on `flow`.
    pub fn on_datagram(&mut self, at: Duration, flow: Flow, from: SocketAddr, datagram: &[u8]) {
        let limits = self.config.limits;
        let length = u64::try_from(datagram.len()).unwrap_or(u64::MAX);
        let (packets, bytes, addresses) = match flow {
            Flow::Rtp => (&mut self.heard.packets, &mut self.heard.bytes, &mut self.heard.sources),
            Flow::Rtcp => (
                &mut self.heard.rtcp.packets,
                &mut self.heard.rtcp.bytes,
                &mut self.heard.rtcp.sources,
            ),
        };
        *packets = packets.saturating_add(1);
        *bytes = bytes.saturating_add(length);
        if !addresses.contains(&from) && addresses.len() < limits.addresses {
            addresses.push(from);
        }
        match (demux(datagram), flow) {
            (Demux::Rtp, Flow::Rtp) => self.rtp(at, datagram),
            (Demux::Rtcp, _) => self.rtcp(at, datagram),
            (Demux::Rtp, Flow::Rtcp) | (Demux::Neither, _) => self.unread(),
        }
    }

    /// The tape so far, taken whole with its drop count: what is heard from
    /// now on is taped afresh, and nothing else heard is copied.
    pub fn take_tape(&mut self) -> Tape {
        std::mem::take(&mut self.heard.tape)
    }

    /// The datagrams of the RTP flow read so far, as [`Heard::packets`]
    /// counts them.
    pub const fn packets(&self) -> u64 {
        self.heard.packets
    }

    /// The events heard so far, as [`Heard::events`] holds them, without the
    /// copy of the rest.
    pub fn events(&self) -> Vec<HeardEvent> {
        self.heard.events.clone()
    }

    /// What was heard so far.
    pub fn heard(&self) -> Heard {
        let mut heard = self.heard.clone();
        heard.streams = self.sources.iter().map(|(ssrc, source)| source.heard(*ssrc)).collect();
        heard
    }

    /// The report blocks at `now` of the sources that sent RTP since the
    /// last report, in ascending SSRC order (RFC 3550 §6.4.1).
    pub fn report_blocks(&mut self, now: Duration) -> Vec<ReportBlock> {
        self.sources
            .iter_mut()
            .filter_map(|(ssrc, source)| source.report_block(*ssrc, now))
            .collect()
    }

    fn rtp(&mut self, at: Duration, datagram: &[u8]) {
        let Ok(packet) = RtpPacket::parse(datagram) else {
            return self.unread();
        };
        let ssrc = packet.ssrc();
        let limits = self.config.limits;
        let Some(source) = source_of(&mut self.sources, limits, ssrc) else {
            return self.refused();
        };
        source.rtp(packet.seq(), packet.payload().len());
        let number = packet.payload_type().get();
        if number == self.config.event_payload_number {
            source.timed(at, packet.timestamp());
            match TelephoneEvent::parse_all(packet.payload()) {
                Ok(blocks) => {
                    let counts = source.events(
                        (ssrc, at),
                        packet.timestamp(),
                        blocks,
                        &mut self.heard.events,
                        limits.events,
                    );
                    let heard = &mut self.heard;
                    heard.events_dropped = heard.events_dropped.saturating_add(counts.dropped);
                    heard.stale_event_reports =
                        heard.stale_event_reports.saturating_add(counts.stale);
                }
                Err(_) => self.heard.unread = self.heard.unread.saturating_add(1),
            }
            return;
        }
        let Some(codec) = Codec::of_payload_number(number) else {
            self.heard.unknown_payload = self.heard.unknown_payload.saturating_add(1);
            return;
        };
        source.timed(at, packet.timestamp());
        source.audio(packet.marker());
        let payload = packet.payload();
        if self.config.tape {
            let taped = Taped {
                ssrc,
                seq: packet.seq(),
                timestamp: packet.timestamp(),
                marker: packet.marker(),
            };
            self.heard.tape.keep(limits, at, taped, codec, payload);
        }
        let room = limits.pcm_samples.saturating_sub(self.heard.pcm.len());
        let kept = payload.get(..room).unwrap_or(payload);
        codec.decode_into(kept, &mut self.heard.pcm);
        let dropped = u64::try_from(payload.len().saturating_sub(kept.len())).unwrap_or(u64::MAX);
        self.heard.pcm_dropped = self.heard.pcm_dropped.saturating_add(dropped);
    }

    fn rtcp(&mut self, at: Duration, datagram: &[u8]) {
        for packet in rtcp::packets(datagram) {
            let Ok(view) = packet.and_then(|p| p.view()) else {
                self.heard.rtcp.malformed = self.heard.rtcp.malformed.saturating_add(1);
                return;
            };
            self.rtcp_view(at, view);
        }
    }

    fn rtcp_view(&mut self, at: Duration, view: RtcpView<'_>) {
        let limits = self.config.limits;
        let rtcp = &mut self.heard.rtcp;
        match view {
            RtcpView::SenderReport(report) => {
                rtcp.sender_reports = rtcp.sender_reports.saturating_add(1);
                match source_of(&mut self.sources, limits, report.ssrc()) {
                    Some(source) => source.sender_report(report.sender(), at),
                    None => self.refused(),
                }
            }
            RtcpView::ReceiverReport(_) => {
                rtcp.receiver_reports = rtcp.receiver_reports.saturating_add(1);
            }
            RtcpView::SourceDescription(description) => {
                for chunk in description.chunks() {
                    let Some(cname) = chunk.cname() else {
                        continue;
                    };
                    match source_of(&mut self.sources, limits, chunk.ssrc()) {
                        Some(source) => source.cname(String::from_utf8_lossy(cname).into_owned()),
                        None => self.refused(),
                    }
                }
            }
            RtcpView::Goodbye(goodbye) => {
                rtcp.goodbyes = rtcp.goodbyes.saturating_add(1);
                for ssrc in goodbye.sources() {
                    if let Some(source) = self.sources.get_mut(&ssrc) {
                        source.goodbye();
                    }
                }
            }
            RtcpView::Opaque => {}
        }
    }

    fn unread(&mut self) {
        self.heard.unread = self.heard.unread.saturating_add(1);
    }

    fn refused(&mut self) {
        self.heard.refused_sources = self.heard.refused_sources.saturating_add(1);
    }
}

/// The state of `ssrc`, made when `sources` holds fewer than the bound.
fn source_of(
    sources: &mut BTreeMap<Ssrc, Source>,
    limits: Limits,
    ssrc: Ssrc,
) -> Option<&mut Source> {
    if !sources.contains_key(&ssrc) && sources.len() >= limits.sources {
        return None;
    }
    Some(sources.entry(ssrc).or_default())
}
