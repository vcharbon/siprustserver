//! A call's media as the flows document carries it: its streams with their
//! figures, read with a gap past [`DOCUMENT_GAP_MS`], and the media rules'
//! screening of each (ADR-0074 §7).

use std::collections::{BTreeMap, BTreeSet};

use rtp_rules::{Fitness, Kind};
use rtp_trace::{MediaRecord, Packet, RtpFields, StreamEventKind};
use sip_message::{Method, SipMessage};

use super::call::AttachedStream;
use super::figures::{deltas, intervals, rtcp, sequence, timestamp_step};
use super::screen::{Signalled, StreamScreening};
use super::{AnnouncedBy, Author, CaptureMedia};
use crate::doc::{
    AnnouncedByJson, AuthorJson, CallMediaJson, CallScreeningJson, FitnessJson, GapJson,
    PassThroughJson, PayloadTypeJson, SignalledJson, StreamJson, StreamScreeningJson,
    TelephoneEventJson,
};
use crate::flow::{CallGroup, FlowLeg};

/// The silence of a sender past which the document marks a gap, in
/// milliseconds: ten 20 ms packet times.
pub const DOCUMENT_GAP_MS: u64 = 200;

/// `at_us` against `t0_us`, negative before it.
fn since(at_us: u64, t0_us: u64) -> i64 {
    match at_us.checked_sub(t0_us) {
        Some(after) => i64::try_from(after).unwrap_or(i64::MAX),
        None => 0i64.saturating_sub(i64::try_from(t0_us.saturating_sub(at_us)).unwrap_or(i64::MAX)),
    }
}

/// A finding's kind as the document names it: its rule's token and its
/// name.
fn kind_name(kind: Kind) -> String {
    format!("{}/{}", kind.rule().token(), kind.name())
}

fn named(counts: &BTreeMap<Kind, u64>) -> BTreeMap<String, u64> {
    counts.iter().map(|(kind, n)| (kind_name(*kind), *n)).collect()
}

impl CaptureMedia {
    /// The media of `group`, whose legs are among `legs`, as the document
    /// carries it, each leg named by `remap`; `None` when the call has none.
    pub(crate) fn document(
        &self,
        legs: &[FlowLeg],
        group: &CallGroup,
        remap: &impl Fn(usize) -> usize,
    ) -> Option<CallMediaJson> {
        let call = self.call(group, DOCUMENT_GAP_MS);
        if call.trace.is_empty() {
            return None;
        }
        let screening = self.screen(legs, group, &call);
        let t0_us = group.legs.iter().filter_map(|l| legs.get(*l)).map(FlowLeg::t_first).min();
        let t0_us = t0_us.unwrap_or_default();
        let records = call.trace.records();
        let streams: Vec<StreamJson> = call
            .streams
            .iter()
            .zip(&screening.streams)
            .filter_map(|(stream, verdict)| {
                self.stream(legs, records, stream, verdict, t0_us, remap)
            })
            .collect();
        let by_fitness = |fitness| {
            let n = screening.streams.iter().filter(|s| s.fitness == fitness).count();
            u64::try_from(n).unwrap_or(u64::MAX)
        };
        let mut kinds = screening.elsewhere.clone();
        for (kind, n) in screening.streams.iter().flat_map(|s| &s.counts) {
            let total = kinds.entry(*kind).or_default();
            *total = total.saturating_add(*n);
        }
        let ssrcs: Vec<_> = call.streams.iter().map(|s| s.view.flow.ssrc).collect();
        let count = |pick: &dyn Fn(&MediaRecord) -> bool| {
            u64::try_from(records.iter().filter(|r| pick(r)).count()).unwrap_or(u64::MAX)
        };
        Some(CallMediaJson {
            streams,
            screening: CallScreeningJson {
                signalled: match screening.signalled {
                    Signalled::None => SignalledJson::None,
                    Signalled::Read => SignalledJson::Read,
                    Signalled::StartUnseen => SignalledJson::StartUnseen,
                },
                fit: by_fitness(Fitness::Fit),
                fit_with_notes: by_fitness(Fitness::FitWithNotes),
                unfit: by_fitness(Fitness::Unfit),
                kinds: named(&kinds),
                elsewhere: named(&screening.elsewhere),
            },
            rtcp_without_stream: count(&|r| {
                matches!(r.seen.packet, Packet::Rtcp(_))
                    && r.seen.ssrc().is_none_or(|s| !ssrcs.contains(&s))
            }),
            unreadable: count(&|r| matches!(r.seen.packet, Packet::Unreadable { .. })),
        })
    }

    /// One stream of a call whose `records` hold it, as the document
    /// carries it.
    fn stream(
        &self,
        legs: &[FlowLeg],
        records: &[MediaRecord],
        stream: &AttachedStream,
        verdict: &StreamScreening,
        t0_us: u64,
        remap: &impl Fn(usize) -> usize,
    ) -> Option<StreamJson> {
        let view = &stream.view;
        let flow = view.flow;
        let at = |stamp: u64| since(self.at_us(stamp).unwrap_or_default(), t0_us);
        let statement = self.statements().get(stream.attachment.statement)?;
        let mine: Vec<&MediaRecord> = records.iter().filter(|r| r.flow() == Some(flow)).collect();
        let rtp: Vec<(&MediaRecord, &RtpFields)> =
            mine.iter().filter_map(|r| r.seen.rtp().map(|f| (*r, f))).collect();
        let fields: Vec<&RtpFields> = rtp.iter().map(|(_, f)| *f).collect();
        let at_us: Vec<u64> =
            rtp.iter().map(|(r, _)| self.at_us(r.stamp).unwrap_or_default()).collect();
        let mut payload_types: Vec<PayloadTypeJson> = Vec::new();
        for (record, f) in &rtp {
            let pt = f.payload_type.get();
            let instant = at(record.stamp);
            match payload_types.iter_mut().find(|p| p.pt == pt) {
                Some(p) => {
                    p.packets = p.packets.saturating_add(1);
                    p.last_us = instant;
                }
                None => payload_types.push(PayloadTypeJson {
                    pt,
                    packets: 1,
                    first_us: instant,
                    last_us: instant,
                }),
            }
        }
        let (mut markers_us, mut telephone_events, mut gaps, mut ssrc_change) =
            (Vec::new(), Vec::new(), Vec::new(), None);
        for event in &view.events {
            match event.kind {
                StreamEventKind::Marker => markers_us.push(at(event.stamp)),
                StreamEventKind::TelephoneEvent { timestamp } => {
                    let of_event = |f: &&&RtpFields| {
                        Some(f.payload_type) == stream.telephone_event && f.timestamp == timestamp
                    };
                    let packets = fields.iter().filter(of_event).count();
                    telephone_events.push(TelephoneEventJson {
                        timestamp: timestamp.get(),
                        at_us: at(event.stamp),
                        packets: u64::try_from(packets).unwrap_or(u64::MAX),
                    });
                }
                StreamEventKind::Gap { silent_ms } => {
                    gaps.push(GapJson { at_us: at(event.stamp), silent_ms })
                }
                StreamEventKind::SsrcChange { previous } => ssrc_change = Some(previous.get()),
                StreamEventKind::Start | StreamEventKind::Stop => {}
            }
        }
        let compounds: Vec<(&MediaRecord, u64)> = records
            .iter()
            .filter(|r| matches!(r.seen.packet, Packet::Rtcp(_)))
            .filter(|r| r.seen.ssrc() == Some(flow.ssrc) && r.from.ip() == flow.from.ip())
            .map(|r| (r, self.at_us(r.stamp).unwrap_or_default()))
            .collect();
        let first_us = self.at_us(view.first_stamp).unwrap_or_default();
        let answered_us =
            legs.get(statement.leg).filter(|_| !verdict.start_unseen).and_then(first_answer_us);
        Some(StreamJson {
            leg: remap(statement.leg),
            hop: statement.hop,
            author: statement.author.map(|author| match author {
                Author::Caller => AuthorJson::Caller,
                Author::Callee => AuthorJson::Callee,
            }),
            announced_by: match stream.attachment.announced_by {
                AnnouncedBy::Source => AnnouncedByJson::Source,
                AnnouncedBy::Destination => AnnouncedByJson::Destination,
                AnnouncedBy::Both => AnnouncedByJson::Both,
            },
            src: flow.from.to_string(),
            dst: flow.to.to_string(),
            ssrc: flow.ssrc.get(),
            packets: view.packets,
            first_us: since(first_us, t0_us),
            last_us: at(view.last_stamp),
            after_answer_us: answered_us.map(|answered| since(first_us, answered)),
            payload_types,
            interval_us: intervals(deltas(&at_us)),
            timestamp_step: view.payload_types.first().and_then(|pt| timestamp_step(&fields, *pt)),
            sequence: sequence(&fields),
            capture_dups: self.capture_dups(&flow),
            markers_us,
            telephone_events,
            gaps,
            ssrc_change,
            rtcp: rtcp(&compounds),
            screening: StreamScreeningJson {
                fitness: match verdict.fitness {
                    Fitness::Fit => FitnessJson::Fit,
                    Fitness::FitWithNotes => FitnessJson::FitWithNotes,
                    Fitness::Unfit => FitnessJson::Unfit,
                },
                pass_through: if verdict.pass_through {
                    PassThroughJson::Applied
                } else {
                    PassThroughJson::NoPair
                },
                start_unseen: verdict.start_unseen,
                kinds: named(&verdict.counts),
            },
        })
    }
}

/// The capture instant of `leg`'s first 2xx to an initial INVITE it shows
/// (one with no To tag, its first or a retry of it).
fn first_answer_us(leg: &FlowLeg) -> Option<u64> {
    let initial: BTreeSet<u32> = leg
        .msgs
        .iter()
        .filter_map(|m| match &m.parsed {
            SipMessage::Request(r) if r.method() == Method::Invite && r.to().tag().is_none() => {
                Some(r.cseq().seq())
            }
            SipMessage::Request(_) | SipMessage::Response(_) => None,
        })
        .collect();
    leg.msgs
        .iter()
        .find(|m| match &m.parsed {
            SipMessage::Response(r) => {
                let cseq = r.cseq();
                (200..300).contains(&r.status())
                    && *cseq.method() == Method::Invite
                    && initial.contains(&cseq.seq())
            }
            SipMessage::Request(_) => false,
        })
        .map(|m| m.ts_us)
}
