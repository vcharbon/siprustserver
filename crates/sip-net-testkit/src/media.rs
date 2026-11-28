//! The media plane of a recording: every RTP or RTCP datagram that crosses
//! a recorded endpoint becomes a [`MediaEvent`] on the recorder's channel
//! [`MEDIA_TAG`], in place of the SIP events, so media never enters the SIP
//! projection or the RFC audit. The channel shares the recorder's sequence
//! and clock, so one trace orders both planes. It opens at the first media
//! datagram: a recording with none holds no media channel and pays nothing
//! for it.
//!
//! A send records a `Sent` and holds its stamp in flight; the delivery, the
//! loss or the refusal of the same datagram records a `Settled` naming that
//! stamp, so [`media_records`] folds each pair into one
//! [`MediaRecord`] without a search. ADR-0071 states the plane.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Mutex, OnceLock};

use layer_harness::{Channel, Recorder, Stamped};
use rtp_trace::{Fate, MediaRecord, MediaTrace, Seen};

use crate::types::RecvDisposition;

/// The `layer-harness` channel key of the media plane.
pub const MEDIA_TAG: &str = "sip-net/Media";

/// What a media datagram's taker made of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Settled {
    Delivered,
    /// Discarded by the loss model, on the sending side or the receiving one.
    Lost,
    /// The send failed, or the taker's inbox was full, closed, or routed it
    /// to no endpoint.
    Refused,
}

impl Settled {
    /// What an arrival of `disposition` made of its datagram.
    pub(crate) fn of(disposition: RecvDisposition) -> Self {
        match disposition {
            RecvDisposition::Delivered => Settled::Delivered,
            RecvDisposition::LossModel => Settled::Lost,
            RecvDisposition::InboxOverflow
            | RecvDisposition::InboxClosed
            | RecvDisposition::AbsorbedRetransmit
            | RecvDisposition::Unrouted => Settled::Refused,
        }
    }
}

/// One observation of the media plane. Both variants are fixed in size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaEvent {
    /// A media datagram handed to `send_to` by the endpoint bound at
    /// `from`, toward `to`.
    Sent { from: SocketAddr, to: SocketAddr, seen: Seen },
    /// What became of a media datagram: of the `Sent` stamped `sent`, or,
    /// `None`, of one no recorded send put on the wire (a peer outside the
    /// recording).
    Settled { sent: Option<u64>, from: SocketAddr, to: SocketAddr, seen: Seen, settled: Settled },
}

/// A datagram in flight: its source, destination and what a trace keeps of
/// it.
type InFlightKey = (SocketAddr, SocketAddr, Seen);

/// The stamps of the `Sent`s not yet settled, first sent first. The second
/// map holds a key's later sends only while an identical datagram is still
/// in flight, so the common case allocates nothing per packet.
#[derive(Default)]
struct InFlight {
    first: HashMap<InFlightKey, u64>,
    later: HashMap<InFlightKey, VecDeque<u64>>,
}

impl InFlight {
    fn push(&mut self, key: InFlightKey, stamp: u64) {
        match self.first.entry(key) {
            Entry::Occupied(_) => self.later.entry(key).or_default().push_back(stamp),
            Entry::Vacant(first) => {
                first.insert(stamp);
            }
        }
    }

    /// The stamp of the first send of `key` in flight, no longer in flight.
    fn take_oldest(&mut self, key: &InFlightKey) -> Option<u64> {
        let stamp = self.first.remove(key)?;
        if let Some(later) = self.later.get_mut(key) {
            if let Some(next) = later.pop_front() {
                self.first.insert(*key, next);
            }
            if later.is_empty() {
                self.later.remove(key);
            }
        }
        Some(stamp)
    }

    /// The stamp of the last send of `key` in flight, no longer in flight.
    fn take_newest(&mut self, key: &InFlightKey) -> Option<u64> {
        let Some(later) = self.later.get_mut(key) else {
            return self.first.remove(key);
        };
        let stamp = later.pop_back();
        if later.is_empty() {
            self.later.remove(key);
        }
        stamp.or_else(|| self.first.remove(key))
    }
}

/// The media plane of one recording.
pub(crate) struct MediaTap {
    recorder: Recorder,
    channel: OnceLock<Channel<MediaEvent>>,
    in_flight: Mutex<InFlight>,
}

impl MediaTap {
    pub(crate) fn new(recorder: Recorder) -> Self {
        Self { recorder, channel: OnceLock::new(), in_flight: Mutex::default() }
    }

    fn channel(&self) -> &Channel<MediaEvent> {
        self.channel.get_or_init(|| self.recorder.for_tag(MEDIA_TAG))
    }

    /// Record the send of `seen` from `from` to `to`, before the datagram
    /// is handed to the network.
    pub(crate) fn sent(&self, from: SocketAddr, to: SocketAddr, seen: Seen) {
        self.channel().record_with(|stamp| {
            self.in_flight.lock().unwrap().push((from, to, seen), stamp);
            MediaEvent::Sent { from, to, seen }
        });
    }

    /// Record what its taker made of `seen` from `from` to `to`: of the
    /// first identical datagram still in flight, as datagrams of one source
    /// to one destination arrive in the order they were sent.
    pub(crate) fn arrived(&self, from: SocketAddr, to: SocketAddr, seen: Seen, settled: Settled) {
        let sent = self.in_flight.lock().unwrap().take_oldest(&(from, to, seen));
        self.channel().record(MediaEvent::Settled { sent, from, to, seen, settled });
    }

    /// Record what the sending side made of `seen` from `from` to `to`
    /// inside the send that recorded it: of the last identical datagram in
    /// flight, which that send is, whatever earlier copy is still in
    /// transit.
    pub(crate) fn settled_on_send(
        &self,
        from: SocketAddr,
        to: SocketAddr,
        seen: Seen,
        settled: Settled,
    ) {
        let sent = self.in_flight.lock().unwrap().take_newest(&(from, to, seen));
        self.channel().record(MediaEvent::Settled { sent, from, to, seen, settled });
    }

    /// The trace of every media datagram recorded so far.
    pub(crate) fn trace(&self) -> MediaTrace {
        media_trace(&self.recorder)
    }
}

/// The media trace of the recorder: every media datagram its recordings
/// saw, empty when none did.
pub fn media_trace(recorder: &Recorder) -> MediaTrace {
    let events = recorder.opened::<MediaEvent>(MEDIA_TAG).map(|c| c.snapshot()).unwrap_or_default();
    MediaTrace::new(media_records(&events))
}

/// One [`MediaRecord`] per media datagram of `events`: each `Sent` with the
/// fate its `Settled` names, in flight when none does, and each `Settled`
/// of no recorded send as its own record, at the stamp it was settled.
pub fn media_records(events: &[Stamped<MediaEvent>]) -> Vec<MediaRecord> {
    let mut records: Vec<MediaRecord> = Vec::new();
    let mut by_stamp: HashMap<u64, usize> = HashMap::new();
    for s in events {
        match s.event {
            MediaEvent::Sent { from, to, seen } => {
                by_stamp.insert(s.seq, records.len());
                let fate = Fate::InFlight;
                records.push(MediaRecord { stamp: s.seq, at_ms: s.at_ms, from, to, seen, fate });
            }
            MediaEvent::Settled { sent, from, to, seen, settled } => {
                let fate = fate_of(settled, s);
                match sent.and_then(|of| by_stamp.get(&of)).and_then(|i| records.get_mut(*i)) {
                    Some(record) => record.fate = fate,
                    None => records.push(MediaRecord {
                        stamp: s.seq,
                        at_ms: s.at_ms,
                        from,
                        to,
                        seen,
                        fate,
                    }),
                }
            }
        }
    }
    records
}

/// The fate `settled` gives its datagram, recorded as `s`.
fn fate_of(settled: Settled, s: &Stamped<MediaEvent>) -> Fate {
    match settled {
        Settled::Delivered => Fate::Delivered { stamp: s.seq, at_ms: s.at_ms },
        Settled::Lost => Fate::Lost,
        Settled::Refused => Fate::Refused,
    }
}
