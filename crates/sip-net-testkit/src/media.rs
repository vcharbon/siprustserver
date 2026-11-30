//! The media plane of a recording: every datagram between two media binds
//! (binds made through the recording's [`MediaView`](crate::MediaView)),
//! readable as RTP or RTCP or not, becomes a [`MediaEvent`] on the
//! recorder's channel [`MEDIA_TAG`], in place of the SIP events, so media
//! never enters the SIP projection or the RFC audit. A datagram with a SIP
//! bind or an address the recording does not know at either end is SIP.
//! The channel shares the recorder's sequence and clock, so one trace
//! orders both planes. It opens at the first media datagram: a recording
//! with none holds no media channel and pays nothing for it.
//!
//! A send records a `Sent` and holds its stamp in flight; the delivery, the
//! loss or the refusal of the same datagram records a `Settled` naming that
//! stamp, so [`media_records`] folds each pair into one
//! [`MediaRecord`] without a search. ADR-0071 states the plane.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::{Mutex, OnceLock, RwLock};

use layer_harness::{Channel, Recorder, Stamped};
use rtp_trace::{Fate, MediaRecord, MediaTrace, Seen};

use crate::types::{RecvDisposition, SendNote, UndeliveredPacket};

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
    /// Sent toward a media bind while it lived or no more than the grace
    /// after its release ([`release_grace_ms`]), and taken by no endpoint:
    /// a call's last packets once its element let go of its ports.
    Released,
}

/// What [`release_grace_ms`] adds to one hop of the fabric: an element
/// relays the BYE in the turn it releases the call's ports, and the far
/// party's last packet leaves in the millisecond the BYE reaches it, so a
/// paused clock needs no margin; 20 ms, one packet time, covers a real
/// clock's scheduling and a packet paced in that millisecond.
pub const RELEASE_MARGIN_MS: u64 = 20;

/// How long after a media bind's release a datagram sent toward it is the
/// call's last packet and not a fault, on a fabric whose hop takes
/// `transit_ms`: the BYE's hop from the element that released the bind to
/// the far party, which sends until it takes the BYE, plus
/// [`RELEASE_MARGIN_MS`]. Measured from the release to the datagram's send.
pub fn release_grace_ms(transit_ms: u64) -> u64 {
    transit_ms.saturating_add(RELEASE_MARGIN_MS)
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

    /// The stamp of the first send of `key` in flight.
    fn oldest(&self, key: &InFlightKey) -> Option<u64> {
        self.first.get(key).copied()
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

/// The media plane of one recording: the addresses of its media binds and
/// the media events of the datagrams between them.
pub(crate) struct MediaPlane {
    recorder: Recorder,
    channel: OnceLock<Channel<MediaEvent>>,
    in_flight: Mutex<InFlight>,
    /// The address of each bind made through the media view, kept after the
    /// bind is released, so a datagram still in flight from it settles on
    /// this plane, until a SIP bind takes the address. An address that
    /// changes plane while a datagram to or from it is in flight puts that
    /// datagram's send on one plane and its arrival on the other.
    binds: RwLock<HashSet<SocketAddr>>,
    /// The lives of the media binds made at each address, in the order they
    /// were made.
    lives: Mutex<HashMap<SocketAddr, Vec<BindLife>>>,
}

/// The life of one media bind, on the recorder's clock: from its bind to
/// its release, `None` while it holds.
#[derive(Debug, Clone, Copy)]
struct BindLife {
    bound_ms: u64,
    released_ms: Option<u64>,
}

impl BindLife {
    /// Whether a datagram sent at `sent_ms` toward the bind is its last
    /// packet: sent while it lived, or no more than `grace_ms` after its
    /// release.
    fn takes_late(&self, sent_ms: u64, grace_ms: u64) -> bool {
        let Some(released_ms) = self.released_ms else { return false };
        (self.bound_ms..=released_ms.saturating_add(grace_ms)).contains(&sent_ms)
    }
}

impl MediaPlane {
    pub(crate) fn new(recorder: Recorder) -> Self {
        Self {
            recorder,
            channel: OnceLock::new(),
            in_flight: Mutex::default(),
            binds: RwLock::default(),
            lives: Mutex::default(),
        }
    }

    /// The instant of the recorder's clock, in milliseconds.
    fn now_ms(&self) -> u64 {
        u64::try_from(self.recorder.clock().now_ms()).unwrap_or(0)
    }

    /// Note that the media bind at `addr` is released now.
    pub(crate) fn released(&self, addr: SocketAddr) {
        let now = self.now_ms();
        let mut lives = self.lives.lock().unwrap();
        let held =
            lives.get_mut(&addr).and_then(|l| l.last_mut()).filter(|l| l.released_ms.is_none());
        if let Some(life) = held {
            life.released_ms = Some(now);
        }
    }

    /// Whether a released media bind at `to` takes a datagram sent at
    /// `sent_ms` as its last packet ([`BindLife::takes_late`]).
    fn released_takes(&self, to: SocketAddr, sent_ms: u64, grace_ms: u64) -> bool {
        let lives = self.lives.lock().unwrap();
        lives.get(&to).is_some_and(|l| l.iter().any(|life| life.takes_late(sent_ms, grace_ms)))
    }

    /// Whether a media bind at `addr` was ever released.
    fn ever_released(&self, addr: SocketAddr) -> bool {
        let lives = self.lives.lock().unwrap();
        lives.get(&addr).is_some_and(|l| l.iter().any(|life| life.released_ms.is_some()))
    }

    /// Settle on this plane each of `undelivered` that is a media datagram
    /// sent toward a media bind while it lived or no more than `grace_ms`
    /// after its release: [`Settled::Released`]. Returns the others, each
    /// still the fault it was.
    pub(crate) fn settle_released(
        &self,
        undelivered: Vec<UndeliveredPacket>,
        grace_ms: u64,
    ) -> Vec<UndeliveredPacket> {
        let mut sent_at: Option<HashMap<u64, u64>> = None;
        let mut faults = Vec::new();
        for packet in undelivered {
            let (from, to) = (packet.src, packet.dst);
            if !(self.ever_released(to) && self.binds(from) && self.binds(to)) {
                faults.push(packet);
                continue;
            }
            let seen = Seen::of(&packet.raw);
            let stamp = self.in_flight.lock().unwrap().oldest(&(from, to, seen));
            let sends = sent_at.get_or_insert_with(|| self.send_instants());
            let sent = stamp.and_then(|s| sends.get(&s).copied());
            match sent.filter(|at| self.released_takes(to, *at, grace_ms)) {
                Some(_) => self.arrived_released(from, to, seen),
                None => faults.push(packet),
            }
        }
        faults
    }

    /// The send instant of each `Sent` recorded, by its stamp.
    fn send_instants(&self) -> HashMap<u64, u64> {
        let events = self.recorder.opened::<MediaEvent>(MEDIA_TAG).map(|c| c.snapshot());
        let sends = events.unwrap_or_default().into_iter();
        sends
            .filter(|s| matches!(s.event, MediaEvent::Sent { .. }))
            .map(|s| (s.seq, s.at_ms))
            .collect()
    }

    /// Record that the first datagram `seen` in flight from `from` to `to`
    /// met a released taker.
    fn arrived_released(&self, from: SocketAddr, to: SocketAddr, seen: Seen) {
        let sent = self.in_flight.lock().unwrap().take_oldest(&(from, to, seen));
        let settled = Settled::Released;
        self.channel().record(MediaEvent::Settled { sent, from, to, seen, settled });
    }

    fn channel(&self) -> &Channel<MediaEvent> {
        self.channel.get_or_init(|| self.recorder.for_tag(MEDIA_TAG))
    }

    /// Note a media bind at `addr`, its life starting now.
    pub(crate) fn bound(&self, addr: SocketAddr) {
        self.binds.write().unwrap().insert(addr);
        let life = BindLife { bound_ms: self.now_ms(), released_ms: None };
        self.lives.lock().unwrap().entry(addr).or_default().push(life);
    }

    /// Note a SIP bind at `addr`: the address is no media bind's any more.
    pub(crate) fn bound_for_sip(&self, addr: SocketAddr) {
        self.binds.write().unwrap().remove(&addr);
    }

    /// Whether `addr` is the address of a media bind: a datagram between a
    /// media bind and `addr` is on this plane.
    pub(crate) fn binds(&self, addr: SocketAddr) -> bool {
        self.binds.read().unwrap().contains(&addr)
    }

    /// Record the send of `datagram` from `from` to `to`, before it is
    /// handed to the network.
    pub(crate) fn sent(&self, from: SocketAddr, to: SocketAddr, datagram: &[u8]) {
        let seen = Seen::of(datagram);
        self.channel().record_with(|stamp| {
            self.in_flight.lock().unwrap().push((from, to, seen), stamp);
            MediaEvent::Sent { from, to, seen }
        });
    }

    /// Record what the endpoint at `from` did with `datagram` to `to` below
    /// the recording, as `note` says: a re-emission as a send, a loss
    /// model's drop as the loss of its send.
    pub(crate) fn below(&self, from: SocketAddr, to: SocketAddr, datagram: &[u8], note: SendNote) {
        match note {
            SendNote::ReEmit(_) => self.sent(from, to, datagram),
            SendNote::LossModel => self.settled_on_send(from, to, datagram, Settled::Lost),
        }
    }

    /// `datagram` from `from` reached the network toward `to`, a taker
    /// outside the recording: no arrival will settle it, so its send leaves
    /// the in-flight ledger and its record stays in flight.
    pub(crate) fn left(&self, from: SocketAddr, to: SocketAddr, datagram: &[u8]) {
        let seen = Seen::of(datagram);
        self.in_flight.lock().unwrap().take_newest(&(from, to, seen));
    }

    /// Record what its taker made of `datagram` from `from` to `to`, as
    /// `disposition` says: of the first identical datagram still in flight.
    /// Identical datagrams of one source to one destination are taken to
    /// arrive in the order they were sent, as nothing the network hands the
    /// recording tells two copies apart: when a delay reorders two
    /// identical copies, their records swap delivery stamps and instants.
    pub(crate) fn arrived(
        &self,
        from: SocketAddr,
        to: SocketAddr,
        datagram: &[u8],
        disposition: RecvDisposition,
    ) {
        let seen = Seen::of(datagram);
        let settled = Settled::of(disposition);
        let sent = self.in_flight.lock().unwrap().take_oldest(&(from, to, seen));
        self.channel().record(MediaEvent::Settled { sent, from, to, seen, settled });
    }

    /// Record what the sending side made of `datagram` from `from` to `to`
    /// inside the send that recorded it: of the last identical datagram in
    /// flight, which that send is, whatever earlier copy is still in
    /// transit.
    pub(crate) fn settled_on_send(
        &self,
        from: SocketAddr,
        to: SocketAddr,
        datagram: &[u8],
        settled: Settled,
    ) {
        let seen = Seen::of(datagram);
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
        Settled::Released => Fate::Released,
    }
}
