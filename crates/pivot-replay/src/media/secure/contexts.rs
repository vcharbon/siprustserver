//! The contexts a leg's endpoint protects and unprotects under, one pair for
//! all its sockets, and what each packet came to.

use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroU16;

use rtp_trace::Seen;
use rtp_wire::{demux, rtcp, Demux, RtpPacket};
use scenario_harness::ListenerQuality;
use srtp::sdes::SdesError;
use srtp::{Protector, Refusal, Suite, Unprotector};

use super::taken::Settled;

/// The sources a context holds at most: those of a call's streams, its
/// replaced ones among them.
const SOURCES: NonZeroU16 = NonZeroU16::MIN.saturating_add(63);

/// The RTP packets kept as they were sent: a network that delivers one twice
/// delivers the same octets.
const KEPT: usize = 64;

/// The keys of the system's a leg holds at most, the one in force among them.
const KEYS: usize = 4;

/// How long the system's key before serves once it gave another: what was on
/// its way, and no more than a listener may miss.
const ON_ITS_WAY_MS: u64 = ListenerQuality::DEFAULT.fails_past.as_millis() as u64;

/// The octets of 10 ms of G.711, all a player of the lane says or hears
/// (RFC 3551 §4.5.14), and of an RFC 4733 event.
const G711_FRAME: usize = 80;
const EVENT: usize = 4;

/// The reasons the verdict reads, and that of a packet before the first
/// exchange settled.
pub(super) const UNAUTHENTICATED: &str = "unauthenticated";
pub(super) const PLAIN: &str = "plain";
const BEFORE_KEY: &str = "before-key";

/// A key of the system's.
struct Receiving {
    /// Its place among the keys followed.
    nth: u64,
    by: Unprotector,
    /// The instant it serves until, where the system gave another.
    until_ms: Option<u64>,
}

/// The keys in force as the latest offer was made, until it is accepted.
#[derive(Default)]
struct Before {
    /// The party's own once the exchange replaced it, its counters with it.
    sending: Option<Protector>,
    /// The place of the system's among the keys followed; `None` before the
    /// first.
    receiving: Option<u64>,
}

/// Which side takes its RTP elsewhere than it did.
#[derive(Debug, Clone, Copy)]
pub(super) struct Moved {
    pub(super) own: bool,
    pub(super) far: bool,
}

/// What the packets of a leg came to, by reason.
#[derive(Default, Clone)]
pub(super) struct Counts {
    pub(super) own_keys: u64,
    pub(super) far_keys: u64,
    pub(super) protected: u64,
    pub(super) unprotected: u64,
    pub(super) refused: BTreeMap<String, u64>,
    pub(super) refused_rtcp: BTreeMap<String, u64>,
    pub(super) unsent: BTreeMap<String, u64>,
    /// The RTP packets refused as [`PLAIN`].
    pub(super) plain: Vec<Seen>,
}

/// The contexts of a leg. None before its first exchange settled.
#[derive(Default)]
pub(super) struct Contexts {
    sending: Option<Protector>,
    /// What the exchange going on replaces.
    before: Before,
    /// The key in force first.
    receiving: Vec<Receiving>,
    sent: VecDeque<(Vec<u8>, Vec<u8>)>,
    pub(super) counts: Counts,
}

impl Contexts {
    /// The keys of `settled` are in force from `now_ms`. One already in
    /// force keeps its counters; the system's before serves what is on its
    /// way ([`ON_ITS_WAY_MS`]). A new key starts the session again where its
    /// sender `moved`, the party's also where the system did (RFC 4568
    /// §7.1.4), and else goes on in it.
    pub(super) fn follow(
        &mut self,
        settled: &Settled,
        moved: Moved,
        now_ms: u64,
    ) -> Result<(), SdesError> {
        let Settled { suite, own, far } = settled;
        let (own_key, far_key) = (own.key(*suite)?, far.key(*suite)?);
        if !self.sending.as_ref().is_some_and(|sending| sending.holds(&own_key)) {
            let before = self.sending.as_ref().filter(|_| !(moved.own || moved.far));
            let on = before.and_then(|before| before.rekeyed(own_key).ok());
            let fresh = || Ok(Protector::new(own.key(*suite)?, SOURCES));
            let replaced = self.sending.replace(on.map_or_else(fresh, Ok)?);
            if self.before.receiving.is_some() && self.before.sending.is_none() {
                self.before.sending = replaced;
            }
            self.sent.clear();
            self.counts.own_keys += 1;
        }
        if self.receiving.first().is_some_and(|first| first.by.holds(&far_key)) {
            return Ok(());
        }
        let held = self.receiving.iter().position(|held| held.by.holds(&far_key));
        let (nth, by) = match held {
            Some(at) => {
                let held = self.receiving.remove(at);
                (held.nth, held.by)
            }
            None => {
                let before = self.receiving.first().filter(|_| !moved.far);
                let on = before.and_then(|before| before.by.rekeyed(far_key).ok());
                let fresh = || Ok(Unprotector::new(far.key(*suite)?, SOURCES));
                (self.counts.far_keys, on.map_or_else(fresh, Ok)?)
            }
        };
        self.receives(Receiving { nth, by, until_ms: None }, now_ms);
        self.counts.far_keys += 1;
        Ok(())
    }

    /// `key` is the system's in force from `now_ms`.
    fn receives(&mut self, key: Receiving, now_ms: u64) {
        if let Some(before) = self.receiving.first_mut() {
            before.until_ms = Some(now_ms.saturating_add(ON_ITS_WAY_MS));
        }
        self.receiving.insert(0, key);
        self.receiving.truncate(KEYS);
    }

    /// An offer was made: its refusal restores the keys in force now.
    pub(super) fn offered(&mut self) {
        let receiving = self.receiving.first().map(|first| first.nth);
        self.before = Before { sending: None, receiving };
    }

    /// The latest offer was accepted: nothing restores the keys before it.
    pub(super) fn accepted(&mut self) {
        self.before = Before::default();
    }

    /// The latest offer was refused at `now_ms`: the keys before it are in
    /// force again, each going on from the packets it counted.
    pub(super) fn undo(&mut self, now_ms: u64) {
        let Before { sending, receiving } = std::mem::take(&mut self.before);
        if sending.is_some() {
            self.sending = sending;
            self.sent.clear();
        }
        let at = self.receiving.iter().position(|held| Some(held.nth) == receiving);
        if let Some(at) = at.filter(|at| *at > 0) {
            let held = self.receiving.remove(at);
            self.receives(Receiving { until_ms: None, ..held }, now_ms);
        }
    }

    /// The suite the party sends under.
    pub(super) fn suite(&self) -> Option<Suite> {
        self.sending.as_ref().map(Protector::suite)
    }

    /// `plain` as it leaves; why it does not, in the words its count has.
    pub(super) fn protect(&mut self, plain: &[u8]) -> Result<Vec<u8>, &'static str> {
        let protected = self.protected(plain);
        match &protected {
            Ok(_) => self.counts.protected += 1,
            Err(reason) => counted(&mut self.counts.unsent, reason),
        }
        protected
    }

    fn protected(&mut self, plain: &[u8]) -> Result<Vec<u8>, &'static str> {
        let by = self.sending.as_mut().ok_or(BEFORE_KEY)?;
        let rtcp = demux(plain) == Demux::Rtcp;
        let over = if rtcp { by.rtcp_overhead() } else { by.rtp_overhead() };
        let mut buffer = plain.to_vec();
        buffer.resize(plain.len().saturating_add(over), 0);
        let wire = if rtcp {
            by.protect_rtcp(&mut buffer, plain.len())
        } else {
            by.protect_rtp(&mut buffer, plain.len())
        };
        match wire {
            Ok(wire) => {
                let wire = wire.to_vec();
                if !rtcp {
                    self.sent.truncate(KEPT - 1);
                    self.sent.push_front((plain.to_vec(), wire.clone()));
                }
                Ok(wire)
            }
            Err(Refusal::Repeated) => {
                let again = self.sent.iter().find(|(sent, _)| sent == plain);
                again.map(|(_, wire)| wire.clone()).ok_or(reason(Refusal::Repeated))
            }
            Err(refusal) => Err(reason(refusal)),
        }
    }

    /// What `wire`, taken at `now_ms`, was before it was protected; `None`
    /// for what the party never hears, counted by its reason.
    pub(super) fn unprotect(&mut self, wire: &[u8], now_ms: u64) -> Option<Vec<u8>> {
        let rtcp = demux(wire) == Demux::Rtcp;
        let mut why = None;
        for held in &mut self.receiving {
            if held.until_ms.is_some_and(|until| until <= now_ms) {
                continue;
            }
            let mut packet = wire.to_vec();
            let plain = if rtcp {
                held.by.unprotect_rtcp(&mut packet)
            } else {
                held.by.unprotect_rtp(&mut packet)
            };
            match plain {
                Ok(plain) => {
                    self.counts.unprotected += 1;
                    return Some(plain.to_vec());
                }
                Err(refusal) => {
                    let of = reason(refusal);
                    why = why.filter(|why| *why != UNAUTHENTICATED).or(Some(of));
                }
            }
        }
        let why = if looks_plain(wire, rtcp) { PLAIN } else { why.unwrap_or(BEFORE_KEY) };
        if why == PLAIN && !rtcp {
            self.counts.plain.push(Seen::of(wire));
        }
        let counts = if rtcp { &mut self.counts.refused_rtcp } else { &mut self.counts.refused };
        counted(counts, why);
        None
    }
}

fn counted(counts: &mut BTreeMap<String, u64>, reason: &str) {
    *counts.entry(reason.to_string()).or_default() += 1;
}

/// The word `refusal` is counted under.
fn reason(refusal: Refusal) -> &'static str {
    match refusal {
        Refusal::AuthenticationFailed | Refusal::OtherMki => UNAUTHENTICATED,
        Refusal::Repeated | Refusal::TooOld => "repeated",
        Refusal::KeyExhausted => "key-exhausted",
        _ => "unreadable",
    }
}

/// Whether `wire` was never protected. An RTP packet is told by its length:
/// whole frames of G.711 or one event, which no tag leaves it. RTCP is told
/// by packets that fill it, which no trailer follows.
fn looks_plain(wire: &[u8], rtcp: bool) -> bool {
    if rtcp {
        return rtcp::packets(wire).all(|packet| packet.is_ok());
    }
    let Ok(read) = RtpPacket::parse_opaque(wire) else { return false };
    let len = read.payload().len();
    len == EVENT || (len > 0 && len.is_multiple_of(G711_FRAME))
}
