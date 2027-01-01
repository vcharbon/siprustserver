//! The contexts a leg's endpoint protects and unprotects under, one pair for
//! all its sockets, and what each packet came to.

use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroU16;

use rtp_trace::Seen;
use rtp_wire::{demux, rtcp, Demux, RtpPacket};
use scenario_harness::ListenerQuality;
use srtp::sdes::SdesError;
use srtp::{MasterKey, Protector, Refusal, Suite, Unprotector};

use super::frames::Frames;
use super::in_force::InForce;
use super::taken::Line;

/// The sources a context holds at most: those of a call's streams, its
/// replaced ones among them.
const SOURCES: NonZeroU16 = NonZeroU16::MIN.saturating_add(63);

/// The RTP packets kept as they were sent: a network that delivers one twice
/// delivers the same octets.
const KEPT: usize = 64;

/// How long a key the system gave up serves: what was on its way, and no more
/// than a listener may miss.
const ON_ITS_WAY_MS: u64 = ListenerQuality::DEFAULT.fails_past.as_millis() as u64;

/// The reasons the verdict reads, and that of a packet before the first
/// exchange settled.
pub(super) const UNAUTHENTICATED: &str = "unauthenticated";
pub(super) const PLAIN: &str = "plain";
pub(super) const REPEATED: &str = "repeated";
const BEFORE_KEY: &str = "before-key";

/// A key of the system's.
struct Receiving {
    /// The line it was last stated in.
    stated: Line,
    by: Unprotector,
    /// The instant it serves until, where the system gave it up.
    until_ms: Option<u64>,
}

impl Receiving {
    /// The key as `line` states it: its MKI and its lifetime are those of its
    /// latest description, its counters as they were.
    fn restated(&mut self, suite: Suite, line: &Line) {
        if self.stated.params != line.params
            && line.key(suite).is_ok_and(|key| self.by.restated(key).is_ok())
        {
            self.stated = line.clone();
        }
    }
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

/// The contexts of a leg, one for each key that served on it: a key that comes
/// back goes on from the packets it counted, since a context opened anew would
/// spend its indices twice (RFC 3711 §9.1).
#[derive(Default)]
pub(super) struct Contexts {
    sending: Vec<Protector>,
    /// The place of the one the party sends under, `None` before its first
    /// exchange settled.
    sends: Option<usize>,
    receiving: Vec<Receiving>,
    sent: VecDeque<(Vec<u8>, Vec<u8>)>,
    frames: Frames,
    pub(super) counts: Counts,
}

impl Contexts {
    /// The leg's player puts `frames` in its packets.
    pub(super) fn plays(&mut self, frames: Frames) {
        self.frames = frames;
    }

    /// Whether the party sent, or was to send, under `key`.
    pub(super) fn sent_under(&self, key: &MasterKey) -> bool {
        self.sending.iter().any(|sending| sending.holds(key))
    }

    /// The place of the context of the party's key in `line`. A new one goes
    /// on from that at `from`, the key it follows in one session, and else
    /// starts one at a rollover counter of 0.
    pub(super) fn sending(
        &mut self,
        (suite, line): (Suite, &Line),
        from: Option<usize>,
    ) -> Result<usize, SdesError> {
        let key = line.key(suite)?;
        if let Some(at) = self.sending.iter().position(|held| held.holds(&key)) {
            return Ok(at);
        }
        let before = from.and_then(|at| self.sending.get(at));
        let on = before.and_then(|before| before.rekeyed(key).ok());
        let fresh = || Ok(Protector::new(line.key(suite)?, SOURCES));
        self.sending.push(on.map_or_else(fresh, Ok)?);
        self.counts.own_keys += 1;
        Ok(self.sending.len() - 1)
    }

    /// [`sending`](Self::sending), of the system's key in `line`.
    pub(super) fn receiving(
        &mut self,
        (suite, line): (Suite, &Line),
        from: Option<usize>,
    ) -> Result<usize, SdesError> {
        let key = line.key(suite)?;
        if let Some(at) = self.receiving.iter().position(|held| held.by.holds(&key)) {
            return Ok(at);
        }
        let before = from.and_then(|at| self.receiving.get(at));
        let on = before.and_then(|before| before.by.rekeyed(key).ok());
        let fresh = || Ok(Unprotector::new(line.key(suite)?, SOURCES));
        let by = on.map_or_else(fresh, Ok)?;
        self.receiving.push(Receiving { stated: line.clone(), by, until_ms: None });
        self.counts.far_keys += 1;
        Ok(self.receiving.len() - 1)
    }

    /// The party sends under the key `used` has in force from `now_ms` on, and
    /// hears the system under those of `heard`, `used` among them, each with
    /// the MKI and the lifetime it has there. Any other serves what is on its
    /// way ([`ON_ITS_WAY_MS`]) and no more.
    pub(super) fn serve<'d>(
        &mut self,
        used: &InForce,
        heard: impl Iterator<Item = &'d InForce>,
        now_ms: u64,
    ) {
        if self.sends.replace(used.sending) != Some(used.sending) {
            self.sent.clear();
        }
        let given_up = now_ms.saturating_add(ON_ITS_WAY_MS);
        let mut until: Vec<Option<u64>> =
            self.receiving.iter().map(|held| held.until_ms.or(Some(given_up))).collect();
        for of in heard {
            if let (Some(until), Some(held)) =
                (until.get_mut(of.receiving), self.receiving.get_mut(of.receiving))
            {
                *until = None;
                held.restated(of.suite, &of.far);
            }
        }
        for (held, until) in self.receiving.iter_mut().zip(until) {
            held.until_ms = until;
        }
    }

    /// The suite the party sends under.
    pub(super) fn suite(&self) -> Option<Suite> {
        self.sending.get(self.sends?).map(Protector::suite)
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
        let sends = self.sends.and_then(|at| self.sending.get_mut(at));
        let by = sends.ok_or(BEFORE_KEY)?;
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
        let why =
            if looks_plain(wire, rtcp, self.frames) { PLAIN } else { why.unwrap_or(BEFORE_KEY) };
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
        Refusal::Repeated | Refusal::TooOld => REPEATED,
        Refusal::Unencrypted => PLAIN,
        Refusal::KeyExhausted => "key-exhausted",
        _ => "unreadable",
    }
}

/// Whether `wire` was never protected. An RTP packet is told by its length:
/// what the leg's player puts in one, its `frames`, or an event. RTCP is told
/// by packets that fill it, which no trailer follows.
fn looks_plain(wire: &[u8], rtcp: bool, frames: Frames) -> bool {
    if rtcp {
        return rtcp::packets(wire).all(|packet| packet.is_ok());
    }
    let Ok(read) = RtpPacket::parse_opaque(wire) else { return false };
    frames.are_clear(read.payload_type().get(), read.payload().len())
}
