//! What shape mode makes of a document: per leg, the streams its endpoint
//! plays (those its actor sent in the capture, `sender: peer`), the streams
//! it does not play and why, and what the capture shows the system sending
//! on the leg, the reference of what the endpoint hears. One function
//! decides which streams an endpoint plays. A stream naming no leg of the
//! document is the lint's (`media/leg-unknown`) and plays nowhere.

use std::collections::BTreeMap;

use media_harness::player::Codec;
use pivot_schema::media::{LegSocket, MediaStream};
use pivot_schema::placement::Side;
use pivot_schema::PivotV3;
use rtp_player_core::Opening;

use super::path::LegPath;
use super::secure::LegSrtp;

/// The packet time a stream plays at where its shape states none that
/// reads, in milliseconds (RFC 3551 §4.5.14).
pub const DEFAULT_PTIME_MS: u16 = 20;

/// The media clock ticks of one millisecond of G.711 (RFC 3551 §4.5.14).
const TICKS_PER_MS: u32 = 8;

/// A stream an endpoint plays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Played {
    /// Its index in the document's `media.streams`.
    pub index: usize,
    pub stream: MediaStream,
    pub codec: Codec,
    pub ptime_ms: u16,
}

impl Played {
    /// How long it lasts, in ms: its span and one packet time.
    pub fn lasts_ms(&self) -> u64 {
        lasts_ms(&self.stream, self.ptime_ms)
    }
}

fn lasts_ms(stream: &MediaStream, ptime_ms: u16) -> u64 {
    (stream.span_us / 1000).saturating_add(u64::from(ptime_ms))
}

/// A stream of the leg's actor the endpoint does not play.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unplayed {
    /// Its index in the document's `media.streams`.
    pub index: usize,
    /// How long it lasts, in ms, as [`Played::lasts_ms`] counts it.
    pub lasts_ms: u64,
    pub why: String,
}

/// What the capture shows the system sending on a leg: its streams and
/// their packets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Reference {
    pub streams: u64,
    pub packets: u64,
}

/// One leg that carries media, and what its endpoint does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegPlan {
    pub leg: String,
    /// What it plays, in the document's order.
    pub plays: Vec<Played>,
    pub unplayed: Vec<Unplayed>,
    pub reference: Reference,
    /// The sockets the leg's party holds beside its own.
    pub sockets: Vec<LegSocket>,
    /// Whether what the system sends the leg must never leap under one SSRC.
    pub clean_numbering: bool,
    /// The network between the leg's party and the system.
    pub path: LegPath,
    /// Where the numbering of the leg's own socket starts; its player's draw
    /// where absent.
    pub opening: Option<Opening>,
    /// What its endpoint's numberings, its path's draws and its voice are the
    /// seed's own by. Where absent, the draws and the voice are those of every
    /// run, the numberings its address's.
    pub seed: Option<u64>,
    /// Its party's SRTP; RTP where absent.
    pub srtp: Option<LegSrtp>,
}

impl LegPlan {
    /// How long its stream `index` lasts, in ms, played or not.
    pub fn lasts_ms(&self, index: usize) -> Option<u64> {
        let played = self.plays.iter().find(|p| p.index == index).map(Played::lasts_ms);
        played.or_else(|| self.unplayed.iter().find(|u| u.index == index).map(|u| u.lasts_ms))
    }

    /// The codec the leg's endpoint plays: its first played stream's, PCMU
    /// for an endpoint that only listens.
    pub fn codec(&self) -> Codec {
        self.plays.first().map_or(Codec::Pcmu, |played| played.codec)
    }

    /// The packet time the leg's endpoint plays at: its first played
    /// stream's.
    pub fn ptime_ms(&self) -> u16 {
        self.plays.first().map_or(DEFAULT_PTIME_MS, |played| played.ptime_ms)
    }
}

/// Each leg of `document`, in its order, with what its endpoint plays: an
/// endpoint on every leg, so whatever the system sends a leg is heard,
/// whether or not the capture shows its actor sending.
pub fn legs(document: &PivotV3) -> Vec<LegPlan> {
    let streams = document.media.as_ref().map(|m| m.streams.as_slice()).unwrap_or_default();
    let mut by_leg: BTreeMap<&str, LegPlan> =
        document.legs.iter().map(|leg| (leg.id.as_str(), empty(&leg.id))).collect();
    for stated in document.media.iter().flat_map(|m| &m.legs) {
        if let Some(plan) = by_leg.get_mut(stated.leg.as_str()) {
            plan.sockets = stated.sockets.clone();
            plan.clean_numbering = stated.clean_numbering;
        }
    }
    for (path, leg) in document.paths.iter().flat_map(|p| p.legs.iter().map(move |leg| (p, leg))) {
        if let Some(plan) = by_leg.get_mut(leg.as_str()) {
            plan.path = LegPath::of(path, leg);
        }
    }
    for (index, stream) in streams.iter().enumerate() {
        let Some(plan) = by_leg.get_mut(stream.leg.as_str()) else { continue };
        match stream.sender {
            Side::Sut => {
                plan.reference.streams = plan.reference.streams.saturating_add(1);
                plan.reference.packets = plan.reference.packets.saturating_add(stream.packets);
            }
            Side::Peer => match playable(stream) {
                Ok((codec, ptime_ms)) => {
                    plan.plays.push(Played { index, stream: stream.clone(), codec, ptime_ms })
                }
                Err(why) => {
                    let lasts_ms = lasts_ms(stream, ptime_ms(stream));
                    plan.unplayed.push(Unplayed { index, lasts_ms, why });
                }
            },
        }
    }
    document.legs.iter().filter_map(|leg| by_leg.remove(leg.id.as_str())).map(one_format).collect()
}

/// The plan of a leg whose endpoint plays nothing.
pub(super) fn empty(leg: &str) -> LegPlan {
    LegPlan {
        leg: leg.to_string(),
        plays: Vec::new(),
        unplayed: Vec::new(),
        reference: Reference::default(),
        sockets: Vec::new(),
        clean_numbering: false,
        path: LegPath::default(),
        opening: None,
        seed: None,
        srtp: None,
    }
}

/// The codec and packet time `stream` plays at, or why the player cannot
/// play it: it encodes G.711 and sends G.729's frame shape, one payload
/// type per stream, at a packet time holding whole frames.
fn playable(stream: &MediaStream) -> Result<(Codec, u16), String> {
    let [first, rest @ ..] = stream.payload_types.as_slice() else {
        return Err("it carried no payload type".into());
    };
    let Some(codec) = Codec::playing_payload_number(first.pt) else {
        return Err(format!(
            "payload type {} is neither G.711 nor G.729: the player encodes PCMU and PCMA, and \
             sends G.729 as opaque frames",
            first.pt
        ));
    };
    if let Some(other) = rest.iter().find(|p| p.pt != first.pt) {
        return Err(format!(
            "it changed payload type ({} then {}): the player plays one per stream",
            first.pt, other.pt
        ));
    }
    let ptime_ms = ptime_ms(stream);
    let samples = u64::from(ptime_ms).saturating_mul(u64::from(TICKS_PER_MS));
    if !samples.is_multiple_of(u64::try_from(codec.frame_samples()).unwrap_or(u64::MAX)) {
        return Err(format!(
            "a packet time of {ptime_ms} ms holds no whole frame of payload type {}",
            first.pt
        ));
    }
    Ok((codec, ptime_ms))
}

/// `plan` with each play its leg's endpoint cannot play beside its first
/// one moved to the unplayed: the endpoint plays one payload type at one
/// packet time.
fn one_format(mut plan: LegPlan) -> LegPlan {
    let Some(first) = plan.plays.first().map(|p| (p.codec, p.ptime_ms)) else { return plan };
    let (kept, apart): (Vec<Played>, Vec<Played>) =
        plan.plays.into_iter().partition(|p| (p.codec, p.ptime_ms) == first);
    plan.plays = kept;
    for played in apart {
        plan.unplayed.push(Unplayed {
            index: played.index,
            lasts_ms: played.lasts_ms(),
            why: format!(
                "the leg's endpoint plays its first stream's payload type {} at {} ms, and this \
                 one is payload type {} at {} ms",
                first.0.payload_number(),
                first.1,
                played.codec.payload_number(),
                played.ptime_ms
            ),
        });
    }
    plan.unplayed.sort_by_key(|u| u.index);
    plan
}

/// The packet time of `stream`: its timestamp step on the 8 kHz clock,
/// else its median interval, else [`DEFAULT_PTIME_MS`]; within what the
/// player takes.
fn ptime_ms(stream: &MediaStream) -> u16 {
    let by_step = stream
        .timestamp_step
        .filter(|step| step % TICKS_PER_MS == 0)
        .map(|step| step / TICKS_PER_MS);
    let by_interval =
        stream.interval_us_p50.and_then(|us| u32::try_from(us.saturating_add(500) / 1000).ok());
    by_step
        .or(by_interval)
        .and_then(|ms| u16::try_from(ms).ok())
        .filter(|ms| (1..=media_harness::player::MAX_PTIME_MS).contains(ms))
        .unwrap_or(DEFAULT_PTIME_MS)
}

#[cfg(test)]
#[path = "plan_tests.rs"]
mod tests;
