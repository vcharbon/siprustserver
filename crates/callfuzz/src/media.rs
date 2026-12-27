//! Where a call's offer rides and how its bodies are framed.
//!
//! The caller's INVITE makes the offer, or makes none (RFC 3261 §13.2.1), bare
//! or carrying a body that is no session description; the callee then offers
//! in its first reliable provisional or its 2xx, and the caller answers in the
//! PRACK or the ACK (RFC 3262 §5, RFC 3261 §13.2.2.4). Each party frames every
//! description it sends bare or in a multipart body (RFC 5621), its other
//! parts optional to handle.

use scenario_harness::actor::framing::{Extra, Framing, NoOffer};
use scenario_harness::actor::{originating_role, ActorCall, ActorSpec, Codecs, OriginBreak, Video};
use scenario_harness::quirk_set::Quirk as _;
use scenario_harness::ugly_framing::{Quirk, Quirks};

use crate::{FuzzConfig, Rng};

/// Where the caller's INVITE puts the offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfferMode {
    /// The INVITE carries it.
    InInvite,
    /// The INVITE carries no body.
    Delayed,
    /// The INVITE carries a body that is no description.
    DelayedWithBody(NoOffer),
}

fn extra(rng: &mut Rng) -> Extra {
    *rng.pick(&Extra::ALL)
}

/// One drawn offer mode: the INVITE's offer three times in ten, no body on
/// it half the time, a body that is no description on the rest.
pub fn offer_mode(rng: &mut Rng) -> OfferMode {
    match rng.below(10) {
        0..=2 => OfferMode::InInvite,
        3..=7 => OfferMode::Delayed,
        _ if rng.chance(50) => OfferMode::DelayedWithBody(NoOffer::Bare(extra(rng))),
        _ => OfferMode::DelayedWithBody(NoOffer::Mixed(extra(rng), extra(rng))),
    }
}

/// One drawn framing: bare four times in ten, else a multipart variant; with
/// `ugly`, two in ten of the multipart ones are framed by hand under a drawn
/// set of quirks.
pub fn framing(rng: &mut Rng, ugly: bool) -> Framing {
    if ugly && rng.chance(12) {
        let quirks = Quirks::from_bits(rng.below(1 << Quirk::ALL.len()) as u16);
        return Framing::Ugly { extra: extra(rng), quirks };
    }
    match rng.below(10) {
        0..=3 => Framing::Bare,
        4..=5 => Framing::Mixed { extra: extra(rng), sdp_first: rng.chance(50) },
        6..=7 => Framing::Alternative { extra: extra(rng) },
        _ => Framing::Nested { extra: extra(rng) },
    }
}

/// `actor`, with media, has a video stream it offers or accepts.
pub(crate) fn video(
    rng: &mut Rng,
    actor: &mut ActorSpec,
    config: &FuzzConfig,
    notes: &mut Vec<String>,
) {
    if actor.media.has_media() {
        let video = Video { offers: rng.chance(50), accepts: rng.chance(70) };
        let note = format!("video({}):{}", actor.role, video_label(video));
        if config.only.keeps(&note) {
            actor.media = actor.media.with_video(video);
            notes.push(note);
        }
    }
}

/// `actor`, with media, states PCMU, PCMA and telephone-event.
pub(crate) fn codecs(
    _: &mut Rng,
    actor: &mut ActorSpec,
    config: &FuzzConfig,
    notes: &mut Vec<String>,
) {
    let note = format!("codecs({}):wide", actor.role);
    if actor.media.has_media() && config.only.keeps(&note) {
        actor.media = actor.media.with_codecs(Codecs::Wide { te: 101 });
        notes.push(note);
    }
}

/// `actor`, with media, states no description in a 2xx where its reliable
/// provisional answered the offer.
pub(crate) fn bare_final(
    _: &mut Rng,
    actor: &mut ActorSpec,
    config: &FuzzConfig,
    notes: &mut Vec<String>,
) {
    let note = format!("bare-final({})", actor.role);
    if actor.media.has_media() && config.only.keeps(&note) {
        actor.media = actor.media.with_bare_final();
        notes.push(note);
    }
}

/// The caller's offer mode and each party's framing, each change named in
/// `notes`. Only a caller whose INVITE offers is given another offer mode.
pub(crate) fn offer(
    rng: &mut Rng,
    call: &mut ActorCall,
    config: &FuzzConfig,
    notes: &mut Vec<String>,
) {
    let caller = originating_role(&call.actors);
    for actor in &mut call.actors {
        if actor.role == caller && actor.media.makes_offer() {
            let drawn = offer_mode(rng);
            let mode = match config.only.keeps("offer:delayed") {
                true => drawn,
                false => OfferMode::InInvite,
            };
            match mode {
                OfferMode::InInvite => {}
                OfferMode::Delayed => actor.media = actor.media.delayed(None),
                OfferMode::DelayedWithBody(body) => actor.media = actor.media.delayed(Some(body)),
            }
            notes.push(format!("offer:{}", label(mode)));
        }
        let f = framing(rng, config.ugly_bodies);
        let note = format!("frame({}):{}", actor.role, f.label());
        if f != Framing::Bare && config.only.keeps(&note) {
            actor.media = actor.media.framed(f);
            notes.push(note);
        }
    }
}

/// One party of `call` with media, drawn, breaks its own `o=` continuity once
/// by a drawn [`OriginBreak`] (RFC 3264 §8), named in `notes`; its spec waives
/// its own finding alone ([`ActorSpec::waivers`]), and what the far party
/// receives stays judged.
///
/// [`ActorSpec::waivers`]: scenario_harness::actor::ActorSpec::waivers
pub(crate) fn origin_break(
    rng: &mut Rng,
    call: &mut ActorCall,
    _: &FuzzConfig,
    notes: &mut Vec<String>,
) {
    let parties = call.actors.iter().filter(|a| a.media.has_media()).count() as u64;
    if parties == 0 {
        return;
    }
    let pick = rng.below(parties) as usize;
    let origin_break = *rng.pick(&OriginBreak::ALL);
    let Some(actor) = call.actors.iter_mut().filter(|a| a.media.has_media()).nth(pick) else {
        return;
    };
    actor.media = actor.media.with_origin_break(origin_break);
    notes.push(format!("o-break({}):{}", actor.role, origin_break.label()));
}

fn video_label(video: Video) -> &'static str {
    match (video.offers, video.accepts) {
        (true, true) => "offers+accepts",
        (true, false) => "offers",
        (false, true) => "accepts",
        (false, false) => "refuses",
    }
}

fn label(mode: OfferMode) -> String {
    match mode {
        OfferMode::InInvite => "invite".to_string(),
        OfferMode::Delayed => "delayed".to_string(),
        OfferMode::DelayedWithBody(body) => format!("delayed-{}", body.label()),
    }
}
