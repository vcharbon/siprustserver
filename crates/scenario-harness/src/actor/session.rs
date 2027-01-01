//! The session descriptions a party sends, one session per dialog (RFC 3261
//! §12, RFC 3264 §8).
//!
//! Each description continues the party's previous one on that dialog, the
//! offer of the INVITE that created it where the dialog has none yet: the same
//! `o=` identity, the `sess-version` one up where anything else changed. A
//! description identical to the previous one keeps its version, unless the
//! party's own description states a later one. An answer is computed from the
//! offer it answers ([`answer::answer`]); an offer is the party's own
//! description, fitted to the streams of its previous one on that dialog
//! ([`streams::fit`]). A party drawn to break its `o=` continuity does so once
//! ([`OriginBreak`]).

mod address;
pub(crate) mod answer;
mod codecs;
pub(crate) mod origin;
mod streams;

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;

pub use codecs::{CodecChange, Codecs};
pub use origin::OriginBreak;
use origin::{continued_version, restamped, split_origin};

use crate::describes::{Describer, Turn};
use crate::ServerTxn;

/// A dialog, by the tags of its two ends in either order.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct DialogKey(String, String);

impl DialogKey {
    /// The dialog whose ends carry the tags `a` and `b`.
    pub(super) fn of(a: &str, b: &str) -> Self {
        if a <= b {
            Self(a.to_string(), b.to_string())
        } else {
            Self(b.to_string(), a.to_string())
        }
    }

    /// The dialog a request or response belongs to: its From and To tags.
    pub(super) fn of_message(from: Option<&str>, to: Option<&str>) -> Self {
        Self::of(from.unwrap_or_default(), to.unwrap_or_default())
    }

    /// The dialog `uas`'s response under `tag` forms or continues, its own
    /// tag where `tag` is `None`.
    pub(super) fn of_uas(uas: &mut ServerTxn, tag: Option<&str>) -> Self {
        let own = match tag {
            Some(tag) => tag.to_string(),
            None => uas.response_tag(),
        };
        Self::of(uas.request().from().tag().unwrap_or_default(), &own)
    }
}

/// Where a party holds its session (RFC 3264 §8.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Stance {
    /// Each stream as the party's own description states it.
    #[default]
    Active,
    /// On hold: a stream it sends and receives becomes send-only, one it
    /// only receives inactive.
    SendOnly,
    /// On hold, every stream inactive.
    Inactive,
}

/// A party's video stream: whether it offers one, and whether it accepts one
/// offered to it (RFC 3264 §6, §8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Video {
    /// Its descriptions carry a video stream: its initial offer, and every
    /// offer it makes, which adds the stream where the dialog has none.
    pub offers: bool,
    /// It answers an offered video stream with its own.
    pub accepts: bool,
}

/// The request a party re-offers its session in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reoffer {
    /// A re-INVITE carrying the offer (RFC 3261 §14.1).
    Reinvite,
    /// An UPDATE carrying the offer (RFC 3311 §5.1).
    Update,
}

/// What a party changes in its session before it re-offers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionChange {
    /// Every description from here states `Stance` (RFC 3264 §8.4).
    Hold(Stance),
    /// The party adds its video stream (`add`) or takes it down (RFC 3264
    /// §8.1, §8.2).
    Stream { add: bool },
    /// The party changes its audio codecs (RFC 3264 §8.3.2).
    Codecs(CodecChange),
    /// The party takes its media at this address from here, on hold no more
    /// (RFC 3264 §8.3.1).
    Move(SocketAddr),
}

impl SessionChange {
    /// The change's name, the re-offer goal's label.
    pub fn label(self) -> &'static str {
        match self {
            SessionChange::Hold(_) => "hold",
            SessionChange::Stream { .. } => "stream",
            SessionChange::Codecs(_) => "codecs",
            SessionChange::Move(_) => "move",
        }
    }
}

/// One description a party sent: its `sess-version`, the text other than its
/// `o=` line, the offer it answers where it is an answer, and the identity
/// field its `o=` line moved by a break.
#[derive(Debug, Clone)]
struct Sent {
    version: u64,
    rest: String,
    answers: Option<Vec<u8>>,
    moved: Option<OriginBreak>,
}

/// The descriptions one party sent: its initial INVITE's offer, and the last
/// one on each dialog.
#[derive(Debug, Default)]
pub(super) struct Sessions {
    invite: Option<Sent>,
    dialogs: HashMap<DialogKey, Sent>,
    /// The offers the party answered, by dialog.
    answered: HashSet<(DialogKey, Vec<u8>)>,
    stance: Stance,
    video: Video,
    /// The party took its video stream down: it offers it disabled and
    /// answers an offered one disabled.
    video_removed: bool,
    /// The audio codecs it started the call with, and the ones it states now.
    initial_codecs: Codecs,
    codecs: Codecs,
    /// The break the party has yet to make.
    origin_break: Option<OriginBreak>,
    /// Where it takes its media, `None` where its own description says.
    address: Option<SocketAddr>,
    /// What writes its media's profile and keys.
    describer: Describer,
}

impl Sessions {
    /// A party whose video stream starts as `video` and its audio codecs as
    /// `codecs`.
    pub(super) fn new(video: Video, codecs: Codecs) -> Self {
        Self { video, initial_codecs: codecs, codecs, ..Self::default() }
    }

    /// The same party, to make `origin_break` on the first description it
    /// can be made on.
    pub(super) fn breaking(self, origin_break: Option<OriginBreak>) -> Self {
        Self { origin_break, ..self }
    }

    /// The same party taking its media at `address`, where it names one.
    pub(super) fn at(self, address: Option<SocketAddr>) -> Self {
        Self { address, ..self }
    }

    /// The same party, its descriptions carrying the profile and the keys
    /// `describer` writes.
    pub(super) fn described_by(self, describer: Describer) -> Self {
        Self { describer, ..self }
    }

    /// The party's own description `own` at its address, under its codecs.
    fn own(&self, own: &str) -> String {
        match self.address {
            Some(at) => codecs::applied(&address::applied(own, at), self.codecs),
            None => codecs::applied(own, self.codecs),
        }
    }

    /// The party's INVITE offering `own`, before any dialog exists.
    pub(super) fn invite(&mut self, own: &str) -> String {
        let own = self.with_video(&self.own(own), self.video.offers);
        let own = self.describer.keyed(own, Turn::Offer);
        let (version, rest) = split_origin(&own);
        let version = version.unwrap_or(0);
        self.invite = Some(Sent { version, rest, answers: None, moved: None });
        own
    }

    /// The party changes its session by `change` from here.
    pub(super) fn change(&mut self, change: SessionChange) {
        match change {
            SessionChange::Hold(stance) => self.stance = stance,
            SessionChange::Stream { add } => {
                self.video.offers = add;
                self.video_removed = !add;
            }
            SessionChange::Codecs(change) => {
                self.codecs = self.codecs.changed(change, self.initial_codecs);
            }
            SessionChange::Move(address) => {
                self.address = Some(address);
                self.stance = Stance::Active;
            }
        }
    }

    /// The party's own description `own`, sent as an offer on `dialog` in a
    /// response or an ACK or PRACK.
    pub(super) fn offer(&mut self, dialog: DialogKey, own: &str) -> String {
        self.offered(dialog, own, false)
    }

    /// The party's own description `own`, sent as an offer on `dialog` in a
    /// request of its own: a new exchange, where a drawn break may be made.
    pub(super) fn reoffer(&mut self, dialog: DialogKey, own: &str) -> String {
        self.offered(dialog, own, true)
    }

    /// `own` as the party's offer on `dialog`, breakable where `fresh`.
    fn offered(&mut self, dialog: DialogKey, own: &str, fresh: bool) -> String {
        let previous = self.dialogs.get(&dialog).or(self.invite.as_ref());
        let layout = previous.map(|p| streams::slots(&p.rest)).unwrap_or_default();
        let own = &self.own(own);
        let own = match layout.is_empty() {
            true => self.with_video(own, self.video.offers),
            false => {
                let own = self.with_video(own, self.wants_video());
                streams::fit(&own, &layout, |m, live| self.keeps(m, live))
            }
        };
        let own = self.stated(&own);
        self.stamp(dialog, own, None, fresh)
    }

    /// The party's answer on `dialog` to `offer`, out of its own description
    /// `own`; `own` itself where the offer does not read as a description.
    /// Its first answer to `offer` there may carry a drawn break; a repeat
    /// never does.
    pub(super) fn answer(&mut self, dialog: DialogKey, own: &str, offer: &[u8]) -> String {
        let own = &self.own(own);
        let own = self.stated(&self.with_video(own, self.wants_video()));
        let text = answer::answer(&own, offer).unwrap_or(own);
        let fresh = self.answered.insert((dialog.clone(), offer.to_vec()));
        self.stamp(dialog, text, Some(offer.to_vec()), fresh)
    }

    /// Whether the party answered `offer` on `dialog` and a later exchange
    /// there changed the session since: that answer can be neither repeated
    /// nor replaced (RFC 3261 §13.2.1, RFC 3264 §8).
    pub(super) fn superseded(&self, dialog: &DialogKey, offer: &[u8]) -> bool {
        self.answered.contains(&(dialog.clone(), offer.to_vec()))
            && self.dialogs.get(dialog).is_some_and(|l| l.answers.as_deref() != Some(offer))
    }

    /// Whether the party has a video section to offer or answer with: it
    /// offers video, or accepts it and did not take it down.
    fn wants_video(&self) -> bool {
        self.video.offers || (self.video.accepts && !self.video_removed)
    }

    /// `own` with the party's video section below its own where `wants` and
    /// it has none, under the profile of its media.
    fn with_video(&self, own: &str, wants: bool) -> String {
        match wants && !streams::slots(own).iter().any(|s| s.media == "video") {
            true => self.describer.profiled(format!("{own}{}", video_section(own))),
            false => self.describer.profiled(own.to_string()),
        }
    }

    /// Whether the party's offer keeps its `media` stream enabled in a slot
    /// that was `live`: video while it offers it, or accepted it there and
    /// still accepts it; any other stream where it was enabled.
    fn keeps(&self, media: &str, live: bool) -> bool {
        match media {
            "video" if self.video_removed => false,
            "video" => self.video.offers || (live && self.video.accepts),
            _ => live,
        }
    }

    /// `own` under the party's stance.
    fn stated(&self, own: &str) -> String {
        use sip_message::sdp_doc::SdpDirection::{Inactive, RecvOnly, SendOnly, SendRecv};
        match self.stance {
            Stance::Active => own.to_string(),
            Stance::SendOnly => answer::restated(own, |d| match d {
                SendRecv | SendOnly => SendOnly,
                RecvOnly | Inactive => Inactive,
            }),
            Stance::Inactive => answer::restated(own, |_| Inactive),
        }
    }

    /// `text` under the `sess-version` that continues `dialog`'s previous
    /// description, recorded as its latest, answering `answers` where it is an
    /// answer. Where `fresh` and the party has a break yet to make that this
    /// description can carry, it carries it instead, and the break is spent.
    fn stamp(
        &mut self,
        dialog: DialogKey,
        text: String,
        answers: Option<Vec<u8>>,
        fresh: bool,
    ) -> String {
        let turn = answers.as_deref().map_or(Turn::Offer, Turn::Answer);
        let text = self.describer.keyed(text, turn);
        let (stated, rest) = split_origin(&text);
        let Some(stated) = stated else { return text };
        let previous = self.dialogs.get(&dialog).or(self.invite.as_ref());
        let mut moved = previous.and_then(|p| p.moved);
        let mut version =
            continued_version(previous.map(|p| (p.version, p.rest.as_str())), stated, &rest);
        let broken = match (self.origin_break, previous) {
            (Some(b), Some(p)) if fresh => b.version(p.version, p.rest != rest).map(|v| (b, v)),
            _ => None,
        };
        if let Some((b, v)) = broken {
            version = v;
            moved = if b.moves() { Some(b) } else { moved };
            self.origin_break = None;
        }
        let text = match version == stated && moved.is_none() {
            true => text,
            false => restamped(&text, version, moved),
        };
        self.dialogs.insert(dialog, Sent { version, rest, answers, moved });
        text
    }
}

/// The party's video section: H.261 and H.263 (RFC 3551 §6), ten ports above
/// its first stream's.
fn video_section(own: &str) -> String {
    let base = streams::slots(own).first().map_or(0, streams::Slot::port);
    let port = if base == 0 { 0 } else { base + 10 };
    format!("m=video {port} RTP/AVP 31 34\r\na=rtpmap:31 H261/90000\r\na=rtpmap:34 H263/90000\r\n")
}

#[cfg(test)]
mod tests;
