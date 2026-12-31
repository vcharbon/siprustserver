//! The session descriptions exchanged on one leg, as far as the stack keeps
//! them. Per dialog ([`DialogSdpSession`]): whose session the dialog carries,
//! what the stack last stated in it, and enough for a description from
//! another author to continue that session (RFC 3264 §8) and for the peer's
//! own descriptions to go back in that author's stream order. Per leg
//! ([`LegSdpFacts`]): what the leg's peer described and opened, whichever of
//! the leg's dialogs it rode.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use super::leg::Leg;

/// The session state of one dialog of a leg: the leg's own dialog (the one
/// its opening INVITE created, then the confirmed one), or an early dialog
/// keeping its own until one confirms. Empty until the first description
/// crosses the dialog. What a peer sizes in it is shared by its copies: any
/// number of early dialogs hold the opening state once.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DialogSdpSession {
    /// The `o=` value of the last description this stack sent on the leg.
    pub sent_origin: Option<Arc<str>>,
    /// The `m=` values of that description, in order; those the dialog carried
    /// before it where it is an offer the peer refused
    /// ([`offer_refused`](Self::offer_refused)), as for
    /// [`sent_slots`](Self::sent_slots) and its author.
    pub sent_media: Arc<[String]>,
    /// A digest (64-bit FNV-1a) of that description apart from its `o=`
    /// line, as composed before its form: a later one with the same digest
    /// repeats it (RFC 3264 §8 keeps a repeat at its version), and one under
    /// the same version with another digest breaks the session's sequence.
    #[serde(default)]
    pub sent_digest: Option<u64>,
    /// That description left re-serialized in canonical form rather than as
    /// composed: a later one keeping its version leaves in the same form, so
    /// the peer receives the same bytes at that version (RFC 3264 §8).
    #[serde(default)]
    pub sent_canonical: bool,
    /// That description as it left, and whose it is.
    #[serde(default)]
    pub sent_description: Option<Arc<SentDescription>>,
    /// The description the peer holds: the far side of the last offer/answer
    /// exchange completed on the dialog, as the peer received it, an answer
    /// this stack sent or an offer of its that the peer answered (RFC 3264
    /// §8). An offer the peer refused, or one still open, moves nothing. A
    /// later response to an INVITE whose offer a reliable provisional already
    /// answered on the dialog repeats it (RFC 3261 §13.2.1).
    #[serde(default)]
    pub held_description: Option<Arc<SentDescription>>,
    /// Where that description restated another author's: for each of its
    /// m-lines, the position of the author's stream it carries (`None` for a
    /// slot kept rejected). Empty when it left as its author wrote it.
    pub sent_slots: Arc<[Option<u32>]>,
    /// The leg whose peer wrote the description `sent_slots` restated: only a
    /// description going back to that leg is put in its stream order.
    pub sent_slots_author: Option<String>,
    /// For that restatement: the leg's
    /// [`exchanges_opened`](LegSdpFacts::exchanges_opened) at the time and
    /// the `o=` value of the description it was made from. Unless
    /// [`restated_in_place`](Self::restated_in_place), the same author's same
    /// version in no newer exchange of the peer is a repeat, restated at the
    /// same version; only a response by that author can repeat the recorded
    /// key.
    pub restated_from: Option<Arc<str>>,
    /// The leg whose peer's own session the dialog carries; `None` when it is
    /// a session this stack opened (or none yet).
    pub session_author: Option<String>,
    /// That session's sess-id, as its author states it.
    pub session_id: Option<Arc<str>>,
    /// This stack has stated a version of that session on its own account (a
    /// restatement): the author's own next description no longer continues
    /// the versions the peer holds and is restated too.
    pub restated: bool,
    /// Every restatement on the dialog since [`restated`](Self::restated) was
    /// set restated its session author's own description under that
    /// session's sess-id (a mended `o=` break, a version gap closed): the
    /// author's next ones keep each stream in its own slot, and each keeps the
    /// held version when, so restated, it repeats what the peer holds
    /// ([`sent_digest`](Self::sent_digest)), in whatever exchange.
    #[serde(default)]
    pub restated_in_place: bool,
    /// The `o=` value of the session author's last description that crossed
    /// the dialog, as the author wrote it.
    #[serde(default)]
    pub author_origin: Option<Arc<str>>,
    /// Where the stack owns the origin on the leg: what the last description
    /// it sent on the dialog stated under it ([`OwnedSent`]). `None` until
    /// one leaves, and on a leg under the author's origin. The record's last
    /// field, left out while `None`: a call under the author's origin writes
    /// the record it writes without the policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owned: Option<OwnedSent>,
}

/// What the stack keeps of a leg's session descriptions across its dialogs:
/// one value for the leg, whichever dialog a description rode. Empty until
/// the leg's peer describes or opens something.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegSdpFacts {
    /// Offer/answer exchanges the leg's peer opened, counted on receipt: each
    /// INVITE, offerless included, not meeting glare, and each UPDATE with a
    /// description meeting no UPDATE of that peer awaiting its final and no
    /// open INVITE offer (`b2bua_sdk::open_offer`). An
    /// increment means only that the next restatement on the leg is a new
    /// version, unless
    /// [`restated_in_place`](DialogSdpSession::restated_in_place); it does
    /// not mean an offer arrived or was accepted.
    pub exchanges_opened: u32,
    /// The last description this leg's peer wrote that left on another leg:
    /// the description an answer to the peer's offer is laid on (RFC 3264 §6).
    /// `None` where the peer's last one could not be read.
    #[serde(default)]
    pub peer_described: Option<Box<PeerDescribed>>,
    /// The versions this leg's peer last stated to the stack, one entry per
    /// session (each fork behind the leg states its own), the session stated
    /// last at the end: noted on receipt, whether the description went on to
    /// another leg or its message was answered or refused by the stack.
    #[serde(default)]
    pub stated_versions: Vec<StatedVersions>,
    /// This stack has restated a description on this leg at least once, in
    /// any of its dialogs, other than its session author's own in place
    /// ([`restated_in_place`](DialogSdpSession::restated_in_place)). Never
    /// cleared: a call with any such leg has had a restatement.
    pub has_restated: bool,
}

/// The two highest versions a peer stated of one session, whatever order they
/// came in: the one about to leave toward a far party, and the one stated
/// before it, which that party never received where it holds a lower one (RFC
/// 3264 §8). The same version stated again, a retransmission or a re-sent
/// provisional, is no other version.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatedVersions {
    /// The `o=` value of the highest, naming the session.
    pub last: String,
    /// The version below it, `None` where the peer stated one alone.
    pub before: Option<u64>,
}

/// The streams of a description this stack sent on a dialog
/// ([`DialogSdpSession::sent_media`], [`DialogSdpSession::sent_slots`],
/// [`DialogSdpSession::sent_slots_author`]).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamLayout {
    /// Its `m=` values, in order.
    pub media: Arc<[String]>,
    /// Where it restated another author's: the author's stream each carries.
    pub slots: Arc<[Option<u32>]>,
    /// The leg whose peer wrote the description `slots` restated.
    pub slots_author: Option<String>,
}

/// What the last description the stack sent on a dialog under the origin it
/// owns there stated.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnedSent {
    /// Its `o=` value, under the identity the stack owns on the dialog.
    pub origin: String,
    /// A digest (64-bit FNV-1a) of it apart from its `o=` line, as it left: a
    /// later description with the same digest keeps its version (RFC 3264
    /// §8).
    pub digest: u64,
}

/// A description this stack sent on a dialog, as it left.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentDescription {
    /// The description, byte for byte.
    #[serde(with = "serde_bytes")]
    pub bytes: Vec<u8>,
    /// The leg whose peer wrote it; `None` for one this stack wrote.
    pub author: Option<String>,
    /// Where it is an offer inside the dialog: the streams the dialog carried
    /// as it left, which it carries again once the peer refuses the offer or
    /// lets its request time out (RFC 3264 §8). `None` for an answer, and once
    /// the peer answered the offer. The record's last field, left out while
    /// `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub displaced: Option<Box<StreamLayout>>,
}

/// A description a leg's peer wrote, and where its streams went as it left
/// on another leg.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerDescribed {
    /// Its `o=` value, as the peer wrote it.
    pub origin: String,
    /// Its `m=` values, as the peer wrote them, in order.
    pub media: Vec<String>,
    /// For each of them, its position in the description as it left, put in
    /// the stream order of the author it went back to.
    pub order: Vec<Option<u32>>,
}

impl Leg {
    /// Whether this stack has sent a session description on the leg's own
    /// dialog ([`Leg::sdp_session`]): that dialog carries a session the
    /// stack stated, which the stack's next description there continues
    /// (RFC 3264 §8).
    pub fn has_stated_session(&self) -> bool {
        self.sdp_session.sent_origin.is_some()
    }
}

impl DialogSdpSession {
    /// The streams of the last description this stack sent on the dialog.
    pub fn layout(&self) -> StreamLayout {
        StreamLayout {
            media: self.sent_media.clone(),
            slots: self.sent_slots.clone(),
            slots_author: self.sent_slots_author.clone(),
        }
    }

    /// The streams the offer this stack last sent on the dialog displaced, no
    /// longer kept: its exchange is over.
    pub fn take_displaced(&mut self) -> Option<Box<StreamLayout>> {
        let sent = self.sent_description.as_mut().filter(|sent| sent.displaced.is_some())?;
        Arc::make_mut(sent).displaced.take()
    }

    /// The dialog carries again the streams the offer this stack last sent
    /// there displaced ([`SentDescription::displaced`]), the peer having
    /// refused it or let its request time out. The version and the description that offer stated stay the
    /// last sent: a later description goes past them (RFC 3264 §8). One offer
    /// of this stack's is open on a dialog at a time (RFC 3264 §4), so the last
    /// sent is the refused one.
    pub fn offer_refused(&mut self) {
        if let Some(before) = self.take_displaced() {
            self.sent_media = before.media;
            self.sent_slots = before.slots;
            self.sent_slots_author = before.slots_author;
        }
    }

    /// The `o=` value the session author's own sequence on the dialog last
    /// reached: its own where every restatement there kept to its own
    /// description, the one the stack last sent otherwise.
    pub fn authors_last_origin(&self) -> Option<&str> {
        if self.restated && self.restated_in_place {
            self.author_origin.as_deref().or(self.sent_origin.as_deref())
        } else {
            self.sent_origin.as_deref()
        }
    }
}
