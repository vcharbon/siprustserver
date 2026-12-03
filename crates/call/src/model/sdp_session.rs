//! The session descriptions exchanged on one leg's dialog, as far as the
//! stack keeps them ([`LegSdpSession`]): whose session the dialog carries,
//! what the stack last stated in it, and enough for a description from
//! another author to continue that session (RFC 3264 §8) and for the peer's
//! own descriptions to go back in that author's stream order.

use serde::{Deserialize, Serialize};

/// A leg's session state. Empty until the first description crosses the leg.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegSdpSession {
    /// The `o=` value of the last description this stack sent on the leg.
    pub sent_origin: Option<String>,
    /// The `m=` values of that description, in order.
    pub sent_media: Vec<String>,
    /// A digest (64-bit FNV-1a) of that description apart from its `o=`
    /// line, as composed before its form: a later one with the same digest
    /// repeats it (RFC 3264 §8 keeps a repeat at its version).
    #[serde(default)]
    pub sent_digest: Option<u64>,
    /// That description left re-serialized in canonical form rather than as
    /// composed: a later one keeping its version leaves in the same form, so
    /// the peer receives the same bytes at that version (RFC 3264 §8).
    #[serde(default)]
    pub sent_canonical: bool,
    /// The `o=` value of the last offer this leg's peer made that the stack
    /// answered itself — refused (a glare 491 or 500) or answered locally —
    /// so no other leg received it: a version the peer spent that the far
    /// parties never saw.
    #[serde(default)]
    pub absorbed_origin: Option<String>,
    /// Where that description restated another author's: for each of its
    /// m-lines, the position of the author's stream it carries (`None` for a
    /// slot kept rejected). Empty when it left as its author wrote it.
    pub sent_slots: Vec<Option<u32>>,
    /// The leg whose peer wrote the description `sent_slots` restated: only a
    /// description going back to that leg is put in its stream order.
    pub sent_slots_author: Option<String>,
    /// For that restatement: [`exchanges_opened`](Self::exchanges_opened) at
    /// the time and the `o=` value of the description it was made from. The
    /// same author's same version in no newer exchange of the peer is a
    /// repeat, restated at the same version; only a response by that author
    /// can repeat the recorded key.
    pub restated_from: Option<String>,
    /// Offer/answer exchanges the leg's peer opened, counted on receipt: each
    /// INVITE, offerless included, not meeting glare, and each UPDATE with a
    /// description meeting no UPDATE of that peer awaiting its final and no
    /// open INVITE offer (`b2bua_sdk::open_offer`). An
    /// increment means only that the next restatement on the leg is a new
    /// version; it does not mean an offer arrived or was accepted.
    pub exchanges_opened: u32,
    /// The leg whose peer's own session the dialog carries; `None` when it is
    /// a session this stack opened (or none yet).
    pub session_author: Option<String>,
    /// That session's sess-id, as its author states it.
    pub session_id: Option<String>,
    /// This stack has stated a version of that session on its own account (a
    /// restatement): the author's own next description no longer continues
    /// the versions the peer holds and is restated too.
    pub restated: bool,
    /// This stack has restated a description on this leg at least once.
    /// Never cleared: a call with any such leg has had a restatement.
    pub has_restated: bool,
    /// Where the stack owns the origin on the leg: what the last description
    /// it sent on the dialog stated under it ([`OwnedSent`]). `None` until
    /// one leaves, and on a leg under the author's origin. The record's last
    /// field, left out while `None`: a call under the author's origin writes
    /// the record it writes without the policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owned: Option<OwnedSent>,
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
