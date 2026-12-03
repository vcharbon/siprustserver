//! The origin (`o=`, RFC 4566 §5.2) of the session descriptions the stack
//! sends on a leg: the one its author wrote, or one the stack owns.

/// Whose origin a description the stack sends on a leg states.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum LegOrigin {
    /// The author's. A description leaves under the origin its author wrote,
    /// restated under the session the dialog carries where another author, or
    /// the same author under another identity, speaks on the dialog (RFC 3264
    /// §8). A plain relay of a compliant author stays byte-transparent. The
    /// stack's default.
    #[default]
    Authored,
    /// The stack's own, on every leg and every dialog of a leg
    /// ([`OwnedOrigin`]).
    Owned(OwnedOrigin),
}

/// An origin the stack owns. Every session description the stack sends on a
/// dialog states one identity, fixed when the first one leaves there: the
/// [`username`](Self::username), a sess-id the stack derives, `IN`, and the
/// address [`address`](Self::address) names. The first version is 1; the
/// version rises by one when a description differs, apart from its `o=` line,
/// from the last one sent on the dialog, and stays on an unchanged one (RFC
/// 3264 §8). This holds for a description the stack relays, one whose `o=`
/// line no reader accepts included, and for one it composes (the answer of
/// its own PRACK, the ACK of a straggling fork's 2xx). A description leaves
/// with one origin line: a second session-level `o=` line is removed. A body
/// outside the offer/answer exchange (a failure final's or an `OPTIONS`
/// answer's capabilities, RFC 3261 §21.4.26, §11.2) states the dialog's
/// current origin and moves no version. The sess-id derives from the leg's
/// Call-ID and the stack's own tag on the leg, so two dialog-creating INVITEs
/// on one Call-ID state two sessions: a retry after a challenge, which the
/// stack dials under a tag of its own (RFC 3261 §12), opens a session of its
/// own at any CSeq step. A limit: the early dialogs that forks of one dialled
/// leg create share the session of the leg's INVITE, and the ACK of a
/// straggling fork that the stack sent no description of its own continues
/// the version the answered dialog reached; each peer still sees one session
/// on its dialog. Another limit: a body whose first line is not `v=0` (a
/// byte-order mark before it included), whose lines end in CR alone, or whose
/// only `o=` line follows its first `m=` holds no origin line the stack
/// finds: its `o=` lines leave as written. Elsewhere the stack writes no
/// peer's identity, and what a peer describes travels back to that peer as
/// without the policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedOrigin {
    /// The `<username>`: one or more visible ASCII characters, no space
    /// (RFC 4566 §5.2). `-` by default.
    pub username: String,
    /// Where the `<unicast-address>` comes from.
    pub address: OriginAddress,
}

impl Default for OwnedOrigin {
    fn default() -> Self {
        Self { username: "-".to_string(), address: OriginAddress::default() }
    }
}

impl OwnedOrigin {
    /// Whether [`username`](Self::username) is a `<username>` RFC 4566 §5.2
    /// allows.
    pub fn states_a_username(&self) -> bool {
        !self.username.is_empty() && self.username.bytes().all(|b| b.is_ascii_graphic())
    }
}

/// Where the address of an owned origin comes from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OriginAddress {
    /// The relay's address on the side facing the leg where the call is
    /// anchored, the address the description's `c=` lines then state; the
    /// leg's signalling address otherwise.
    #[default]
    Media,
    /// The leg's signalling address: the host of this stack's Contact on the
    /// leg.
    Signalling,
}
