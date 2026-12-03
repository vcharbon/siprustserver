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

/// An origin the stack owns. Every description the stack sends on a dialog
/// states one identity, fixed when the first one leaves there: the
/// [`username`](Self::username), a sess-id the stack derives, `IN`, and the
/// address [`address`](Self::address) names. The first version is the CSeq
/// number of the caller's INVITE; the version rises by one when a
/// description differs, apart from its `o=` line, from the last one sent on
/// the dialog, and stays on an unchanged one (RFC 3264 §8). The sess-id of a
/// dialled leg derives from the leg's Call-ID, as the Call-ID derives from the
/// caller's (ADR-0059), so the dialogs of one leg share it and a retry after a
/// challenge (RFC 3261 §8.1.3.5: the same Call-ID, the CSeq one higher)
/// continues it at the next version; the sess-id of the caller's dialog
/// derives from her Call-ID and this stack's tag on it. The stack writes no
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
