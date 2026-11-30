//! What ended a dialog at a UA, and which side sent it: a BYE's transaction
//! (RFC 3261 §15) or a non-2xx final to the initial INVITE (§12.1.2). Where
//! the sender of a request learned of the end is a loss fact, answered by
//! the lane's provider ([`super::LaneLosses::end_known_at`]).

/// The message that ended a dialog at a UA, and which side sent it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DialogEnd {
    pub ending: Ending,
    /// The peer, the sender of the request judged, sent it; else the UA did.
    pub by_peer: bool,
}

/// What ended a dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// The transaction of the BYE numbered `cseq` (RFC 3261 §15).
    Bye { cseq: u32 },
    /// The non-2xx final `status` to the initial INVITE numbered
    /// `invite_cseq`, which ends every early dialog of that INVITE (§12.1.2).
    Final { invite_cseq: u32, status: u16 },
}
