//! The rewrite point of the messages a call sends (ADR-0075): a pure function
//! an embedder gives the node's configuration, handed each message the call
//! sends as it is about to leave, with what the call holds, and answering
//! the header edits it makes and the notes it counts. The engine applies the
//! edits all or nothing under its own checks; the function writes nothing
//! else and reads nothing but its input.

use call::message_kind::{Face, SentMessage};
use call::{Call, Leg};
use sip_message::header::Uri;
use sip_message::{Method, SipHeader, SipRequest, SipResponse};

use crate::config::B2buaConfig;

/// Whose message an outbound emission carries, as the message ring records
/// it. A retained datagram's repeat carries the value of the message it
/// repeats and is never recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provenance {
    /// A peer leg's message forwarded (the RFC 3261 §16 half of a B2BUA), or
    /// sent in reaction to one — a masked or promoted provisional, a failure
    /// restated from the callee's final.
    Relayed,
    /// This stack's own: a UAS/UAC-authored final, an ACK or PRACK it owes, a
    /// teardown, a decision's reject.
    Authored,
    /// A liveness probe this stack originates — the in-dialog OPTIONS
    /// keepalive. Its own, and not dialog history: the ring records neither
    /// it nor its answer.
    Probe,
}

/// The start line of a message about to leave.
#[derive(Debug, Clone, Copy)]
pub enum Start<'a> {
    Request { method: &'a Method, request_uri: &'a Uri },
    Response { status: u16, reason: &'a str },
}

/// What a message about to leave takes of an edit, beyond the stack's write
/// checks on each line: a function that keeps to it makes no edit the engine
/// discards for these reasons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Restating {
    /// The message takes an edit of `Reason`: false on a final this stack
    /// authors for the caller's initial INVITE that is a 5xx or already
    /// carries a `Reason` (RFC 3326, ADR-0022 X3).
    pub reason_taken: bool,
    /// The head lines the message may still gain under the bound its next
    /// hop reads it under at first ingress, the start line counted; `None`
    /// where no such bound holds (a message inside a dialog, a request sent
    /// through the outbound proxy).
    pub lines_left: Option<usize>,
}

/// A message the call sends, as it is about to leave, and what the rewrite
/// point is given with it.
#[derive(Debug, Clone, Copy)]
pub struct Outbound<'a> {
    /// The call's record as the turn leaves it.
    pub call: &'a Call,
    /// The configuration the call's turn reads: the one of the generation
    /// it pinned, as this node keeps it, else the node's own.
    pub config: &'a B2buaConfig,
    /// The leg the message goes to.
    pub leg: &'a Leg,
    /// The face of that leg: the originator's, or an originated one's.
    pub face: Face,
    /// What kind of message it is.
    pub sent: SentMessage<'a>,
    pub provenance: Provenance,
    /// The leg whose message this one carries forward; `None` for a message
    /// this stack sends on its own account.
    pub from_leg: Option<&'a str>,
    pub start: Start<'a>,
    /// The message's header lines, in wire order.
    pub lines: &'a [SipHeader],
    pub restating: Restating,
    /// The message as the stack built it, whose `start` and `lines` these
    /// are: what the engine applies the edits to.
    pub built: Built<'a>,
    /// Where it is sent: the host and the port of its next hop.
    pub destination: &'a (String, u16),
}

/// A message as the stack built it, before its edits.
#[derive(Debug, Clone, Copy)]
pub enum Built<'a> {
    Request(&'a SipRequest),
    Response(&'a SipResponse),
}

/// One header's lines as the message leaves with them; no line removes the
/// header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edit {
    pub name: String,
    pub lines: Vec<String>,
}

impl Edit {
    /// The header `name` with `lines` in place of the ones it carries.
    pub fn set(name: impl Into<String>, lines: Vec<String>) -> Self {
        Self { name: name.into(), lines }
    }

    /// The header `name` removed.
    pub fn remove(name: impl Into<String>) -> Self {
        Self { name: name.into(), lines: Vec::new() }
    }
}

/// What the rewrite point answers for one message: its edits, applied in
/// order, a later edit of a name standing over an earlier one, and the
/// closed notes the embedder counts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rewrite {
    pub edits: Vec<Edit>,
    pub notes: Vec<&'static str>,
}

/// The rewrite point: a function of its input alone.
pub type OutboundRewrite = fn(&Outbound<'_>) -> Rewrite;

/// A note the rewrite point counts, on the face of the leg its message went
/// to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Noted {
    pub face: Face,
    pub note: &'static str,
}

/// The note the engine adds where it discards a message's edits: one of
/// them fails a check the stack holds the message to, and the message leaves
/// as it was built.
pub const DISCARDED: &str = "rewrite_discarded";

/// The note the engine adds where the function panics on a message: the
/// message leaves as it was built and the call goes on.
pub const PANICKED: &str = "rewrite_panicked";
