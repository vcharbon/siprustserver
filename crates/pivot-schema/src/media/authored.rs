//! What an authored case states of its media and no capture does: where a
//! stream leaves from, which numbering it carries, what of it must be heard,
//! and the sockets and expectations of a leg.
//!
//! Limits: one codec a leg, so no case changes payload type in mid call; a
//! telephone event is cut where the stream after it goes on in its numbering;
//! judged by packets, two sockets saying one SSRC at once are not told apart.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// How an authored stream is played, and what of it its listener must hear.
/// Absent, or empty: from the leg's own socket, in place of what the leg
/// plays, under a numbering of its own, all of it heard.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StreamPlay {
    /// The socket of its leg it leaves from, by name; absent, the leg's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket: Option<String>,
    /// It plays beside what the leg's other sockets play, where it would
    /// replace it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub beside: bool,
    /// It goes on in the numbering of the leg's latest earlier stream of
    /// the same `ssrc`, its timestamp following the time since (RFC 3550
    /// §5.1), but for the leaps stated. Absent, a numbering of its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continues: Option<Continues>,
    /// The marker of its first packet; absent, the one its talkspurt asks
    /// (RFC 3551 §4.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marker: Option<bool>,
    /// What of it its listener must hear; absent, all of it, on any socket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect: Option<Expect>,
}

/// How far a stream's numbering leaps from where the time puts it, either
/// way, under the same SSRC.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Continues {
    /// What is added to the RTP timestamp the time since gives, in
    /// microseconds of media; absent, none.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub timestamp_leap_us: i64,
    /// What is added to the next sequence number, in packets; absent, none.
    #[serde(default, skip_serializing_if = "is_unmoved")]
    pub sequence_leap: i16,
}

fn is_zero(leap: &i64) -> bool {
    *leap == 0
}

fn is_unmoved(leap: &i16) -> bool {
    *leap == 0
}

/// The name [`Expect::on`] gives a leg's own socket, which no other takes.
pub const OWN_SOCKET: &str = "own";

/// What a stream's listener must hear of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Expect {
    /// How much of the stream must reach the listener.
    pub heard: Hears,
    /// The socket of its listener's leg it must arrive on, by name,
    /// [`OWN_SOCKET`] the leg's own; absent, any the leg's descriptions may
    /// state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on: Option<String>,
}

/// How much of a stream is to be heard, each side of it banded alike.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Hears {
    /// All of it.
    #[default]
    All,
    /// None of it: a stream the system must not pass on.
    Nothing,
    /// Shown, and never judged.
    Any,
}

/// What an authored case states of one leg's media.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LegMedia {
    /// The leg the entry is about; one entry a leg at most.
    pub leg: String,
    /// The sockets its party holds beside its own.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sockets: Vec<LegSocket>,
    /// What the system sends the leg never leaps under one SSRC: its
    /// timestamp follows the time and its sequence number counts the
    /// packets (RFC 3550 §5.1).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub clean_numbering: bool,
}

/// A further RTP socket of a leg's party, its RTCP on the port above, on the
/// address of the leg's own and another port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LegSocket {
    /// Unique on its leg, and not [`OWN_SOCKET`].
    pub name: String,
    /// It is no party of the call: no description states it, what it sends
    /// ignores what the leg negotiated, and it must be sent nothing.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stranger: bool,
}
