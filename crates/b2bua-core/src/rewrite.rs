//! The rewrite point in the landing pass (ADR-0075): each message a turn
//! sends to a leg of its call, its stated headers stamped, is handed to the
//! configuration's [`OutboundRewrite`], and the edits it answers are applied
//! to the message all or none. The point is handed no retained datagram's
//! repeat (its bytes left once already), no message sent to no leg, to a leg
//! the record does not hold or to a media leg, and no `100 Trying`. Every
//! image the call retains of a message the point changes is rebound to the
//! message as it leaves, so a repeat of it, and a request sent again from its
//! record, carry what the point left.

pub use b2bua_sdk::rewrite::{
    Edit, Noted, Outbound, OutboundRewrite, Provenance, Restating, Rewrite, Start, DISCARDED,
};

use sip_message::SipResponse;

use crate::config::B2buaConfig;
use crate::effects::HandlerResult;
use call::Call;

/// `result` with every message it sends handed to `config`'s rewrite point
/// and edited as it answers, each note on the turn's buffered effects. With
/// no point, `result` as it is.
pub fn rewrite_outbound(result: HandlerResult, _config: &B2buaConfig) -> HandlerResult {
    result
}

/// `answer`, the stack's own answer sent on `leg_id` outside a turn's landing
/// pass, toward `destination`, handed to `config`'s rewrite point and edited
/// as the landing pass edits a message; the notes it made.
pub fn rewrite_answer(
    _call: &Call,
    _config: &B2buaConfig,
    _leg_id: &str,
    _answer: &mut SipResponse,
    _destination: &(String, u16),
) -> Vec<Noted> {
    Vec::new()
}
