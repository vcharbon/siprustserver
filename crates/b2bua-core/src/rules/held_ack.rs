//! The ACK of a 2xx that made an offer, held for the answer the caller's 2xx
//! brings (RFC 3725 §4.1, flow I; RFC 3261 §13.2.2.4): how long it may wait,
//! and the ACK that leaves carrying her answer.

use b2bua_sdk::model::{Body, RuleAction, RuleContext};
use sip_message::SipResponse;

use super::relay;

/// The longest the ACK of an offering 2xx waits for the caller's answer: four
/// T1 inside the offerer's 64·T1 give-up on that 2xx (RFC 3261 §13.3.1.4), so
/// the ACK a teardown sends in its place, rejecting every stream, reaches the
/// offerer first.
pub(crate) const HELD_ACK_BOUND_MS: u64 = (64 - 4) * sip_retransmit::timers::T1;

/// The ACK of `leg_id`'s 2xx held for the caller's answer, carrying `answer`,
/// her 2xx answering its offer: nothing where `leg_id`'s ACK holds for no
/// answer (it left bare).
pub(crate) fn ack_carrying_callers_answer(
    ctx: &RuleContext,
    leg_id: &str,
    answer: &SipResponse,
) -> Option<RuleAction> {
    let leg = ctx.call.b_legs().iter().find(|l| l.leg_id == leg_id)?;
    relay::offer_owed_in_ack(leg)?;
    let answer = Body::from_leg(answer.body().to_vec(), "a").described_by(answer.headers());
    Some(RuleAction::AckLegAnswering { leg_id: leg_id.to_string(), answer: Some(answer) })
}
