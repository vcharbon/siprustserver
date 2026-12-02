//! What a response to the INVITE that dialled a leg tells the anchor's early
//! dialogs as it arrives, before any rule reads it ([`early`]): whether or
//! not a rule relays it, the callee side's party spoke in that dialog.

use call::Call;
use sip_message::{anchored_stream, early_media, Method, SipResponse};

use super::early::{self, EarlyKey, Provisional};
use super::{anchor_of, set_anchor, Direction, Statement};
use crate::effects::{BufferedObservabilityEffect, HandlerEffects};

/// `call`'s anchor once `resp`, from `leg_id`, answered the INVITE that
/// dialled that leg: a 101–198 is a provisional of the early dialog its To
/// tag names (its description and its `P-Early-Media`), a 199 ends that
/// dialog (RFC 6228), a 2xx answers and closes the table, a final of 300 or
/// more ends every early dialog of the leg. An early dialog dropped for room
/// is noted in `effects` ([`BufferedObservabilityEffect::EarlyDialogUntracked`]),
/// and so is a 2xx that closed the callee side
/// ([`BufferedObservabilityEffect::EarlyAnswerClosed`]).
/// A call carrying no grant, a table the answer closed, and any other
/// response are left as they are.
pub fn callee_responded(
    call: &mut Call,
    effects: &mut HandlerEffects,
    leg_id: &str,
    resp: &SipResponse,
) {
    let Some(mut anchor) = anchor_of(call) else { return };
    if anchor.answered || !answers_dialling_invite(call, leg_id, resp) {
        return;
    }
    let dialog = EarlyKey::new(leg_id, resp.to().tag().unwrap_or_default());
    let stated = resp.sdp().and_then(anchored_stream).map(Statement::from);
    match resp.status() {
        199 => early::ended(&mut anchor, &dialog),
        101..=198 => {
            let early_media = early_media(resp).map(Direction::from);
            let heard =
                early::provisional(&mut anchor, &dialog, Provisional { stated, early_media });
            if heard.dropped {
                effects.buffered.push(BufferedObservabilityEffect::EarlyDialogUntracked);
            }
        }
        200..=299 => {
            if early::answered(&mut anchor, &dialog, stated) {
                effects.buffered.push(BufferedObservabilityEffect::EarlyAnswerClosed);
            }
        }
        300.. => early::leg_failed(&mut anchor, leg_id),
        _ => return,
    }
    set_anchor(call, &anchor);
}

/// Whether `resp`, from `leg_id`, answers the INVITE that dialled that leg,
/// a leg the stack dials.
fn answers_dialling_invite(call: &Call, leg_id: &str, resp: &SipResponse) -> bool {
    let Some(leg) = call.b_legs.iter().find(|l| l.leg_id == leg_id) else { return false };
    resp.cseq().method() == Method::Invite
        && leg.dialled_cseq() == Some(i64::from(resp.cseq().seq()))
}
