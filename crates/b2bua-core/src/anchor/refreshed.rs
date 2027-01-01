//! The keys of a secured side as its session is refreshed (ADR-0094). The
//! re-INVITE this stack sends for it offers the lines the party holds, which
//! [`CallAnchor::lines_toward`] did not write: its answer is judged against
//! those, and the key it states is taken. The offer of a refresh answered here
//! in the other party's place draws the line of the party's own choice.

use call::Call;
use sip_message::sdp_sealed::CryptoLine;
use sip_message::sdp_secure::{secure_description, stream_security, StatedSecurity};
use sip_message::{read_stored, Method, SipMessage, SipResponse};

use super::{anchor_of, facing, set_anchor, AnchorSideId, CallAnchor, KeysRefused, PartyKey};
use crate::rules::relay::Part;

/// The lines offered by the refresh of this stack's that `resp`, from
/// `leg_id`, answers: those of its description as it left. `None` for a
/// response to anything else.
pub(super) fn lines_refreshed(
    call: &Call,
    leg_id: &str,
    resp: &SipResponse,
) -> Option<Vec<CryptoLine>> {
    if resp.cseq().method() != Method::Invite {
        return None;
    }
    let leg = call::helpers::find_leg(call, leg_id)?;
    let tag = resp.to().tag()?;
    let sent = leg.dialogs.iter().find(|dialog| dialog.peer_tag == tag)?.sent_invite.as_ref()?;
    let answers = sent.outbound_cseq == i64::from(resp.cseq().seq());
    if !answers || !sent.is_session_refresh() {
        return None;
    }
    match read_stored(&sent.sent.as_ref()?.image).ok()? {
        SipMessage::Request(refresh) => Some(stream_security(refresh.sdp()?)?.lines),
        SipMessage::Response(_) => None,
    }
}

/// `call` once `resp`, from `leg_id`, a 2xx or a reliable provisional the
/// negotiation allows, answered a refresh of this stack's: the line it states
/// is the one in effect, its key new or not. Nothing else it describes is taken
/// (ADR-0094, L3). Any other response leaves `call` as it is: a copy of one
/// taken already, and one of a callee another leg took the place of.
pub(crate) fn refresh_answered(call: &mut Call, leg_id: &str, resp: &SipResponse) {
    let settles = match resp.status() {
        101..=199 => b2bua_sdk::provisional::reliable_rseq(resp).is_some(),
        status => (200..300).contains(&status),
    };
    if !settles {
        return;
    }
    let Some(mut anchor) = anchor_of(call) else { return };
    let side = facing(call, leg_id);
    if !anchor.keys_offered_on(side, leg_id) {
        return;
    }
    let (Some(offered), Some(sdp)) = (lines_refreshed(call, leg_id, resp), resp.sdp()) else {
        return;
    };
    if super::negotiated::repeats_a_2xx(call, leg_id, resp) {
        return;
    }
    let Ok(Some(line)) = anchor.judged_refresh(side, &offered, sdp) else { return };
    let Some(secured) = anchor.side_mut(side).secured.as_mut() else { return };
    if secured.in_use != Some(line) {
        secured.in_use = Some(line);
        set_anchor(call, &anchor);
    }
}

/// `held`, the description `leg_id`'s party holds, as it answers the offer held
/// of that party: on a secured side under the line taken of that offer, one
/// line where `held` was an offer of several; as it stands on any other.
pub(crate) fn answering(call: &Call, leg_id: &str, held: Vec<u8>) -> Vec<u8> {
    let Some(mut anchor) = anchor_of(call) else { return held };
    match anchor.lines_toward(facing(call, leg_id), None, Part::Answer(None)) {
        Some(lines) => secure_description(&held, StatedSecurity::Secured(&lines)),
        None => held,
    }
}

impl CallAnchor {
    /// Whether the keys of `side` are those the party of `leg_id` was given:
    /// true of the caller's, of a plain side, and of a callee no leg dialled
    /// since took the place of.
    pub(super) fn keys_offered_on(&self, side: AnchorSideId, leg_id: &str) -> bool {
        let secured = self.side(side).secured.as_ref();
        side == AnchorSideId::Caller
            || secured.is_none_or(|side| side.offered_on.iter().any(|leg| leg == leg_id))
    }

    /// [`judged`](Self::judged), `sdp` the answer of `side`'s party to a
    /// refresh that offered the lines `offered`: one of them, of the suite in
    /// use, which no answer changes. The relay speaks under no other.
    pub(super) fn judged_refresh(
        &self,
        side: AnchorSideId,
        offered: &[CryptoLine],
        sdp: &[u8],
    ) -> Result<Option<PartyKey>, KeysRefused> {
        let Some(secured) = self.side(side).secured.as_ref() else {
            return self.judged(side, None, Part::Answer(None), sdp);
        };
        let Some(answer) = stream_security(sdp) else { return Ok(None) };
        let suite = secured.in_use.map(|line| line.suite.name());
        let in_use = |line: &&CryptoLine| suite.is_none_or(|suite| line.suite == suite);
        let offered: Vec<CryptoLine> = offered.iter().filter(in_use).cloned().collect();
        secured.of_answer(&answer, &offered)
    }
}
