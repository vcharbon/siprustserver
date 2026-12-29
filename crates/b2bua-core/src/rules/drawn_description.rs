//! The description an INVITE whose 2xx goes to no other party drew from the
//! party it was sent to, read as that 2xx ends the exchange: the 2xx's, or
//! the one a reliable provisional stated first where the 2xx carries none
//! (RFC 3262 §5, RFC 3261 §13.2.1).

use b2bua_sdk::model::{Body, RuleContext};
use sip_message::SipHeader;

/// A description and what describes it on the message that carried it.
#[derive(Clone, Copy)]
pub(crate) struct Drawn<'a> {
    /// The leg whose peer wrote it.
    pub(crate) leg_id: &'a str,
    /// It alone.
    pub(crate) sdp: &'a [u8],
    /// The body carrying it, whole.
    pub(crate) body: &'a [u8],
    /// The lines heading that body; none where it is the description alone.
    pub(crate) headers: &'a [SipHeader],
}

impl Drawn<'_> {
    /// It, as the body of a message to another party.
    pub(crate) fn to_body(self) -> Body {
        Body::from_leg(self.body.to_vec(), self.leg_id).described_by(self.headers)
    }
}

/// What `ctx`'s 2xx leaves this stack holding of its sender's session, the
/// answer to an INVITE that carried an offer, or the offer of a 2xx to one
/// that carried none. `None` where neither the 2xx
/// nor a reliable provisional to that INVITE carried a description.
pub(crate) fn drawn_description<'a>(ctx: &'a RuleContext) -> Option<Drawn<'a>> {
    let (resp, leg_id) = (ctx.response()?, ctx.source_leg_id);
    if let Some(sdp) = resp.sdp() {
        return Some(Drawn { leg_id, sdp, body: resp.body(), headers: resp.headers() });
    }
    let sdp = ctx.call.reliable_answer(leg_id, resp)?;
    Some(Drawn { leg_id, sdp, body: sdp, headers: &[] })
}
