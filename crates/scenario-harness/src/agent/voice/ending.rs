//! Where a voice's call ends: at the BYE of its own dialog, the Call-ID
//! and both tags its call knows (RFC 3261 §12.2, §15), sent or received,
//! and at the non-2xx final of the INVITE before a 2xx confirmed the call,
//! which ends every early dialog it set up (§13.2.2.3) and so the media an
//! early answer started. A 2xx to an INVITE of the call confirms it, so the
//! failure of a later re-INVITE ends nothing (§14.1).

use sip_message::SipMessage;

use super::state::{CallSpan, Mark};
use super::Voice;

impl Voice {
    /// `msg`, which the voice's agent sent (`sent`) or took, meets the
    /// voice's current call: a BYE of its dialog or a non-2xx final of its
    /// unconfirmed INVITE stops it for good; a 2xx to an INVITE of the call
    /// confirms it; the first response it sends to an INVITE of the call
    /// names its own tag.
    pub(super) fn at_message(&self, msg: &SipMessage, sent: bool) {
        match msg {
            SipMessage::Request(r) if r.method() == "BYE" => {
                self.end_if(r.call_id().as_str(), |call| {
                    call.tags.named_by([r.from().tag(), r.to().tag()])
                });
            }
            SipMessage::Response(r) if r.cseq().method() == "INVITE" => {
                let call_id = r.call_id().as_str();
                let own_tag = r.to().tag().filter(|_| sent);
                self.note_response(call_id, r.status(), own_tag);
                if r.status() >= 300 {
                    self.end_if(call_id, |call| !call.confirmed);
                }
            }
            SipMessage::Request(_) | SipMessage::Response(_) => {}
        }
    }

    /// A response of `status` to an INVITE of `call_id`'s call: a 2xx
    /// confirms the voice's current call when it is that call; `own_tag`, of
    /// a response the voice's agent sent, names its own tag when the call
    /// knows none yet.
    fn note_response(&self, call_id: &str, status: u16, own_tag: Option<&str>) {
        let mut state = self.state();
        let Some(call) = state.calls.last_mut().filter(|c| c.call_id == call_id) else { return };
        if call.tags.local.is_none() {
            call.tags.local = own_tag.map(str::to_owned);
        }
        call.confirmed |= (200..300).contains(&status);
    }

    /// The voice's current call, when it is `call_id`'s and `ends` says so,
    /// ends now: the voice stops for good.
    fn end_if(&self, call_id: &str, ends: impl FnOnce(&CallSpan) -> bool) {
        let heard = Mark::of(&self.player.heard());
        let now = self.now();
        let mut state = self.state();
        let current = state.calls.last_mut().filter(|c| c.call_id == call_id);
        if let Some(call) = current.filter(|c| ends(c)) {
            call.hung_up.get_or_insert((now, heard));
            state.ended = true;
            self.apply(&mut state);
        }
    }
}
