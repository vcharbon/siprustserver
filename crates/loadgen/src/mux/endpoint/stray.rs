//! A stray an endpoint's agent sends beside its dialog: a request on a Call-ID
//! no endpoint of the socket holds, whose answer must still reach it.

use sip_message::preparse::is_invite_request_buffer;

use super::super::datagram::Datagram;
use super::super::Key;
use super::MuxEndpoint;

impl MuxEndpoint {
    /// A request other than an INVITE that this endpoint sends on a Call-ID
    /// no endpoint of the socket holds makes that Call-ID this endpoint's, so
    /// its answer demuxes back here and the request stays on the wire as
    /// sent. A Call-ID an endpoint holds is left as it is.
    pub(super) fn register_stray(&self, d: &Datagram<'_>) {
        if d.is_response() || is_invite_request_buffer(d.raw()) {
            return;
        }
        let Some(cid) = d.id().call_id else { return };
        let held = |k: &Key| matches!(k, Key::CallId(c) if **c == *cid);
        if self.keyset.lock().unwrap().iter().any(held) {
            return;
        }
        if self.mux.reg.lock().unwrap().by_call_id.contains_key(cid) {
            return;
        }
        self.own_call_id(cid);
    }
}
