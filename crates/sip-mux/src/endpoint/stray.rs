//! A stray an endpoint's agent sends beside its dialog: a request on a Call-ID
//! no endpoint of the socket holds, whose answer must still reach it.

use sip_message::preparse::is_invite_request_buffer;

use super::super::datagram::Datagram;
use super::MuxEndpoint;

impl MuxEndpoint {
    /// A request other than an INVITE that this endpoint sends on a Call-ID
    /// no endpoint of the socket holds makes that Call-ID this endpoint's, so
    /// its answer demuxes back here and the request stays on the wire as
    /// sent. A Call-ID an endpoint holds is left as it is (`own_call_id`).
    pub(super) fn register_stray(&self, d: &Datagram<'_>) {
        if d.is_response() || is_invite_request_buffer(d.raw()) {
            return;
        }
        if let Some(cid) = d.id().call_id {
            self.own_call_id(cid);
        }
    }
}
