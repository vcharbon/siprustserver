//! Which call a message counts as of where one call's part of something the calls share is
//! bounded: the name lookups (ADR-0046 §8) and the run of panics that ends a loop (ADR-0051
//! §5). Each leg of a call has a Call-ID of its own, so its worker's word comes first.

use std::panic::{catch_unwind, AssertUnwindSafe};

use sip_message::header::Via;
use sip_message::SipMessage;

use crate::headers::{stated_call, stated_call_of_contact};
use crate::observability::metrics::Face;

use super::handling::Way;
use super::ProxyCore;

/// The call a message with the Call-ID `call_id` counts as of: the one its worker states on
/// `worker_via`, the Via that worker put on it if any, else the one of its Call-ID.
pub(super) fn call_of<'a>(worker_via: Option<&'a Via>, call_id: &'a str) -> &'a str {
    worker_via.and_then(stated_call).unwrap_or(call_id)
}

impl ProxyCore {
    /// The call `msg`, which came by `way`, counts as of in the run of panics: one for a
    /// worker's request, its answers and what a peer asks at the Contact that worker gave it.
    /// A peer may repeat that word for any call of its own, as it may a Call-ID. A panic of
    /// the registry leaves the Call-ID.
    pub(super) fn call_in_the_run(&self, msg: &SipMessage, way: Way) -> String {
        let call_id = match msg {
            SipMessage::Request(req) => req.call_id().as_str(),
            SipMessage::Response(resp) => resp.call_id().as_str(),
        };
        let of_contact = match msg {
            SipMessage::Request(req) => stated_call_of_contact(req.request_uri()),
            SipMessage::Response(_) => None,
        };
        let worker_via = catch_unwind(AssertUnwindSafe(|| self.workers_via(msg, way)));
        call_of(worker_via.ok().flatten(), of_contact.unwrap_or(call_id)).to_owned()
    }

    /// The Via on which a worker may state the call of `msg`: on a request as it comes from a
    /// worker the top one, never one a peer opens or continues a call under; on any other
    /// message the one below this proxy's own, of who sent the request it is or answers.
    fn workers_via<'a>(&self, msg: &'a SipMessage, way: Way) -> Option<&'a Via> {
        if let (SipMessage::Request(req), Way::In(src, face)) = (msg, way) {
            let is_a_workers = face == Face::Internal && self.signs.reads_as_a_workers(req, src);
            return is_a_workers.then(|| req.top_via());
        }
        let is_ours = |via: &Via| {
            let (host, port) = via.host_port();
            self.signs.is_own_addr(host, port)
        };
        msg.via().iter().find(|via| !is_ours(via))
    }
}
