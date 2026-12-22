//! What an [`Agent`] mints on what it sends: branch, tag, Via and Contact,
//! the sent-by its Via names ([`Agent::behind_nat`]), the form its Contact
//! takes ([`Agent::contact_in`]) and the methods it serves
//! ([`Agent::serving`]).

use std::net::SocketAddr;
use std::sync::PoisonError;

use sip_message::header::{self, Via};
use sip_message::SipStr;

use super::Agent;
use crate::contact_form::ContactForm;

impl Agent {
    /// This UA behind a port-translating NAT: its requests name `advertised`
    /// as their Via sent-by and ask for `rport` (RFC 3581 §4), while it sends
    /// from and listens on its own socket. A server answers it at the source
    /// its request came from (RFC 3261 §18.2.2, RFC 3581 §4), never at
    /// `advertised`. Its Contact stays its socket, so the requests of its
    /// dialogs reach it.
    pub fn behind_nat(self, advertised: SocketAddr) -> Self {
        self.advertise(advertised);
        self
    }

    /// [`behind_nat`](Self::behind_nat) on this UA and every clone of it, for
    /// the requests it sends from now on.
    pub fn advertise(&self, advertised: SocketAddr) {
        *self.advertised.lock().unwrap_or_else(PoisonError::into_inner) = Some(advertised);
    }

    pub(super) fn branch(&self) -> String {
        format!("z9hG4bK-{}-{}", self.name, self.ids.next())
    }
    pub(super) fn tag(&self) -> String {
        format!("{}-tag-{}", self.name, self.ids.next())
    }
    pub(super) fn via(&self) -> Via {
        let branch = SipStr::owned(&self.branch());
        let advertised = *self.advertised.lock().unwrap_or_else(PoisonError::into_inner);
        match advertised {
            Some(at) => Via::udp(SipStr::owned(&at.ip().to_string()), at.port())
                .with_branch(branch)
                .requesting_rport(),
            None => Via::udp(SipStr::owned(&self.addr.ip().to_string()), self.addr.port())
                .with_branch(branch),
        }
    }
    /// This UA and every clone of it state their Contact under `form` on the
    /// messages they send from now on.
    pub fn contact_in(&self, form: ContactForm) {
        *self.contact_form.lock().unwrap_or_else(PoisonError::into_inner) = form;
    }

    /// This UA serving the methods `allow` lists, in place of every method a
    /// B2BUA serves: what its answers state in `Allow`.
    pub fn serving(mut self, allow: &'static str) -> Self {
        self.serves = allow;
        self
    }

    pub(super) fn contact(&self) -> header::Contact {
        let form = self.contact_form.lock().unwrap_or_else(PoisonError::into_inner);
        form.contact(&self.name, self.addr)
    }
}
