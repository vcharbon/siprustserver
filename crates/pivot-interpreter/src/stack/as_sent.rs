//! What a leg learns from a message it sent as the document states it, read
//! back off the wire (`PCAP2TEST_PIVOT_V3.md` §11).

use sip_message::generators::StackDialog;
use sip_message::{HeaderName, Method, SipMessage, SipRequest, SipResponse};

use super::{creates_dialog, invite_key, request_key, sent_key, LegStack};

impl LegStack {
    /// The branch this leg's stack gives a message no recipe of it composes.
    pub fn fresh_branch(&mut self) -> String {
        self.via().branch().unwrap_or_default().to_string()
    }

    /// Take back what composing a message taught since `before`: the books are
    /// `before`'s. The ids composing drew stay drawn, so no branch comes twice,
    /// and the Contact the party states stays stated.
    pub fn unlearn(&mut self, before: LegStack) {
        let composed = std::mem::replace(self, before);
        self.ids = composed.ids;
        self.target_refreshes = composed.target_refreshes;
        self.contact_display = composed.contact_display;
        self.contact_user = composed.contact_user;
    }

    /// Learn from `message`, sent on this leg, what composing it would have
    /// taught.
    pub fn learn_sent(&mut self, message: &SipMessage) {
        match message {
            SipMessage::Request(request) => self.learn_sent_request(request),
            SipMessage::Response(response) => self.learn_sent_response(response),
        }
    }

    /// On a leg that holds nothing, a dialog-creating request gives it its
    /// Call-ID, tag, addresses and CSeq, and any other under its identity its
    /// addresses and CSeq. On one that does, a request riding its dialog moves
    /// that dialog's CSeq, never back. Every other is a stray: it moves nothing
    /// the leg has, and its responses teach nothing. An INVITE is kept
    /// whichever it is, for the ACK of its refusal.
    fn learn_sent_request(&mut self, request: &SipRequest) {
        let cseq = request.cseq().seq();
        match request.method() {
            Method::Ack => {
                self.acked_invites.insert(request_key(request));
                return;
            }
            Method::Cancel => return,
            _ => {}
        }
        let sent = sent_key(request);
        if self.sent_invites.iter().any(|invite| sent_key(invite) == sent) {
            return;
        }
        let creates = creates_dialog(request.method());
        let opens = request.to().tag().is_none() && self.holds_nothing();
        if opens && (creates || self.names_this_leg(request)) {
            self.dialog.call_id = request.call_id().to_string();
            self.dialog.local_tag = request.from().tag().unwrap_or_default().to_string();
            self.dialog.local_uri = request.from().clone().without_tag().to_string();
            self.dialog.remote_uri = request.to().to_string();
            self.dialog.local_cseq = cseq;
        } else if let Some(dialog) = self.dialog_of(request) {
            dialog.local_cseq = dialog.local_cseq.max(cseq);
            self.learn_sent_prack(request);
        } else {
            self.strays.push(sent);
        }
        if *request.method() == Method::Invite {
            self.sent_invites.push(request.clone());
        }
    }

    /// Whether the leg has no dialog, none ringing, and no request open that
    /// may create one, sent or received.
    fn holds_nothing(&self) -> bool {
        let offered = |request: &SipRequest| {
            let transaction = (request_key(request), request.method().to_string());
            request.to().tag().is_none()
                && creates_dialog(request.method())
                && !self.finalled.contains(&transaction)
        };
        !self.has_dialog
            && self.early.iter().all(|(_, early)| early.ended)
            && !self.sent_invite().is_some_and(|invite| self.unacked(&request_key(invite)))
            && !self.received.iter().any(offered)
    }

    /// Whether `request` carries this leg's Call-ID and its own tag.
    fn names_this_leg(&self, request: &SipRequest) -> bool {
        request.call_id().as_str() == self.dialog.call_id
            && request.from().tag() == Some(self.dialog.local_tag.as_str())
    }

    /// The dialog of this leg `request` rides, by its Call-ID and both tags:
    /// the one a 2xx opened, else an early one.
    fn dialog_of(&mut self, request: &SipRequest) -> Option<&mut StackDialog> {
        let (local, remote) = (request.from().tag()?, request.to().tag()?);
        let rides = |dialog: &StackDialog| {
            dialog.call_id == request.call_id().as_str()
                && dialog.local_tag == local
                && dialog.remote_tag == remote
        };
        if self.has_dialog {
            return rides(&self.dialog).then_some(&mut self.dialog);
        }
        self.early.iter_mut().map(|(_, early)| &mut early.dialog).find(|dialog| rides(dialog))
    }

    /// A PRACK settles the reliable provisional its RAck names (RFC 3262 §7.2).
    fn learn_sent_prack(&mut self, request: &SipRequest) {
        if *request.method() != Method::Prack {
            return;
        }
        let Some(rack) = request.raw(HeaderName::RAck).next() else { return };
        let tag = request.to().tag();
        let named = |p: &super::ReliableProvisional| {
            p.to_tag.as_deref() == tag && p.rack().split(' ').eq(rack.split_whitespace())
        };
        if let Some(at) = self.unacknowledged.iter().position(named) {
            let acknowledged = self.unacknowledged.remove(at);
            self.acknowledged.push(acknowledged);
        }
    }

    /// A response settles the request of this leg it answers; one that answers
    /// none, or one that has its final, teaches nothing (RFC 3261 §17.2.1).
    fn learn_sent_response(&mut self, response: &SipResponse) {
        let transaction = (invite_key(response), response.cseq().method().to_string());
        let answers = self.received.iter().any(|request| {
            request.call_id() == response.call_id() && request.cseq() == response.cseq()
        });
        if answers && !self.finalled.contains(&transaction) {
            self.learn_answer(response);
        }
    }
}

#[cfg(test)]
mod number_tests;
#[cfg(test)]
mod stray_tests;
#[cfg(test)]
mod tests;
