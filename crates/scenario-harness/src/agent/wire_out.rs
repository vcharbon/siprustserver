//! One datagram out of a UA, and what the transaction layer
//! ([`Absorption`](crate::absorption::Absorption)) sends again: the finals a
//! copy of an answered request draws (RFC 3261 §17.2.1, §17.2.2), the finals
//! to an INVITE until their ACK (§13.3.1.4, §17.2.1), the requests until
//! their answer (§17.1.1.2, §17.1.2.2), the reliable provisionals until their
//! PRACK (RFC 3262 §3), and the ACK a final draws again.

use std::net::SocketAddr;

use sip_message::{SipMessage, SipResponse};
use sip_net::Recipient;

use super::step::StepError;
use super::Agent;
use crate::absorption::Owed;

impl Agent {
    /// This UA reading the wire with `reader`: a scene whose traffic a
    /// deployment's limits or exemptions admit states the reading that admits
    /// it (`CustomParser::ingress` for a deployment's, a tool reading for a
    /// captured call replayed).
    pub fn reads_with(&self, reader: impl sip_message::SipParser + Send + Sync + 'static) {
        self.txn.read_with(std::sync::Arc::new(reader));
    }

    /// One datagram out, nothing fed but its record in the transaction layer
    /// ([`Absorption::note_sent`](crate::absorption::Absorption::note_sent)).
    pub(super) async fn send_bytes(&self, wire: &[u8], dst: SocketAddr) -> Result<(), StepError> {
        if self.txn.notes_sends() {
            if let Ok(msg) = self.txn.read(wire) {
                self.txn.note_sent(&msg, wire, dst, self.ep.queue_depth());
            }
        }
        let sent = match self.txn.answered_on(wire) {
            Some(connection) => {
                self.ep.send_on(wire, dst, &Recipient::Connection(connection)).await
            }
            None => self.ep.send_to(wire, dst).await,
        };
        sent.map_err(|e| StepError::Transport { who: self.name.clone(), detail: e.to_string() })
    }

    /// Re-send the ACK the final `resp` draws, and say whether `resp` is
    /// consumed: a final to an INVITE given up on (§17.1.1.3), and, when
    /// `repeat`, a non-2xx final to this UA's INVITE its client transaction
    /// already ACKed (§17.1.1.2) or a 2xx this UA's core already ACKed
    /// (§13.2.2.4), re-ACKed within 64·T1 of the ACK and discarded past it —
    /// the TU acting on a datagram the TU view keeps.
    pub(super) async fn re_ack(&self, resp: &SipResponse, repeat: bool) -> bool {
        if let Some((ack, dst)) = self.txn.abandoned_ack_for(resp) {
            let _ = self.try_send(&SipMessage::Request(ack), dst).await;
            return true;
        }
        if !repeat {
            return false;
        }
        if let Some((ack, dst)) = self.txn.rejected_ack_for(resp) {
            let _ = self.send_bytes(&ack, dst).await;
            return true;
        }
        match self.two_xx_acks.owed_for(resp) {
            Some(Owed::Resend(ack, dst)) => {
                let _ = self.send_bytes(&ack, dst).await;
                true
            }
            Some(Owed::Discard) => true,
            None => false,
        }
    }

    /// Send the finals the copies of completed transactions just sighted
    /// draw again (RFC 3261 §17.2.2).
    pub(super) async fn send_repeats(&self) {
        for (wire, dst) in self.txn.take_repeats() {
            let _ = self.send_bytes(&wire, dst).await;
        }
    }

    /// When a datagram this UA sent is due again for want of its answer, its
    /// ACK or its PRACK. The actor layer drives it during a call,
    /// the harness past the scenario's last step on a fabric that runs a
    /// loss model
    /// ([`Harness::serve_parties_until`](crate::Harness::serve_parties_until));
    /// a hand-scripted body sends each retransmission of its own steps itself.
    pub(crate) fn next_due(&self) -> Option<tokio::time::Instant> {
        self.txn.next_due()
    }

    /// Send again every datagram due for want of its answer or its ACK.
    pub(crate) async fn send_due(&self) {
        for (wire, dst) in self.txn.take_due(tokio::time::Instant::now()) {
            let _ = self.send_bytes(&wire, dst).await;
        }
    }

    /// Let go of what this UA holds for a repeat of a message (a response it
    /// read, an ACK it sent) past that message's 64·T1.
    pub(crate) fn release_expired(&self) {
        self.txn.release_expired();
        self.two_xx_acks.release_expired();
    }

    /// Send again every final to an INVITE due for want of its ACK, as the
    /// UAS core does until the ACK or 64·T1 (RFC 3261 §13.3.1.4, §17.2.1)
    /// whatever its scenario still does; whether one still awaits its ACK.
    pub async fn repeat_unacked_finals(&self) -> bool {
        let (due, awaiting) = self.txn.take_due_finals(tokio::time::Instant::now());
        for (wire, dst) in due {
            let _ = self.send_bytes(&wire, dst).await;
        }
        awaiting
    }

    /// Send again every request due for want of its answer, as the client
    /// transaction does until its answer or 64·T1 (RFC 3261 §17.1.1.2,
    /// §17.1.2.2) whatever its scenario still does; whether one still awaits
    /// its answer.
    pub async fn repeat_unanswered_requests(&self) -> bool {
        let (due, awaiting) = self.txn.take_due_requests(tokio::time::Instant::now());
        for (wire, dst) in due {
            let _ = self.send_bytes(&wire, dst).await;
        }
        awaiting
    }

    /// What this UA gave up at 64·T1: a request no final answered, a final to
    /// an INVITE no ACK acknowledged (RFC 3261 Timers B, F and H).
    pub fn given_up(&self) -> Vec<crate::absorption::GivenUp> {
        self.txn.given_up()
    }

    /// This UA plays a peer that never retransmits: an actor driving it
    /// sends no request again for want of its answer and no final for want
    /// of its ACK.
    pub fn silence_retransmissions(&self) {
        self.txn.silence_retransmissions();
    }

    /// Keep, from now on, the messages a late copy repeats
    /// ([`crate::absorption::KeptView`]).
    pub(crate) fn keep_for_copy(&self) {
        self.txn.keep_for_copy();
    }

    /// What this UA kept for a late copy, and the answers counted since.
    pub(crate) fn kept(&self) -> crate::absorption::KeptView {
        self.txn.kept()
    }

    /// Send `image` again as it left, its transaction layer told nothing: a
    /// late copy starts no retransmission of its own.
    pub(crate) async fn send_copy(
        &self,
        image: &crate::absorption::Image,
    ) -> Result<(), StepError> {
        self.ep
            .send_to(&image.wire, image.dst)
            .await
            .map_err(|e| StepError::Transport { who: self.name.clone(), detail: e.to_string() })
    }
}
