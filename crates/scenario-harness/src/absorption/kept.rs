//! What an endpoint that repeats one of its own messages late keeps, once
//! asked to ([`Kept::keep`]): the first INVITE it sent with no To tag, the
//! first final it sent to an INVITE, and the first ACK it sent, each with its
//! wire image, destination and send instant; the first final its kept INVITE
//! took and when; and, from then on, the count of ACKs of its kept final's
//! INVITE and the responses to its kept INVITE. A late copy of a kept message
//! is judged by those counts ([`crate::actor::LateCopy`]).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use sip_message::{Method, SipMessage, SipRequest, SipResponse};
use tokio::time::Instant;

/// One message an endpoint sent, as it left.
#[derive(Debug, Clone)]
pub struct Image {
    pub wire: Vec<u8>,
    pub dst: SocketAddr,
    pub at: Instant,
    pub call_id: String,
    pub cseq: u32,
}

impl Image {
    fn of(call_id: &str, cseq: u32, wire: &[u8], dst: SocketAddr) -> Self {
        Image { wire: wire.to_vec(), dst, at: Instant::now(), call_id: call_id.to_string(), cseq }
    }

    fn names(&self, call_id: &str, cseq: u32) -> bool {
        self.call_id == call_id && self.cseq == cseq
    }
}

/// What one endpoint kept and counted.
#[derive(Debug, Clone, Default)]
pub struct KeptView {
    pub invite: Option<Image>,
    /// The kept final and its status.
    pub final_out: Option<(Image, u16)>,
    pub ack: Option<Image>,
    /// When the kept INVITE took its first final, and the final.
    pub final_in: Option<(Instant, Answer)>,
    /// ACKs received on the kept final's Call-ID and CSeq number.
    pub acks_in: u32,
    /// Responses received to the kept INVITE, in arrival order.
    pub invite_answers: Vec<Answer>,
}

/// A response's status and To tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub status: u16,
    pub to_tag: String,
}

/// The kept messages of one endpoint; nothing is kept until [`Kept::keep`].
#[derive(Default)]
pub(super) struct Kept {
    on: AtomicBool,
    view: Mutex<KeptView>,
}

impl Kept {
    /// Keep from now on.
    pub(super) fn keep(&self) {
        self.on.store(true, Ordering::Relaxed);
    }

    /// Whether anything is kept.
    pub(super) fn is_on(&self) -> bool {
        self.on.load(Ordering::Relaxed)
    }

    /// What is kept and counted so far.
    pub(super) fn view(&self) -> KeptView {
        self.view.lock().unwrap().clone()
    }

    /// Keep `msg`, sent as `wire` to `dst`, when it is the first of its kind.
    pub(super) fn note_sent(&self, msg: &SipMessage, wire: &[u8], dst: SocketAddr) {
        if !self.on.load(Ordering::Relaxed) {
            return;
        }
        let mut v = self.view.lock().unwrap();
        match msg {
            SipMessage::Request(r) => {
                let (call_id, cseq) = (r.call_id().as_str(), r.cseq().seq());
                let initial = r.method() == Method::Invite && r.to().tag().is_none();
                if initial && v.invite.is_none() {
                    v.invite = Some(Image::of(call_id, cseq, wire, dst));
                }
                if r.method() == Method::Ack && v.ack.is_none() {
                    v.ack = Some(Image::of(call_id, cseq, wire, dst));
                }
            }
            SipMessage::Response(r) if is_invite_final(r) && v.final_out.is_none() => {
                let image = Image::of(r.call_id().as_str(), r.cseq().seq(), wire, dst);
                v.final_out = Some((image, r.status()));
            }
            SipMessage::Response(_) => {}
        }
    }

    /// Count `msg`, arrived at `arrived`, against what is kept.
    pub(super) fn sight(&self, msg: &SipMessage, arrived: Instant) {
        if !self.on.load(Ordering::Relaxed) {
            return;
        }
        let mut v = self.view.lock().unwrap();
        match msg {
            SipMessage::Request(r) if r.method() == Method::Ack && acks(&v, r) => v.acks_in += 1,
            SipMessage::Response(r) if answers(&v, r) => {
                let tag = r.to().tag().unwrap_or_default().to_string();
                let answer = Answer { status: r.status(), to_tag: tag };
                if r.status() >= 200 && v.final_in.is_none() {
                    v.final_in = Some((arrived, answer.clone()));
                }
                v.invite_answers.push(answer);
            }
            _ => {}
        }
    }
}

/// A final to an INVITE.
fn is_invite_final(r: &SipResponse) -> bool {
    r.status() >= 200 && r.cseq().method() == Method::Invite
}

/// Whether `r` acknowledges the kept final's INVITE.
fn acks(v: &KeptView, r: &SipRequest) -> bool {
    v.final_out.as_ref().is_some_and(|(f, _)| f.names(r.call_id().as_str(), r.cseq().seq()))
}

/// Whether `r` answers the kept INVITE.
fn answers(v: &KeptView, r: &SipResponse) -> bool {
    r.cseq().method() == Method::Invite
        && v.invite.as_ref().is_some_and(|i| i.names(r.call_id().as_str(), r.cseq().seq()))
}
