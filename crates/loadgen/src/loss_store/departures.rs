//! The order a load call's UAs put their datagrams on the wire, kept for the
//! one question it answers: whether a request a UA sent on an early dialog
//! reached the peer ahead of the UA's own final that ended it (RFC 3261
//! §12.3, §17.1.2.2), where no recording shows the peer's arrivals. A lane's
//! datagrams reach the peer in the order they left.
//!
//! An early dialog is open at its UAS from its first provisional above 100
//! carrying the dialog's To-tag, sent whatever its fate, until that tag's
//! first INVITE final leaves. The order keeps that final, and the first
//! departure of each request the dialog's tag sends while it is open, or,
//! whenever it leaves, of a request a copy of which was lost or held, sent
//! under a tag that opened an early dialog: a request first sent and left
//! after the final reached the peer behind it, and so does the UA's own send
//! order, which the dialog judge reads where the order holds nothing.

use sip_message::sniff;
use sip_message::SipResponse;

use scenario_harness::dialogs::{DialogEnd, Ending};
use scenario_harness::held::HeldBytes;

use crate::mux::Datagram;

/// What names one departed datagram: its request's transaction, or the
/// response's request, and the UA that sent it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Departed {
    call_id: String,
    cseq: u32,
    cseq_method: String,
    /// The request method; `None` for a response.
    method: Option<String>,
    /// The response status; `None` for a request.
    status: Option<u16>,
    /// The top-Via branch.
    branch: Option<String>,
    /// The sender's tag: the From-tag of a request, the To-tag of a response.
    sender_tag: String,
}

/// The early dialog one To-tag opened at its UAS.
#[derive(Debug)]
struct Window {
    tag: String,
    /// No INVITE final under the tag has left yet.
    open: bool,
}

/// The departures one call keeps, in the order they left.
#[derive(Debug, Default)]
pub(super) struct Departures {
    /// The early dialogs opened at their UAS, open or closed.
    windows: Vec<Window>,
    log: Vec<Departed>,
}

impl Departures {
    /// A copy of `d` was sent, whatever its fate: a provisional above 100 to
    /// an INVITE opens the early dialog its To-tag names, once.
    pub(super) fn sent(&mut self, d: &Datagram<'_>) {
        let id = d.id();
        let ring = id.status.is_some_and(|s| (101..200).contains(&s));
        let Some(tag) = id.to_tag.filter(|t| ring && !t.is_empty()) else { return };
        if id.cseq_method == Some("INVITE") && !self.windows.iter().any(|w| w.tag == tag) {
            self.windows.push(Window { tag: tag.to_string(), open: true });
        }
    }

    /// Whether an early dialog under `tag` is open.
    fn open(&self, tag: &str) -> bool {
        self.windows.iter().any(|w| w.open && w.tag == tag)
    }

    /// `d` left for the wire; `touched`: a copy of it was lost or held.
    pub(super) fn departed(&mut self, d: &Datagram<'_>, touched: bool) {
        let id = d.id();
        let owned = |s: Option<&str>| s.map(str::to_string);
        let departed = |sender_tag: String| Departed {
            call_id: id.call_id.unwrap_or_default().to_string(),
            cseq: id.cseq.unwrap_or_default(),
            cseq_method: id.cseq_method.unwrap_or_default().to_string(),
            method: owned(id.method),
            status: id.status,
            branch: owned(id.branch),
            sender_tag,
        };
        match (id.method, id.status) {
            (None, Some(status)) if status >= 200 && id.cseq_method == Some("INVITE") => {
                let tag = id.to_tag.unwrap_or_default();
                let Some(w) = self.windows.iter_mut().find(|w| w.open && w.tag == tag) else {
                    return;
                };
                w.open = false;
                self.log.push(departed(tag.to_string()));
            }
            (Some(_), None) if touched || self.windows.iter().any(|w| w.open) => {
                let tag = sniff::from_tag(d.raw());
                let opened = || self.windows.iter().any(|w| w.tag == tag);
                if !self.open(&tag) && !(touched && opened()) {
                    return;
                }
                let entry = departed(tag);
                if !self.log.iter().any(|l| l.same_request(&entry)) {
                    self.log.push(entry);
                }
            }
            _ => {}
        }
    }

    /// Whether a copy of the request `answer` answers (its Call-ID, CSeq,
    /// method and top-Via branch) left before the first departed copy of the
    /// UA's own final `end`, the one its To-tag names the request's sender:
    /// another fork's final to the same INVITE ends no dialog of the UA's.
    /// `None` when no copy of it left, or `end` is the peer's own final,
    /// which never leaves through the UA.
    pub(super) fn ahead(&self, answer: &SipResponse, end: DialogEnd) -> Option<bool> {
        let (Ending::Final { invite_cseq, status }, false) = (end.ending, end.by_peer) else {
            return None;
        };
        let call_id = answer.call_id().as_str();
        let method = answer.cseq().method().as_str();
        let branch = answer.top_via().branch();
        let is_request = |d: &&Departed| {
            d.method.as_deref() == Some(method)
                && d.call_id == call_id
                && d.cseq == answer.cseq().seq()
                && d.branch.as_deref() == branch
        };
        let left = self.log.iter().position(|d| is_request(&d))?;
        let ua = &self.log[left].sender_tag;
        let is_final = |d: &&Departed| {
            d.status == Some(status)
                && d.cseq_method == "INVITE"
                && d.cseq == invite_cseq
                && d.call_id == call_id
                && d.sender_tag == *ua
        };
        Some(self.log.iter().position(|d| is_final(&d)).is_none_or(|at| left < at))
    }
}

impl HeldBytes for Departures {
    fn held_bytes(&self) -> usize {
        let Departures { windows, log } = self;
        windows.held_bytes() + log.held_bytes()
    }
}

impl HeldBytes for Window {
    fn held_bytes(&self) -> usize {
        let Window { tag, open: _ } = self;
        tag.held_bytes()
    }
}

impl Departed {
    /// Whether `other` names the same request: its transaction and its sender.
    fn same_request(&self, other: &Departed) -> bool {
        self.method == other.method
            && self.call_id == other.call_id
            && self.cseq == other.cseq
            && self.branch == other.branch
            && self.sender_tag == other.sender_tag
    }
}

impl HeldBytes for Departed {
    fn held_bytes(&self) -> usize {
        let Departed { call_id, cseq: _, cseq_method, method, status: _, branch, sender_tag } =
            self;
        call_id.held_bytes()
            + cseq_method.held_bytes()
            + method.held_bytes()
            + branch.held_bytes()
            + sender_tag.held_bytes()
    }
}
