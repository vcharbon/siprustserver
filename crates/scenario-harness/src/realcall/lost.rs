//! The datagrams of one call a simulated loss model dropped, as the call's
//! parties would have exchanged them: the evidence a goal or an ending reads
//! when a message it waits for never arrives ([`LossNotes`]).

use std::sync::{Arc, Mutex};

use crate::held::{in_arc, HeldBytes};

/// One datagram the loss model dropped, to or from a party of the call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LostMessage {
    /// The callee leg the datagram was to or from; `None`: the caller.
    pub leg: Option<String>,
    /// The datagram was on its way to the party (else it left the party).
    pub inbound: bool,
    /// The request method; `None` for a response.
    pub method: Option<String>,
    /// The response status; `None` for a request.
    pub status: Option<u16>,
    /// The CSeq method.
    pub cseq_method: String,
    /// The datagram carried a session description.
    pub sdp: bool,
    /// A provisional sent reliably (RFC 3262): the retransmit engine re-sends it.
    pub reliable: bool,
    /// The To tag: the early dialog a provisional opened.
    pub to_tag: String,
    /// The Call-ID, From tag and CSeq number: what names a request in its
    /// dialog.
    pub call_id: String,
    pub from_tag: String,
    pub cseq: u32,
    /// The responses the network had delivered to the party when the loss
    /// model dropped this datagram, each distinct `(status, CSeq method)`
    /// once, in arrival order: the network's own order, which the party's
    /// reading of those responses may trail.
    pub arrived_before: Vec<(u16, String)>,
}

impl LostMessage {
    /// A response to an INVITE, its status in `range`, in either direction.
    pub fn is_invite_response_in(&self, range: std::ops::Range<u16>) -> bool {
        self.cseq_method == "INVITE" && self.status.is_some_and(|s| range.contains(&s))
    }

    /// Whether a response to a `cseq_method` request, its status in `range`,
    /// had reached the party before this datagram was dropped.
    pub fn after_response_in(&self, cseq_method: &str, range: std::ops::Range<u16>) -> bool {
        self.arrived_before.iter().any(|(s, m)| m == cseq_method && range.contains(s))
    }
}

type Sink = Box<dyn Fn(&LostMessage) + Send + Sync>;

#[derive(Default)]
struct Inner {
    notes: Vec<LostMessage>,
    sink: Option<Sink>,
}

/// The call's lost datagrams, noted by the loss model as it drops them; a
/// clone notes into the same list.
#[derive(Clone, Default)]
pub struct LossNotes(Arc<Mutex<Inner>>);

impl LossNotes {
    /// Note one dropped datagram, handing it to the watching sink first.
    pub fn note(&self, lost: LostMessage) {
        let mut g = self.0.lock().unwrap();
        if let Some(sink) = &g.sink {
            sink(&lost);
        }
        g.notes.push(lost);
    }

    /// Every datagram noted so far, in the order dropped.
    pub fn all(&self) -> Vec<LostMessage> {
        self.0.lock().unwrap().notes.clone()
    }

    /// Every datagram noted so far with the party it was to or from: its
    /// callee leg, else `caller`.
    pub fn by_party(&self, caller: &str) -> Vec<(String, LostMessage)> {
        let party = |m: &LostMessage| m.leg.clone().unwrap_or_else(|| caller.to_string());
        self.all().into_iter().map(|m| (party(&m), m)).collect()
    }

    /// Hand `sink` every datagram noted so far, then each one as it is
    /// noted; replaces an earlier sink. The sink must not note.
    pub fn watch(&self, sink: impl Fn(&LostMessage) + Send + Sync + 'static) {
        let mut g = self.0.lock().unwrap();
        g.notes.iter().for_each(&sink);
        g.sink = Some(Box::new(sink));
    }

    /// Stop handing notes to the sink.
    pub fn unwatch(&self) {
        self.0.lock().unwrap().sink = None;
    }

    /// The heap bytes of the notes every clone shares, an estimate
    /// ([`crate::held`]); a watching sink's captures are not counted.
    pub fn held_bytes(&self) -> usize {
        let LossNotes(inner) = self;
        let Inner { notes, sink: _ } = &*inner.lock().unwrap();
        in_arc::<Mutex<Inner>>(notes.held_bytes())
    }
}

impl HeldBytes for LostMessage {
    fn held_bytes(&self) -> usize {
        let LostMessage {
            leg,
            inbound: _,
            method,
            status: _,
            cseq_method,
            sdp: _,
            reliable: _,
            to_tag,
            call_id,
            from_tag,
            cseq: _,
            arrived_before,
        } = self;
        leg.held_bytes()
            + method.held_bytes()
            + cseq_method.held_bytes()
            + to_tag.held_bytes()
            + call_id.held_bytes()
            + from_tag.held_bytes()
            + arrived_before.held_bytes()
    }
}
