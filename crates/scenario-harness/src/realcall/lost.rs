//! The datagrams of one call a simulated loss model dropped, as the call's
//! parties would have exchanged them: the evidence a goal or an ending reads
//! when a message it waits for never arrives ([`LossNotes`]).

use std::sync::{Arc, Mutex};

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

/// What is handed each lost datagram as it is noted.
pub type LossSink = Box<dyn Fn(&LostMessage) + Send + Sync>;

/// A store that keeps a call's lost datagrams itself and notes them as its
/// loss model drops them: the notes [`LossNotes::read_from`] reads.
pub trait LossSource: Send + Sync {
    /// Every datagram noted so far, in the order dropped.
    fn lost(&self) -> Vec<LostMessage>;

    /// Hand `sink` every datagram noted so far, then each one as it is
    /// noted; replaces an earlier sink.
    fn watch(&self, sink: LossSink);

    /// Stop handing notes to the sink.
    fn unwatch(&self);
}

#[derive(Default)]
struct Inner {
    notes: Vec<LostMessage>,
    sink: Option<LossSink>,
}

/// Where a call's lost datagrams are: kept in the notes, or in a source.
#[derive(Clone)]
enum Backing {
    Kept(Arc<Mutex<Inner>>),
    Read(Arc<dyn LossSource>),
}

/// The call's lost datagrams, noted as the loss model drops them; a clone
/// reads and notes the same ones. The default keeps the notes itself;
/// [`read_from`](Self::read_from) reads a source that keeps them.
#[derive(Clone)]
pub struct LossNotes(Backing);

impl Default for LossNotes {
    fn default() -> Self {
        LossNotes(Backing::Kept(Arc::default()))
    }
}

impl LossNotes {
    /// The notes `source` keeps and notes itself.
    pub fn read_from(source: Arc<dyn LossSource>) -> Self {
        LossNotes(Backing::Read(source))
    }

    /// Note one dropped datagram, handing it to the watching sink first.
    ///
    /// # Panics
    ///
    /// On a set read from a source ([`read_from`](Self::read_from)): its
    /// source notes, so a datagram noted here would reach no reader.
    pub fn note(&self, lost: LostMessage) {
        let Backing::Kept(inner) = &self.0 else {
            panic!("a loss-note set read from a source is noted by its source");
        };
        let mut g = inner.lock().unwrap();
        if let Some(sink) = &g.sink {
            sink(&lost);
        }
        g.notes.push(lost);
    }

    /// Every datagram noted so far, in the order dropped.
    pub fn all(&self) -> Vec<LostMessage> {
        match &self.0 {
            Backing::Kept(inner) => inner.lock().unwrap().notes.clone(),
            Backing::Read(source) => source.lost(),
        }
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
        match &self.0 {
            Backing::Kept(inner) => {
                let mut g = inner.lock().unwrap();
                g.notes.iter().for_each(&sink);
                g.sink = Some(Box::new(sink));
            }
            Backing::Read(source) => source.watch(Box::new(sink)),
        }
    }

    /// Stop handing notes to the sink.
    pub fn unwatch(&self) {
        match &self.0 {
            Backing::Kept(inner) => inner.lock().unwrap().sink = None,
            Backing::Read(source) => source.unwatch(),
        }
    }
}
