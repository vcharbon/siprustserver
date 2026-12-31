//! What one call's endpoints saw on the wire, as the facts its outcome record
//! states: fed by the call's [`WireTap`], every datagram its caller and its
//! callee legs sent or had delivered.
//!
//! The facts are sealed when the call's verdict resolves ([`CallWire::seal`]):
//! what the generator's own teardown of a failed call draws afterwards (a
//! CANCEL and its 487, a late final, a cleanup BYE) is not the call's
//! outcome. Of the teardown, the facts keep only whether a BYE released the
//! dialog. An in-dialog request other than a BYE still awaiting its final at
//! the seal is judged by its client transaction (RFC 3261 §17.1.2): a final
//! that arrives after the seal still settles it, and a non-2xx final to the
//! setup's INVITE after the seal still ends the early dialog it awaits on.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, Weak};

use scenario_harness::held::{in_arc, HeldBytes};
use scenario_harness::LossRefusal;
use sip_clock::Clock;
use sip_message::header::{cause_key, retry_after_seconds};
use sip_message::sip_str::SipStr;
use sip_message::sniff::{header_value, header_values, session_description, Identity};

use crate::loss_store::LossStore;
use crate::mux::{Datagram, Dir, Lane, Side, WireTap};

mod finals;
mod held;
mod losses;
mod received;
mod stray;

use finals::{mark_setup_refused, note_lost_2xx, pending_key, settle_pending, unanswered, Request};
pub(crate) use finals::{Awaiting, Finals, Pending};
use losses::{relayed, retain, Answer, SentRequest, StoreView};
use received::note_request;
pub use received::{LegRequest, LEG_REQUESTS_MAX, LEG_REQUEST_BODY_MAX};

/// One failed in-dialog request the caller sent: its non-2xx final, or no
/// final at all (`code: None`).
#[derive(Debug, Clone, PartialEq)]
pub struct WireFailure {
    pub at_ms: i64,
    pub method: String,
    pub code: Option<u16>,
    /// On a call with a loss-fact store, the places the request's first copy
    /// and its final took in the store's order: what a refusal another side
    /// gave is read against ([`LossRefusal`]).
    pub(crate) placed: Option<(u64, u64)>,
    /// The digest of the request's body ([`sip_message::body_digest`]), `None`
    /// for none: which of the side's requests a refusal met.
    pub body: Option<u64>,
}

/// The longest header value the facts keep ([`LegFacts::headers`], the
/// final's Server and User-Agent).
pub const LEG_HEADER_VALUE_MAX: usize = 128;

/// The distinct in-dialog finals a side's facts keep ([`LegFacts::sent_finals`]).
pub const SENT_FINALS_MAX: usize = 16;

/// Note the in-dialog final `(method, code)` a side sent, once.
fn note_sent_final(sent: &mut Vec<(String, u16)>, method: &str, code: u16) {
    let known = sent.iter().any(|(m, c)| m == method && *c == code);
    if !known && sent.len() < SENT_FINALS_MAX {
        sent.push((method.to_string(), code));
    }
}

/// What one callee leg did with the INVITE that opened it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LegFacts {
    pub role: String,
    /// The tags its setup named: each initial INVITE's From, the To of each
    /// response the leg sent the one that opened it.
    pub(crate) setup_tags: Vec<String>,
    /// The Call-ID of each initial INVITE the leg took.
    pub(crate) setup_call_ids: Vec<String>,
    /// The Call-ID of the INVITE that opened the leg.
    pub call_id: Option<String>,
    /// The first value of each header the record names
    /// ([`CallWire::with_leg_headers`]) the opening INVITE carried, in the
    /// order named, each cut to [`LEG_HEADER_VALUE_MAX`] bytes.
    pub headers: Vec<(String, String)>,
    /// The CSeq number of the INVITE that opened the leg.
    pub(crate) invite_cseq: Option<u32>,
    /// The final the leg sent to its INVITE.
    pub final_code: Option<u16>,
    /// When the leg sent that final.
    pub final_at_ms: Option<i64>,
    /// An 18x with a session description went out before the final.
    pub early_media: bool,
    /// A CANCEL reached the leg.
    pub cancelled: bool,
    /// The in-dialog requests the leg received, a retransmission once, the
    /// first [`LEG_REQUESTS_MAX`].
    pub received: Vec<LegRequest>,
    /// The leg's own in-dialog requests answered with a non-2xx final.
    pub failures: Vec<WireFailure>,
    /// The in-dialog finals the leg sent (method, code), each once, the
    /// first [`SENT_FINALS_MAX`]: refusals the leg's own UA authored.
    pub sent_finals: Vec<(String, u16)>,
    /// The leg's own in-dialog requests awaiting a final, by CSeq number:
    /// their method and when they were first sent.
    pub(crate) pending: Pending,
    pub(crate) finals: Finals,
}

impl LegFacts {
    /// The leg's own in-dialog requests other than a BYE that never drew a
    /// final, as failures without a code, in the order they were sent.
    pub fn unanswered(&self) -> Vec<WireFailure> {
        unanswered(&self.pending, &self.finals)
    }
}

/// The caller's facts, and each callee leg's, in the order the legs opened.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct WireFacts {
    /// The Call-ID of the caller's first INVITE.
    pub call_id: Option<String>,
    /// The tags the responses to the caller's setup named in their To: the
    /// peer's on each of its dialogs.
    pub(crate) setup_tags: Vec<String>,
    pub(crate) invite_cseq: Option<u32>,
    pub started_at_ms: Option<i64>,
    /// The first 100 Trying to the INVITE.
    pub trying_at_ms: Option<i64>,
    pub first_provisional_at_ms: Option<i64>,
    pub setup_ended_at_ms: Option<i64>,
    pub answered_at_ms: Option<i64>,
    pub final_code: Option<u16>,
    /// A non-2xx final to the caller's INVITE reached her, or was lost on its
    /// way, and she has not ACKed it yet: what she sends now left before she
    /// took it.
    pub(crate) refusal_unacked: bool,
    /// The final's cause key (`<protocol>;cause=<n>`), when the first value
    /// of its Reason header states one.
    pub final_cause: Option<String>,
    /// The delta-seconds of the final's Retry-After, when it carried one.
    pub final_retry_after_s: Option<u32>,
    /// The final's Server header value, cut to [`LEG_HEADER_VALUE_MAX`].
    pub final_server: Option<String>,
    /// The final's User-Agent header value, cut to [`LEG_HEADER_VALUE_MAX`].
    pub final_user_agent: Option<String>,
    /// The in-dialog finals the caller sent (method, code), each once, the
    /// first [`SENT_FINALS_MAX`]: refusals the caller's own UA authored.
    pub sent_finals: Vec<(String, u16)>,
    pub early_media: bool,
    /// The caller sent a CANCEL before the verdict resolved.
    pub cancelled: bool,
    /// The caller's BYE and the final it drew (`Some(None)`: sent, no final).
    pub bye: Option<Option<u16>>,
    /// The caller received a BYE, and the final it answered it with.
    pub bye_received: Option<Option<u16>>,
    /// When the caller received its first BYE before the verdict.
    pub bye_received_at_ms: Option<i64>,
    /// An in-dialog request or the BYE drew a 481: the dialog was gone.
    pub saw_481: bool,
    /// The in-dialog requests the caller received, a retransmission once, the
    /// first [`LEG_REQUESTS_MAX`].
    pub received: Vec<LegRequest>,
    /// In-dialog requests answered with a non-2xx final.
    pub failures: Vec<WireFailure>,
    /// Each callee leg opened, with no room for more: most calls open one.
    pub legs: Vec<LegFacts>,
    /// The caller's in-dialog requests awaiting a final, by CSeq number: their
    /// method and when they were first sent.
    pub(crate) pending: Pending,
    pub(crate) finals: Finals,
    /// The verdict resolved: the facts no longer change.
    pub(crate) sealed: bool,
    /// How many of the caller's failures the seal found: those after it are
    /// the finals of requests it left pending.
    pub(crate) failures_at_seal: usize,
    /// After the verdict, the generator's teardown BYE drew a 2xx.
    pub teardown_released: bool,
    /// The headers each leg's opening INVITE is read for
    /// ([`LegFacts::headers`]).
    pub(crate) leg_headers: Arc<[String]>,
    /// The facts were excused ([`CallWire::excuse`]).
    pub(crate) excused: bool,
    /// The copies of the call's datagrams the loss model dropped.
    pub lost_copies: u64,
    /// The copies of the call's datagrams the network held back.
    pub held_copies: u64,
    /// When each message of the call crossed one of its sides, where it is asked for
    /// ([`CallWire::with_instants`]).
    pub crossed_at_ms: Option<Vec<i64>>,
}

impl WireFacts {
    /// The caller's in-dialog requests other than the BYE that never drew a
    /// final, as failures without a code, in the order they were sent.
    pub fn unanswered(&self) -> Vec<WireFailure> {
        unanswered(&self.pending, &self.finals)
    }

    /// Whether an in-dialog request other than a BYE, the caller's or a
    /// callee leg's, still awaits its final.
    pub fn awaits_finals(&self) -> bool {
        let awaits = |pending: &Pending| pending.values().any(|a| a.method != "BYE");
        awaits(&self.pending) || self.legs.iter().any(|l| awaits(&l.pending))
    }
}

/// A call's wire observer: hand [`tap`](Self::tap) to its mux network,
/// [`seal`](Self::seal) it when the verdict resolves, read
/// [`facts`](Self::facts) when the call is done.
///
/// Lock order: the facts, then the call's loss-fact store, which tells the
/// facts each lost copy with its own lock released.
#[derive(Clone)]
pub struct CallWire {
    clock: Clock,
    facts: Arc<Mutex<WireFacts>>,
    losses: StoreView,
}

impl CallWire {
    pub fn new(clock: Clock) -> Self {
        Self { clock, facts: Arc::default(), losses: StoreView::default() }
    }

    /// Judge the finals the call's losses may explain against `store`, the
    /// call's loss-fact store, from now on.
    pub(crate) fn read_losses_from(&self, store: Weak<LossStore>) {
        self.losses.set(store);
    }

    /// The facts read each callee leg's opening INVITE for the first value of
    /// each header in `names` ([`LegFacts::headers`]).
    pub fn with_leg_headers(self, names: Arc<[String]>) -> Self {
        self.facts.lock().unwrap().leg_headers = names;
        self
    }

    /// The facts say when each message crossed, those past the verdict too.
    pub fn with_instants(self) -> Self {
        self.facts.lock().unwrap().crossed_at_ms = Some(Vec::new());
        self
    }

    /// The tap the call's mux network feeds.
    pub fn tap(&self) -> WireTap {
        let (clock, facts, view) = (self.clock.clone(), self.facts.clone(), self.losses.clone());
        Arc::new(move |lane, peer, dir, d| {
            let now = clock.now_ms();
            let crossed = Crossed { lane, peer, at: view.place(), view: &view, raw: d.raw() };
            let mut f = facts.lock().unwrap();
            f.crossed_at_ms.iter_mut().for_each(|instants| instants.push(now));
            match lane.side() {
                Side::Caller if f.caller_stray(dir, d.id()) => {}
                Side::Caller => {
                    f.on_caller(dir, d, now, &crossed);
                    f.caller_setup(dir, d);
                }
                Side::Leg(role) if f.leg_stray(role, dir, d.id()) => {}
                Side::Leg(role) => {
                    f.on_leg(role, dir, d, now, &crossed);
                    f.leg_setup(role, dir, d);
                }
            }
        })
    }

    /// The call's verdict resolved: freeze the setup facts.
    pub fn seal(&self) {
        let mut f = self.facts.lock().unwrap();
        if !f.sealed {
            f.sealed = true;
            f.failures_at_seal = f.failures.len();
        }
    }

    /// Whether an in-dialog request other than a BYE still awaits its final
    /// ([`WireFacts::awaits_finals`]).
    pub fn awaits(&self) -> bool {
        self.facts.lock().unwrap().awaits_finals()
    }

    /// Whether the caller's setup was answered with a 2xx.
    pub(crate) fn answered(&self) -> bool {
        self.facts.lock().unwrap().answered_at_ms.is_some()
    }

    /// The loss model dropped the copy `d` on its way to `side`: one more
    /// lost copy, and an in-dialog request the side was still sent, which a
    /// 487 may answer as relayed toward it, a 2xx its re-INVITE was, or the
    /// refusal of the caller's setup. The call's loss-fact store tells each
    /// lost copy as it is lost.
    pub(crate) fn lost(&self, side: Side<'_>, dir: Dir, d: &Datagram<'_>) {
        let mut facts = self.facts.lock().unwrap();
        let f = &mut *facts;
        f.lost_copies += 1;
        if dir != Dir::In {
            return;
        }
        let (id, now) = (d.id(), self.clock.now_ms());
        let refuses_setup = matches!(side, Side::Caller)
            && f.setup_ended_at_ms.is_none()
            && id.status.is_some_and(|code| code >= 300)
            && f.answers_setup(id);
        if refuses_setup {
            f.setup_refused(now);
        }
        let (pending, finals) = match side {
            Side::Caller => (&mut f.pending, &mut f.finals),
            Side::Leg(role) => match f.legs.iter_mut().find(|l| l.role == role) {
                Some(leg) => (&mut leg.pending, &mut leg.finals),
                None => return,
            },
        };
        match (id.status, id.method, id.cseq) {
            (Some(_), ..) => note_lost_2xx(pending, id, now),
            (None, Some(method), Some(cseq)) if in_dialog(method, id) => {
                finals.took(method, cseq, now)
            }
            _ => {}
        }
    }

    /// The network held back a copy of one of the call's datagrams. The
    /// call's loss-fact store tells each held copy as it is held.
    pub(crate) fn held(&self) {
        self.facts.lock().unwrap().held_copies += 1;
    }

    /// Forget the in-dialog failures the `refusals` explain, relayed: a UA
    /// of the call refused a request the call's losses explain, and the
    /// system under test may have relayed that refusal to another side
    /// ([`rfc_rules::loss::relayed_refusal`]). The dialog stays read as gone
    /// while a 481 failure from before the seal stays. The facts are excused
    /// once: a refusal excuses one failure per pass, so a later call changes
    /// nothing.
    pub fn excuse(&self, refusals: &[LossRefusal]) {
        let mut f = self.facts.lock().unwrap();
        if std::mem::replace(&mut f.excused, true) {
            return;
        }
        let kept = relayed(&f.failures, None, refusals);
        let before_seal = if f.sealed { f.failures_at_seal } else { f.failures.len() };
        let gone = f.failures.iter().zip(&kept).take(before_seal);
        let dialog_gone = gone.into_iter().any(|(w, k)| *k && w.code == Some(481));
        f.saw_481 &= dialog_gone;
        retain(&mut f.failures, &kept);
        for leg in &mut f.legs {
            let kept = relayed(&leg.failures, Some(&leg.role), refusals);
            retain(&mut leg.failures, &kept);
        }
    }

    /// The facts seen so far.
    pub fn facts(&self) -> WireFacts {
        self.facts.lock().unwrap().clone()
    }

    /// The heap bytes of the facts every clone shares, an estimate
    /// ([`scenario_harness::held`]).
    pub fn held_bytes(&self) -> usize {
        let CallWire { clock: _, facts, losses: _ } = self;
        in_arc::<Mutex<WireFacts>>(facts.lock().unwrap().held_bytes())
    }
}

/// One datagram as an endpoint of the call crossed it: the endpoint's lane,
/// the peer at the other end, the place its copy takes in the call's
/// loss-fact store, and its bytes.
struct Crossed<'a> {
    lane: &'a Lane,
    peer: SocketAddr,
    at: u64,
    view: &'a StoreView,
    raw: &'a [u8],
}

impl<'a> Crossed<'a> {
    /// `d`, the final `code` this crossing took.
    fn answer(&'a self, code: u16, d: &'a Datagram<'a>) -> Answer<'a> {
        let Crossed { lane, peer, at, view, raw: _ } = *self;
        Answer { code, d, lane, peer, at, view }
    }

    /// `id`, an in-dialog request a side sent at `now`, as an overtaker of
    /// the side's requests awaiting a final in `pending`: `None` while none
    /// awaits one, and on a call whose loss model loses nothing, where no
    /// loss explains a refusal behind it.
    fn overtaker(&self, id: &Identity<'_>, pending: &Pending, now: i64) -> Option<SentRequest> {
        if pending.is_empty() || !self.view.lossy() {
            return None;
        }
        Some(SentRequest {
            to_tag: id.to_tag?.to_string(),
            cseq: id.cseq?,
            method: id.method?.to_string(),
            branch: id.branch.map(str::to_string),
            sent_at: now,
            placed: self.at,
        })
    }

    /// The request `method` this crossing sent first, awaiting its final.
    fn awaiting(&self, method: &str, now: i64) -> Awaiting {
        let (method, placed) = (method.to_string(), self.at);
        let body = sip_message::sniff::body(self.raw).and_then(sip_message::body_digest);
        Awaiting {
            method,
            sent_at: now,
            placed,
            setup_refused: false,
            body,
            lost_2xx_ms: Vec::new(),
        }
    }
}

/// The first value of each header of `names` that `raw` carries, cut to
/// [`LEG_HEADER_VALUE_MAX`] bytes.
fn leg_headers(names: &[String], raw: &[u8]) -> Vec<(String, String)> {
    names.iter().filter_map(|n| header_value(raw, n).map(|v| (n.clone(), cut_value(v)))).collect()
}

/// `v` cut to [`LEG_HEADER_VALUE_MAX`] bytes, on a character boundary.
fn cut_value(mut v: String) -> String {
    if v.len() > LEG_HEADER_VALUE_MAX {
        let at = (0..=LEG_HEADER_VALUE_MAX).rev().find(|&i| v.is_char_boundary(i));
        v.truncate(at.unwrap_or(0));
    }
    v
}

/// Whether `raw` carries a session description.
fn has_sdp(raw: &[u8]) -> bool {
    session_description(raw).is_some()
}

/// Whether the request `id` is out of any dialog: its To has no tag.
fn untagged(id: &Identity<'_>) -> bool {
    id.to_tag.is_none_or(str::is_empty)
}

/// Whether the request `method` (`id`) is an in-dialog request that takes a
/// final of its own: tagged, neither an ACK nor a CANCEL.
fn in_dialog(method: &str, id: &Identity<'_>) -> bool {
    !matches!(method, "ACK" | "CANCEL") && !untagged(id)
}

impl WireFacts {
    fn on_caller(&mut self, dir: Dir, d: &Datagram<'_>, now: i64, crossed: &Crossed<'_>) {
        let id = d.id();
        let (Some(method), Some(cseq)) = (id.cseq_method, id.cseq) else {
            return;
        };
        if self.sealed {
            self.caller_after_seal(dir, d, now, crossed);
            return;
        }
        match (dir, id.status) {
            (Dir::Out, None) => self.caller_sent(method, cseq, id, (now, crossed)),
            (Dir::In, Some(code)) => {
                if self.answers_setup(id) {
                    self.setup_response(code, d.raw(), now);
                } else if code >= 200 {
                    self.in_dialog_final(id, &crossed.answer(code, d), now);
                }
            }
            (Dir::In, None) => {
                if in_dialog(method, id) {
                    self.finals.took(method, cseq, now);
                }
                if id.method == Some("BYE") {
                    self.bye_received.get_or_insert(None);
                    self.bye_received_at_ms.get_or_insert(now);
                    if self.finals.bye(&mut self.failures, false, cseq, now) {
                        self.bye_elsewhere(None, now);
                    }
                }
                note_request(&mut self.received, d, now);
            }
            (Dir::Out, Some(code)) if code >= 200 => {
                if method == "BYE" {
                    self.bye_received = Some(Some(code));
                }
                note_sent_final(&mut self.sent_finals, method, code);
            }
            _ => {}
        }
    }

    /// Whether `id` is a response to the INVITE of the caller's current
    /// setup attempt.
    fn answers_setup(&self, id: &Identity<'_>) -> bool {
        id.cseq_method == Some("INVITE")
            && id.cseq.is_some_and(|cseq| self.invite_cseq == Some(cseq))
            && id.call_id == self.call_id.as_deref()
    }

    /// What the caller crosses after the seal, `d` at `now`: whether the
    /// teardown released the dialog, the finals of the requests the seal
    /// left pending, and, when no final to the setup's INVITE came before the
    /// seal, a non-2xx one, which ends the early dialogs those requests await
    /// on.
    fn caller_after_seal(&mut self, dir: Dir, d: &Datagram<'_>, now: i64, crossed: &Crossed<'_>) {
        let id = d.id();
        let bye_ok =
            id.cseq_method == Some("BYE") && id.status.is_some_and(|c| (200..300).contains(&c));
        self.teardown_released |= bye_ok;
        let (Dir::In, Some(code)) = (dir, id.status) else { return };
        if code >= 300 && self.setup_ended_at_ms.is_none() && self.answers_setup(id) {
            mark_setup_refused(&mut self.pending);
            self.finals.setup_refused(&mut self.failures, now);
        }
        let side = (&mut self.pending, &mut self.failures, &mut self.finals);
        if let Some(key) = pending_key(id) {
            settle_pending(side, key, &crossed.answer(code, d), now);
        }
    }

    fn caller_sent(
        &mut self,
        method: &str,
        cseq: u32,
        id: &Identity<'_>,
        (now, crossed): (i64, &Crossed<'_>),
    ) {
        let initial = method == "INVITE" && untagged(id);
        match method {
            "INVITE" if self.started_at_ms.is_none() => {
                self.call_id = id.call_id.map(str::to_string);
                self.started_at_ms = Some(now);
                self.invite_cseq = Some(cseq);
            }
            "INVITE" if self.invite_cseq == Some(cseq) => {}
            // A new initial INVITE on the call's Call-ID (a 401/407/422 retry)
            // is the setup again.
            "INVITE" if initial && id.call_id == self.call_id.as_deref() => {
                self.restart_setup(cseq)
            }
            "ACK" => self.refusal_unacked &= self.invite_cseq != Some(cseq),
            "CANCEL" => self.cancelled = true,
            _ => {
                if method == "BYE" {
                    self.bye.get_or_insert(None);
                    if self.finals.bye(&mut self.failures, true, cseq, now) {
                        self.bye_elsewhere(None, now);
                    }
                }
                let overtaker = crossed.overtaker(id, &self.pending, now);
                self.finals.sent(&mut self.failures, (method, cseq), overtaker, now);
                if let Some(key) = pending_key(id).filter(|_| !untagged(id)) {
                    let setup_refused = self.refusal_unacked;
                    let sent = || Awaiting { setup_refused, ..crossed.awaiting(method, now) };
                    self.pending.entry(key).or_insert_with(sent);
                }
            }
        }
    }

    /// Forget the previous attempt's setup facts; the call's start stays.
    fn restart_setup(&mut self, cseq: u32) {
        self.invite_cseq = Some(cseq);
        self.trying_at_ms = None;
        self.first_provisional_at_ms = None;
        self.setup_ended_at_ms = None;
        self.answered_at_ms = None;
        self.final_code = None;
        self.refusal_unacked = false;
        self.final_cause = None;
        self.final_retry_after_s = None;
        self.final_server = None;
        self.final_user_agent = None;
        self.early_media = false;
    }

    fn setup_response(&mut self, code: u16, raw: &[u8], now: i64) {
        if self.setup_ended_at_ms.is_some() {
            return;
        }
        if code < 200 {
            // 100 Trying is the next hop's own acknowledgement (RFC 3261
            // §8.2.6.1): the setup's progress starts at the first other one.
            if code > 100 {
                self.first_provisional_at_ms.get_or_insert(now);
                self.early_media |= has_sdp(raw);
            } else {
                self.trying_at_ms.get_or_insert(now);
            }
            return;
        }
        self.setup_ended_at_ms = Some(now);
        self.final_code = Some(code);
        self.final_server = header_value(raw, "Server").map(cut_value);
        self.final_user_agent = header_value(raw, "User-Agent").map(cut_value);
        if code < 300 {
            self.answered_at_ms = Some(now);
        } else {
            self.setup_refused(now);
            self.final_cause =
                cause_key(header_values(raw, "Reason").into_iter().map(SipStr::from));
            self.final_retry_after_s = retry_after_seconds(
                header_values(raw, "Retry-After").into_iter().map(SipStr::from),
            );
        }
    }

    /// A non-2xx final to the caller's INVITE came at `now`, taken or lost on
    /// its way: it ended the INVITE's early dialogs at the peer (RFC 3261
    /// §12.3), and she has not ACKed it.
    fn setup_refused(&mut self, now: i64) {
        self.refusal_unacked = true;
        mark_setup_refused(&mut self.pending);
        self.finals.setup_refused(&mut self.failures, now);
    }

    fn in_dialog_final(&mut self, id: &Identity<'_>, answer: &Answer<'_>, now: i64) {
        let Some(key) = pending_key(id) else { return };
        let Some(awaiting) = self.pending.remove(&key) else { return };
        if awaiting.method == "BYE" {
            self.bye = Some(Some(answer.code));
        }
        let req = Request::awaited(key.1, &awaiting);
        if self.finals.judge(&mut self.failures, &req, answer, now) {
            self.saw_481 |= answer.code == 481;
        }
        if self.pending.is_empty() {
            self.finals.settled();
        }
    }

    fn on_leg(&mut self, role: &str, dir: Dir, d: &Datagram<'_>, now: i64, crossed: &Crossed<'_>) {
        let id = d.id();
        let opened = self.legs.iter().position(|l| l.role == role);
        if self.sealed {
            if let Some(i) = opened {
                self.legs[i].after_seal(dir, d, now, crossed);
            }
            return;
        }
        match (dir, id.status, opened) {
            (Dir::In, None, None) => {
                if id.method == Some("INVITE") && untagged(id) {
                    let (role, invite_cseq) = (role.to_string(), id.cseq);
                    let call_id = id.call_id.map(str::to_string);
                    let headers = leg_headers(&self.leg_headers, d.raw());
                    let opened =
                        LegFacts { role, invite_cseq, call_id, headers, ..LegFacts::default() };
                    self.legs.reserve_exact(1);
                    self.legs.push(opened);
                }
            }
            (Dir::In, None, Some(i)) if id.method == Some("CANCEL") => {
                self.legs[i].cancelled = true;
            }
            (Dir::In, None, Some(i)) => {
                let leg = &mut self.legs[i];
                if let (Some(method), Some(cseq)) = (id.method, id.cseq) {
                    if in_dialog(method, id) {
                        leg.finals.took(method, cseq, now);
                    }
                }
                let new_bye = match (id.method, id.cseq) {
                    (Some("BYE"), Some(cseq)) => {
                        leg.finals.bye(&mut leg.failures, false, cseq, now)
                    }
                    _ => false,
                };
                note_request(&mut leg.received, d, now);
                if new_bye {
                    self.bye_elsewhere(Some(i), now);
                }
            }
            (Dir::Out, None, Some(i)) => {
                if self.legs[i].sent_request(id, now, crossed) {
                    self.bye_elsewhere(Some(i), now);
                }
            }
            (Dir::In, Some(code), Some(i)) => {
                self.legs[i].own_final(id, &crossed.answer(code, d), now)
            }
            (Dir::Out, Some(code), Some(i))
                if code >= 200 && !self.legs[i].opened_by(id) && id.cseq_method.is_some() =>
            {
                let method = id.cseq_method.unwrap_or_default();
                note_sent_final(&mut self.legs[i].sent_finals, method, code);
            }
            (Dir::Out, Some(code), Some(i)) if id.cseq_method == Some("INVITE") => {
                let leg = &mut self.legs[i];
                if leg.final_code.is_some() {
                    return;
                }
                if code >= 200 {
                    leg.final_code = Some(code);
                    leg.final_at_ms = Some(now);
                    if code >= 300 {
                        mark_setup_refused(&mut leg.pending);
                        leg.finals.setup_refused(&mut leg.failures, now);
                    }
                } else {
                    leg.early_media |= code > 100 && has_sdp(d.raw());
                }
            }
            _ => {}
        }
    }

    /// A BYE first left or reached side `side` (`None`: the caller) at `now`:
    /// every other side's finals learn it, with the requests that side was
    /// sent ([`Finals::other_bye`]).
    fn bye_elsewhere(&mut self, side: Option<usize>, now: i64) {
        let took = match side {
            None => self.finals.requests_taken(),
            Some(i) => self.legs[i].finals.requests_taken(),
        };
        if side.is_some() {
            self.finals.other_bye(&mut self.failures, took.clone(), now);
        }
        for (i, leg) in self.legs.iter_mut().enumerate() {
            if side != Some(i) {
                leg.finals.other_bye(&mut leg.failures, took.clone(), now);
            }
        }
    }
}

impl LegFacts {
    /// Whether `id` is a response to the INVITE that opened the leg.
    fn opened_by(&self, id: &Identity<'_>) -> bool {
        id.cseq_method == Some("INVITE") && id.cseq.is_some() && id.cseq == self.invite_cseq
    }

    /// What the leg crosses after the seal, `d` at `now`: the finals of its
    /// requests the seal left pending, and, when it sent no final to the
    /// INVITE that opened it before the seal, a non-2xx one it sends, which
    /// ends the early dialogs those requests await on.
    fn after_seal(&mut self, dir: Dir, d: &Datagram<'_>, now: i64, crossed: &Crossed<'_>) {
        let id = d.id();
        let Some(code) = id.status else { return };
        let to_invite = id.cseq_method == Some("INVITE")
            && id.cseq.is_some_and(|cseq| self.invite_cseq == Some(cseq));
        match dir {
            Dir::Out if code >= 300 && to_invite && self.final_code.is_none() => {
                mark_setup_refused(&mut self.pending);
                self.finals.setup_refused(&mut self.failures, now);
            }
            Dir::Out => {}
            Dir::In => {
                let side = (&mut self.pending, &mut self.failures, &mut self.finals);
                if let Some(key) = pending_key(id) {
                    settle_pending(side, key, &crossed.answer(code, d), now);
                }
            }
        }
    }

    /// An in-dialog request the leg sent (ACK and CANCEL aside), first
    /// sending. Returns whether it is a BYE the leg had not sent before.
    fn sent_request(&mut self, id: &Identity<'_>, now: i64, crossed: &Crossed<'_>) -> bool {
        let (Some(method), Some(cseq)) = (id.method, id.cseq) else { return false };
        if method == "ACK" || method == "CANCEL" || untagged(id) {
            return false;
        }
        let new_bye = method == "BYE" && self.finals.bye(&mut self.failures, true, cseq, now);
        let overtaker = crossed.overtaker(id, &self.pending, now);
        self.finals.sent(&mut self.failures, (method, cseq), overtaker, now);
        if let Some(key) = pending_key(id) {
            self.pending.entry(key).or_insert_with(|| crossed.awaiting(method, now));
        }
        new_bye
    }

    /// A final to one of the leg's own in-dialog requests.
    fn own_final(&mut self, id: &Identity<'_>, answer: &Answer<'_>, now: i64) {
        let Some(key) = pending_key(id).filter(|_| answer.code >= 200) else { return };
        let Some(awaiting) = self.pending.remove(&key) else { return };
        self.finals.judge(&mut self.failures, &Request::awaited(key.1, &awaiting), answer, now);
        if self.pending.is_empty() {
            self.finals.settled();
        }
    }
}

#[cfg(test)]
#[path = "wire_tests.rs"]
mod tests;
