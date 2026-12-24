//! Which subscriptions a view's dialogs carry (RFC 6665, RFC 3515): who
//! opened each, which NOTIFY names which, and where each ended; the walk the
//! rules read that need to know a subscription exists. Its reading of the
//! view's requests (their copies, their finals, which one a taker passed on,
//! which dialogs the view saw formed) serves the INFO family too.
//!
//! **A subscription is open from its request**, a REFER (RFC 3515 §2.4.4) or a
//! SUBSCRIBE, sent or taken: its NOTIFY may arrive before the request's 2xx.
//! A non-2xx final, or a 2xx to a REFER stating `Refer-Sub: false` (RFC 4488
//! §4), shows it was never formed. A REFER requiring `nosub` or `explicitsub`
//! opens none (RFC 7614 §4.3, §5.3: the accepting element MUST NOT create an
//! implicit subscription). It ends at a NOTIFY stating `terminated`, or at a
//! final to one of its NOTIFYs that RFC 6665 §4.2.2 has the notifier remove
//! it on. A terminated NOTIFY its subscriber refused with any other error
//! (a 500 behind a later CSeq, a 491) ended nothing: its report may leave
//! again.
//!
//! **A NOTIFY names a subscription** of its own Call-ID whose subscriber's tag
//! is the NOTIFY's To tag and whose notifier's tag, where the request carried
//! one, is its From tag; its Event package is the subscription's, and its `id`
//! the REFER's CSeq number or the SUBSCRIBE's own `id`. A NOTIFY with no `id`
//! names the first REFER its subscriber sent on the dialog (RFC 3515 §2.4.6).
//! The key is the dialog, never a socket: on a relayed REFER each hop's
//! sender holds the subscription of that hop, and a proxy's two hops share
//! one.
//!
//! **A proxy's copy of a request is that request again.** A copy with the
//! Call-ID, bottom Via (sent-by and branch), CSeq number and method of an
//! earlier one is the same request forwarded (RFC 3261 §16.6): it opens,
//! names and ends nothing of its own. The first copy is the first in view
//! order, which is wire order on a live view or one vantage's capture; a view
//! merged from captures that carries a forwarded copy first reads the
//! forwarder as the request's sender. Each copy keeps its own final; the copy
//! whose final came first is the one its answerer took, since a forwarder
//! passes an answer back after taking it.
//!
//! **A dialog whose creation the view did not witness** (a capture that
//! starts mid-call) holds no subscription the view can know: its dialog-forming
//! request, sent with no To tag, is missing.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

use sip_message::header::SentBy;
use sip_message::sniff;

use crate::wire::{Msg, WireView};

use super::correlation::Parties;

/// The finals to one of its NOTIFYs on which RFC 6665 §4.2.2 has the notifier
/// remove the subscription.
pub const ENDING_FINALS: [u16; 13] =
    [404, 405, 410, 416, 480, 481, 482, 483, 484, 485, 489, 501, 604];

/// The option tags of a REFER that asks for no implicit subscription (RFC
/// 7614 §4.3, §5.3).
const NO_IMPLICIT_SUBSCRIPTION: [&str; 2] = ["explicitsub", "nosub"];

/// The Event of `head` as a relay carries it: every part but its `id`, which
/// a relay restates as the CSeq of the REFER on its own dialog (RFC 3515
/// §2.4.6), or its rows as written where it does not read.
pub(crate) fn carried_event(head: &[u8]) -> Result<String, Vec<String>> {
    sniff::event(head)
        .map(|event| event.without_param("id").to_string())
        .ok_or_else(|| sniff::header_values(head, "Event"))
}

/// Why a subscription stopped existing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    /// Its request drew a non-2xx final, or a 2xx stating `Refer-Sub:
    /// false`: it was never formed. The index is that final's.
    NeverFormed(usize),
    /// A NOTIFY stating `terminated`, or an ending final to one of its
    /// NOTIFYs. The index is that message's.
    Ended(usize),
}

impl End {
    /// The index of the message that ended it.
    pub(crate) fn at(self) -> usize {
        match self {
            End::NeverFormed(at) | End::Ended(at) => at,
        }
    }
}

/// One subscription the view's REFERs and SUBSCRIBEs opened.
#[derive(Debug)]
pub(crate) struct Subscription<'m> {
    /// Index of the request that opened it.
    pub(crate) request: usize,
    /// Its Event package: `refer` for a REFER's.
    package: String,
    /// The `id` its NOTIFYs carry: a REFER's CSeq number, a SUBSCRIBE's own.
    id: Option<String>,
    /// A REFER the subscriber sent first on its dialog: a NOTIFY with no `id`
    /// names it.
    first_refer: bool,
    call: &'m str,
    subscriber_tag: &'m str,
    /// The notifier's tag, where the request carried a To tag.
    notifier_tag: Option<&'m str>,
    /// Index of the 2xx that accepted the request, the first one.
    pub(crate) accepted: Option<usize>,
    /// Index of the copy of the request that 2xx answered.
    pub(crate) accepted_copy: Option<usize>,
    /// Index of the first NOTIFY that named it.
    pub(crate) first_notify: Option<usize>,
    pub(crate) end: Option<End>,
}

impl Subscription<'_> {
    /// Whether it is a REFER's implicit subscription.
    pub(crate) fn is_refer(&self) -> bool {
        self.package == "refer"
    }

    /// Whether it stood when the message at `at` crossed: opened before it,
    /// and not ended before it (the NOTIFY that ends it still names it).
    fn open_at(&self, at: usize) -> bool {
        self.request < at && self.end.is_none_or(|end| end.at() >= at)
    }

    /// Whether the NOTIFY `notify`, whose Event row reads `event`, names it.
    fn named_by(&self, notify: &Msg, event: &sip_message::header::Event) -> bool {
        self.call == notify.call_id
            && notify.to_tag.as_deref() == Some(self.subscriber_tag)
            && self.notifier_tag.is_none_or(|t| notify.from_tag.as_deref() == Some(t))
            && event.is(&self.package)
            && match event.params().value("id") {
                Some(id) => self.id.as_deref() == Some(id),
                None => self.first_refer || (!self.is_refer() && self.id.is_none()),
            }
    }
}

/// `(Call-ID, From tag, To tag, package, id)`: the subscription a NOTIFY
/// names where the view witnessed no request that opened it.
type LooseKey<'m> = (&'m str, &'m str, &'m str, String, Option<String>);

/// `(Call-ID, bottom Via sent-by, its branch, CSeq number, method)`: what a
/// forwarder keeps of a request across hops.
type ForwardedKey<'m> = (&'m str, SentBy, String, u32, String);

/// The subscriptions of one view, and which NOTIFY names which.
pub(crate) struct SubscriptionReading<'m> {
    msgs: &'m [Msg],
    parties: Rc<Parties<'m>>,
    /// Request index → the index of the first final its taker sent.
    finals: BTreeMap<usize, usize>,
    /// The first copy of each forwarded request, by its [`ForwardedKey`].
    first_copy: HashMap<ForwardedKey<'m>, usize>,
    /// A later copy of a request → the index of its first copy.
    copy_of: BTreeMap<usize, usize>,
    /// A request's first copy → the indices of its later copies.
    copies: BTreeMap<usize, Vec<usize>>,
    pub(crate) subscriptions: Vec<Subscription<'m>>,
    /// Fresh NOTIFY index → the subscriptions it named, open or not.
    named: BTreeMap<usize, Vec<usize>>,
    /// Per NOTIFY naming no subscription: its [`LooseKey`], and the index of
    /// the first fresh NOTIFY of that key stating `terminated`.
    loose: BTreeMap<usize, LooseKey<'m>>,
    loose_ended: BTreeMap<LooseKey<'m>, usize>,
    /// `(Call-ID, tag)` of every request the view carried sent with no To tag:
    /// the dialogs whose creation it witnessed, by their creator's tag.
    formed: BTreeSet<(&'m str, &'m str)>,
    /// `(Call-ID, tag, tag)`, tags in order, of every dialog a tagged 1xx or
    /// 2xx showed, and the index of the first that did.
    shown: BTreeMap<(&'m str, &'m str, &'m str), usize>,
}

impl<'m> SubscriptionReading<'m> {
    pub(crate) fn of(wire: &WireView<'m>) -> Self {
        let msgs = wire.msgs;
        let sides = wire.sides();
        let index: HashMap<*const Msg, usize> =
            msgs.iter().enumerate().map(|(i, m)| (m as *const Msg, i)).collect();
        let mut seen = SubscriptionReading {
            msgs,
            parties: wire.parties().clone(),
            finals: BTreeMap::new(),
            first_copy: HashMap::new(),
            copy_of: BTreeMap::new(),
            copies: BTreeMap::new(),
            subscriptions: Vec::new(),
            named: BTreeMap::new(),
            loose: BTreeMap::new(),
            loose_ended: BTreeMap::new(),
            formed: BTreeSet::new(),
            shown: BTreeMap::new(),
        };
        for (at, msg) in msgs.iter().enumerate() {
            match msg.status() {
                Some(status) => {
                    let request = sides.request_of(msg).and_then(|r| index.get(&(r as *const Msg)));
                    seen.absorb_response(at, msg, status, request.copied());
                }
                None if !msg.repeat && !seen.forwarded(at, msg) => seen.absorb_request(at, msg),
                None => {}
            }
        }
        seen
    }

    /// Whether the request at `at` is a later copy of one the view carried
    /// earlier; notes it as one.
    fn forwarded(&mut self, at: usize, msg: &'m Msg) -> bool {
        let Some(origin) = msg.head.as_deref().and_then(sniff::bottom_via) else { return false };
        let Some(branch) = origin.branch else { return false };
        let method = msg.cseq_method.to_ascii_uppercase();
        let key = (msg.call_id.as_str(), origin.sent_by, branch, msg.cseq, method);
        let first = *self.first_copy.entry(key).or_insert(at);
        if first == at {
            return false;
        }
        self.copy_of.insert(at, first);
        self.copies.entry(first).or_default().push(at);
        true
    }

    /// The first copy of the request at `at`: itself unless a forwarder
    /// carried it there.
    pub(crate) fn first_copy(&self, at: usize) -> usize {
        self.copy_of.get(&at).copied().unwrap_or(at)
    }

    /// The copy of the request whose first copy is at `at` that its answerer
    /// took: the one whose final came first, else the last one.
    pub(crate) fn answered_copy(&self, at: usize) -> usize {
        let all = || std::iter::once(at).chain(self.copies.get(&at).into_iter().flatten().copied());
        all()
            .filter_map(|c| Some((self.final_to(c)?, c)))
            .min()
            .map_or_else(|| all().last().unwrap_or(at), |(_, c)| c)
    }

    fn absorb_request(&mut self, at: usize, msg: &'m Msg) {
        let call = msg.call_id.as_str();
        let Some(from_tag) = msg.from_tag.as_deref().filter(|t| !t.is_empty()) else { return };
        let to_tag = msg.to_tag.as_deref().filter(|t| !t.is_empty());
        if to_tag.is_none() {
            self.formed.insert((call, from_tag));
        }
        let Some(head) = msg.head.as_deref() else { return };
        if msg.is_request("NOTIFY") {
            let Some(event) = sniff::event(head) else { return };
            let named: Vec<usize> = (0..self.subscriptions.len())
                .filter(|&s| self.subscriptions[s].named_by(msg, &event))
                .collect();
            let terminated =
                sniff::subscription_state(head).is_some_and(|state| state.is("terminated"));
            for &s in &named {
                let sub = &mut self.subscriptions[s];
                if sub.first_notify.is_none() && sub.request < at {
                    sub.first_notify = Some(at);
                }
                if terminated && sub.open_at(at) {
                    sub.end = Some(End::Ended(at));
                }
            }
            if named.is_empty() {
                if let Some(to_tag) = to_tag {
                    let id = event.params().value("id").map(str::to_string);
                    let key = (call, from_tag, to_tag, event.token().to_string(), id);
                    if terminated {
                        self.loose_ended.entry(key.clone()).or_insert(at);
                    }
                    self.loose.insert(at, key);
                }
            }
            self.named.insert(at, named);
            return;
        }
        let (package, id) = if msg.is_request("REFER") {
            let tags = sniff::option_tags(head, "require");
            if tags
                .iter()
                .any(|t| NO_IMPLICIT_SUBSCRIPTION.iter().any(|n| t.eq_ignore_ascii_case(n)))
            {
                return;
            }
            ("refer".to_string(), Some(msg.cseq.to_string()))
        } else if msg.is_request("SUBSCRIBE") {
            let Some(event) = sniff::event(head) else { return };
            (event.token().to_string(), event.params().value("id").map(str::to_string))
        } else {
            return;
        };
        let same_usage = |s: &Subscription<'_>| {
            s.call == call && s.subscriber_tag == from_tag && s.notifier_tag == to_tag
        };
        let first_refer =
            package == "refer" && !self.subscriptions.iter().any(|s| s.is_refer() && same_usage(s));
        let refreshes = package != "refer"
            && self
                .subscriptions
                .iter()
                .any(|s| same_usage(s) && s.package == package && s.id == id && s.open_at(at));
        if refreshes {
            return;
        }
        self.subscriptions.push(Subscription {
            request: at,
            package,
            id,
            first_refer,
            call,
            subscriber_tag: from_tag,
            notifier_tag: to_tag,
            accepted: None,
            accepted_copy: None,
            first_notify: None,
            end: None,
        });
    }

    fn absorb_response(&mut self, at: usize, msg: &'m Msg, status: u16, request: Option<usize>) {
        if let (Some(from), Some(to)) = (msg.from_tag.as_deref(), msg.to_tag.as_deref()) {
            if (101..300).contains(&status) && !from.is_empty() && !to.is_empty() {
                let (a, b) = if from <= to { (from, to) } else { (to, from) };
                self.shown.entry((msg.call_id.as_str(), a, b)).or_insert(at);
            }
        }
        let Some(copy) = request.filter(|_| status >= 200 && !msg.repeat) else { return };
        if self.finals.contains_key(&copy) {
            return;
        }
        self.finals.insert(copy, at);
        let request = self.first_copy(copy);
        if let Some(sub) = self.subscriptions.iter_mut().find(|s| s.request == request) {
            let declined = (200..300).contains(&status)
                && sub.is_refer()
                && msg.head.as_deref().and_then(sniff::refer_sub).is_some_and(|r| r.is("false"));
            if status >= 300 || declined {
                sub.end.get_or_insert(End::NeverFormed(at));
            } else if sub.accepted.is_none() {
                sub.accepted = Some(at);
                sub.accepted_copy = Some(copy);
            }
            return;
        }
        let ending = ENDING_FINALS.contains(&status);
        let refused = status >= 300 && !ending;
        for &s in self.named.get(&request).into_iter().flatten() {
            let sub = &mut self.subscriptions[s];
            if refused && sub.end == Some(End::Ended(request)) {
                sub.end = None;
            } else if ending && sub.open_at(request) {
                sub.end.get_or_insert(End::Ended(at));
            }
        }
        if refused
            && self.loose.get(&request).and_then(|k| self.loose_ended.get(k)) == Some(&request)
        {
            let key = self.loose[&request].clone();
            self.loose_ended.remove(&key);
        }
    }

    /// The message at `at`.
    pub(crate) fn msg(&self, at: usize) -> &'m Msg {
        &self.msgs[at]
    }

    /// The index of the first final the taker of the request at `at` sent.
    pub(crate) fn final_to(&self, at: usize) -> Option<usize> {
        self.finals.get(&at).copied()
    }

    /// The subscriptions the fresh NOTIFY at `at` named, open or not; `None`
    /// where it is no fresh NOTIFY with a readable Event.
    pub(crate) fn named_by(&self, at: usize) -> Option<impl Iterator<Item = &Subscription<'m>>> {
        Some(self.named.get(&at)?.iter().map(|&s| &self.subscriptions[s]))
    }

    /// Whether the fresh NOTIFY at `at` named a subscription that stood when
    /// it crossed.
    pub(crate) fn names_open(&self, at: usize) -> bool {
        self.named_by(at).is_some_and(|mut subs| subs.any(|s| s.open_at(at)))
    }

    /// The index of a NOTIFY stating `terminated` sent before the fresh
    /// NOTIFY at `at` on the same dialog, package and `id`, where the view
    /// witnessed no request opening that subscription.
    pub(crate) fn loosely_ended_before(&self, at: usize) -> Option<usize> {
        self.loose_ended.get(self.loose.get(&at)?).copied().filter(|&end| end < at)
    }

    /// Whether the NOTIFY at `at` carries no `id` while a REFER after the
    /// first on its dialog stood: the notifier broke RFC 3515 §2.4.6, and
    /// which subscription it meant cannot be told.
    pub(crate) fn ambiguous(&self, at: usize) -> bool {
        let notify = &self.msgs[at];
        let id_less = notify
            .head
            .as_deref()
            .and_then(sniff::event)
            .is_some_and(|e| e.is("refer") && e.params().value("id").is_none());
        id_less
            && self.subscriptions.iter().any(|s| {
                s.is_refer()
                    && !s.first_refer
                    && s.call == notify.call_id
                    && notify.to_tag.as_deref() == Some(s.subscriber_tag)
                    && s.open_at(at)
            })
    }

    /// Whether an id-less refer NOTIFY that [`Self::ambiguous`] reads, on the
    /// dialog of `sub`, left after its request and no later than `until_us`:
    /// it may report `sub`.
    pub(crate) fn ambiguously_notified(&self, sub: &Subscription<'_>, until_us: u64) -> bool {
        (sub.request + 1..self.msgs.len()).any(|n| {
            let notify = &self.msgs[n];
            notify.at_us <= until_us
                && notify.call_id == sub.call
                && notify.to_tag.as_deref() == Some(sub.subscriber_tag)
                && self.named.contains_key(&n)
                && self.ambiguous(n)
        })
    }

    /// Whether the view carries, after the NOTIFY at `at`, a REFER or
    /// SUBSCRIBE its taker sent on its dialog that a final answered before
    /// it: the copy the view holds is a retransmission of one it missed, which
    /// may have opened the subscription the NOTIFY names.
    pub(crate) fn opened_unseen(&self, at: usize) -> bool {
        let notify = &self.msgs[at];
        (at + 1..self.msgs.len()).any(|r| {
            let request = &self.msgs[r];
            (request.is_request("REFER") || request.is_request("SUBSCRIBE"))
                && request.call_id == notify.call_id
                && request.from_tag == notify.to_tag
                && self.msgs[..at].iter().any(|answer| {
                    answer.status().is_some()
                        && answer.call_id == request.call_id
                        && answer.cseq == request.cseq
                        && answer.cseq_method.eq_ignore_ascii_case(&request.cseq_method)
                })
        })
    }

    /// Whether the view witnessed the creation of the dialog the in-dialog
    /// request `msg` names: a request sent with no To tag, From-tagged by one
    /// of its tags.
    pub(crate) fn witnessed(&self, msg: &Msg) -> bool {
        let call = msg.call_id.as_str();
        [msg.from_tag.as_deref(), msg.to_tag.as_deref()]
            .into_iter()
            .flatten()
            .any(|tag| self.formed.contains(&(call, tag)))
    }

    /// Whether a tagged 1xx or 2xx showed, before the in-dialog request at
    /// `at`, the dialog it names.
    pub(crate) fn shown_before(&self, at: usize) -> bool {
        let msg = &self.msgs[at];
        let (Some(from), Some(to)) = (msg.from_tag.as_deref(), msg.to_tag.as_deref()) else {
            return false;
        };
        let (a, b) = if from <= to { (from, to) } else { (to, from) };
        self.shown.get(&(msg.call_id.as_str(), a, b)).is_some_and(|&first| first < at)
    }

    /// The request its taker passed on for the fresh request at `at`, where
    /// it relayed it and passed the far answer back: a fresh request of the
    /// same method, Event (`carried_event`: its `id` aside) and Info-Package
    /// rows that the taker's user agent sent after taking it, on another
    /// Call-ID or toward a party other than its sender, whose final the taker
    /// took before sending its own final of the same class to the request at
    /// `at`.
    pub(crate) fn passed_on(&self, at: usize) -> Option<usize> {
        let taken = &self.msgs[at];
        let answered = self.final_to(at)?;
        let class = |final_: usize| self.msgs[final_].status().map(|s| s / 100);
        let event = |m: &Msg| {
            let rows = |h: &[u8]| (carried_event(h), sniff::header_values(h, "Info-Package"));
            m.head.as_deref().map(rows)
        };
        let held = self.parties.held_on(&taken.call_id, &taken.dst);
        let method = taken.cseq_method.as_str();
        (at + 1..answered).find(|&o| {
            let onward = &self.msgs[o];
            !onward.repeat
                && onward.is_request(method)
                && held.iter().any(|ep| self.parties.same(&onward.call_id, &onward.src, ep))
                && (onward.call_id != taken.call_id
                    || !self.parties.same(&taken.call_id, &onward.dst, &taken.src))
                && event(onward) == event(taken)
                && self.final_to(o).is_some_and(|f| f < answered && class(f) == class(answered))
        })
    }
}
