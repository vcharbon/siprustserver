//! The entry of each Call-ID each home carries (ADR-0063 §1, §3, §4; ADR-0079),
//! one for each peer that is authenticated ([`counted_as`]): how many datagrams
//! it received and sent under it, the mute a Call-ID past its budget is under, what its trip reports, and the copy records its server
//! transactions left behind. The map is bounded: a Call-ID new to a full map
//! takes the place of an idle entry, and an entry that is muted, counts a
//! resident transaction or keeps a copy record is never evicted. Node-local:
//! every ownership move counts from zero (§5).

use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use sip_net::stream::{PeerName, TrustZone};
use tokio::time::Instant;

use crate::event::CallIdBudgetTrip;
use crate::timers::{ms, TIMER_B};

use super::copies::Copies;
use super::home::HomeId;
use super::key::{ServerTxnId, ServerTxnIdentity, ServerTxnKey};

/// How long an entry outlives the last message it counted once no
/// transaction of its Call-ID lives, and how long a mute outlives the last
/// message it dropped: 64·T1, past which a compliant peer retransmits
/// nothing.
const WINDOW: Duration = ms(TIMER_B);

/// The most caller tags and call references a trip reports.
pub const TRIP_REPORTS_AT_MOST: usize = 4;

/// The per-Call-ID budget a consumer sets on the layer
/// ([`TransactionConfig::call_id_budget`](crate::TransactionConfig)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallIdBudget {
    /// The datagrams one Call-ID may carry, received and sent together; the
    /// one past it trips the budget. At least 1.
    pub messages: u64,
    /// The Call-IDs counted at once on each home: a layer of several homes
    /// counts up to this many on each (ADR-0079). A datagram of a Call-ID new to a full
    /// map takes the place of an idle entry (no resident transaction, not
    /// muted), the one whose last message is oldest among those idle before
    /// it, and goes uncounted when none is idle. A
    /// Call-ID with a resident transaction is always counted, past the bound.
    pub entries: usize,
}

impl CallIdBudget {
    /// The Call-IDs counted at once by default: every Call-ID of 100 000
    /// two-leg calls, and 64·T1 of ended ones at 800 calls a second.
    pub const ENTRIES: usize = 262_144;
}

/// Whom a message is with, as the entries of one Call-ID are told apart. A home has
/// peers it authenticates or zones, never both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Whom<'a> {
    Unknown,
    Peer(&'a PeerName),
    /// Whoever wrote a request from this trust zone, and what answers it. What this side
    /// asks for is with nobody known: the zone it goes to is learned from its answer.
    In(&'a TrustZone),
}

impl<'a> Whom<'a> {
    pub(super) fn of(peer: Option<&'a PeerName>, zone: Option<&'a TrustZone>) -> Self {
        peer.map(Self::Peer).or(zone.map(Self::In)).unwrap_or(Self::Unknown)
    }
}

/// What the entry of `call_id` with `whom` is held under: what one peer, or one zone,
/// sends under a Call-ID it learned spends nothing of another's, and mutes nobody else.
pub(super) fn counted_as<'a>(call_id: &'a str, whom: Whom<'_>) -> Cow<'a, str> {
    match whom {
        Whom::Peer(peer) => Cow::Owned(format!("{call_id}\n{peer}")),
        Whom::In(zone) => Cow::Owned(format!("{call_id}\n{zone}")),
        Whom::Unknown => Cow::Borrowed(call_id),
    }
}

/// What the budget decided for one datagram under a Call-ID.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Admission {
    /// Counted under its Call-ID, within the budget.
    Counted,
    /// Not counted: no entry of the full map is idle (each is muted or
    /// holds a live transaction).
    Uncounted,
    /// Dropped: its Call-ID is muted.
    Muted,
    /// Dropped: it passed its Call-ID's budget, which is muted from now on.
    Tripped(CallIdBudgetTrip),
}

/// The count of one Call-ID.
struct Entry {
    messages: u64,
    last_message: Instant,
    /// The transactions of the Call-ID resident in the layer.
    txns: u32,
    /// The From-tags of the tagless INVITEs that opened a server
    /// transaction under the Call-ID, at most [`TRIP_REPORTS_AT_MOST`].
    caller_tags: Vec<String>,
    /// The call references of its transactions, at most
    /// [`TRIP_REPORTS_AT_MOST`].
    call_refs: Vec<String>,
    /// The instant of the last message the mute dropped; `None` while the
    /// Call-ID is not muted.
    last_drop: Option<Instant>,
    /// The ticket of the entry's place in [`IdleQueue`]: `Some` exactly while
    /// it is [`idle`](Entry::idle).
    queued: Option<u64>,
    /// The copy records of the Call-ID's server transactions that left the
    /// layer, by their identity, each kept until 64·T1 after its last copy
    /// ([`Copies::lapsed`]).
    retired: HashMap<ServerTxnKey, Record>,
}

/// The copy record a server transaction left in its Call-ID's entry.
struct Record {
    copies: Copies,
    /// On the record of a CANCEL its INVITE answered 200 (RFC 3261 §9.2):
    /// that 200's To-tag, which each copy owed its answer draws again.
    cancel_ok: Option<String>,
}

impl Entry {
    fn new(now: Instant) -> Self {
        Self {
            messages: 0,
            last_message: now,
            txns: 0,
            caller_tags: Vec::new(),
            call_refs: Vec::new(),
            last_drop: None,
            queued: None,
            retired: HashMap::new(),
        }
    }

    /// Whether the entry is over at `now`: no transaction of its Call-ID is
    /// resident, it keeps no copy record, and 64·T1 passed since its last
    /// message, or since the last message its mute dropped.
    fn lapsed(&self, now: Instant) -> bool {
        let last = self.last_drop.unwrap_or(self.last_message);
        self.txns == 0 && self.retired.is_empty() && now.saturating_duration_since(last) >= WINDOW
    }

    /// Whether the entry may give its place to another Call-ID: no resident
    /// transaction, no mute, no copy record.
    fn idle(&self) -> bool {
        self.txns == 0 && self.last_drop.is_none() && self.retired.is_empty()
    }

    /// Drop the copy records lapsed at `now`; `true` when one was dropped.
    fn forget_lapsed_copies(&mut self, now: Instant) -> bool {
        let before = self.retired.len();
        self.retired.retain(|_, record| !record.copies.lapsed(now));
        self.retired.len() < before
    }
}

/// What a request no transaction holds meets in its Call-ID's entry.
#[derive(Debug)]
pub(super) enum Retired {
    /// No record of its identity: it is a first arrival.
    Unknown,
    /// A copy past the schedule ([`Copies::copy`]): absorbed.
    Absorbed,
    /// A copy owed its answer: the transaction it re-opens continues the
    /// record.
    Reopens(Copies),
    /// A copy of a CANCEL its INVITE answered 200, owed that 200 again
    /// under this To-tag (RFC 3261 §17.2.2): answered from the record, which
    /// stays.
    Answered(String),
}

/// Record `item` in `list` unless it holds it already or is full.
fn note(list: &mut Vec<String>, item: &str) {
    if list.len() < TRIP_REPORTS_AT_MOST && !list.iter().any(|known| known == item) {
        list.push(item.to_string());
    }
}

/// One place in [`IdleQueue`]: the Call-ID, the ticket its entry held when
/// queued, and the entry's last message then.
struct IdleItem {
    call_id: String,
    ticket: u64,
    last_message: Instant,
}

/// The idle entries, each queued with the instant of its last message. An
/// entry that counted a message since it was queued goes back to the end
/// when it reaches the front, so the front evicted is the entry whose last
/// message is the oldest of those queued before it. An item whose entry is
/// gone or holds another ticket is stale: skipped when popped, dropped by
/// the sweep.
#[derive(Default)]
struct IdleQueue {
    items: VecDeque<IdleItem>,
    next_ticket: u64,
}

impl IdleQueue {
    /// Queue `entry` of `call_id` if it went idle and is not queued yet.
    fn enqueue(&mut self, call_id: &str, entry: &mut Entry) {
        if entry.idle() && entry.queued.is_none() {
            self.push(call_id.to_string(), entry);
        }
    }

    /// Queue `entry` of `call_id` at the end under a new ticket.
    fn push(&mut self, call_id: String, entry: &mut Entry) {
        let ticket = self.next_ticket;
        self.next_ticket += 1;
        entry.queued = Some(ticket);
        self.items.push_back(IdleItem { call_id, ticket, last_message: entry.last_message });
    }

    /// Evict the front entry of `entries` whose last message is the one it
    /// was queued with, re-queueing each one that counted a message since.
    /// `false` when no entry is queued.
    fn evict(&mut self, entries: &mut HashMap<String, Entry>) -> bool {
        while let Some(item) = self.items.pop_front() {
            let Some(entry) = entries.get_mut(&item.call_id) else { continue };
            if entry.queued != Some(item.ticket) {
                continue;
            }
            if entry.last_message > item.last_message {
                self.push(item.call_id, entry);
                continue;
            }
            entries.remove(&item.call_id);
            return true;
        }
        false
    }
}

/// Count one datagram on `entry` of `call_id` at `now` against `budget`, a
/// lapsed entry counting afresh.
fn count(
    idle: &mut IdleQueue,
    (call_id, home): (&str, HomeId),
    entry: &mut Entry,
    budget: u64,
    now: Instant,
) -> Admission {
    renew_lapsed(idle, call_id, entry, now);
    if entry.last_drop.is_some() {
        entry.last_drop = Some(now);
        return Admission::Muted;
    }
    entry.messages += 1;
    entry.last_message = now;
    if entry.messages <= budget {
        return Admission::Counted;
    }
    entry.last_drop = Some(now);
    entry.queued = None;
    Admission::Tripped(CallIdBudgetTrip {
        call_id: call_id.to_string(),
        peer: None,
        zone: None,
        home,
        caller_tags: entry.caller_tags.clone(),
        call_refs: entry.call_refs.clone(),
    })
}

/// Start `entry` of `call_id` afresh if it lapsed at `now`, lifting its mute.
fn renew_lapsed(idle: &mut IdleQueue, call_id: &str, entry: &mut Entry, now: Instant) {
    if entry.lapsed(now) {
        *entry = Entry { queued: entry.queued, ..Entry::new(now) };
        idle.enqueue(call_id, entry);
    }
}

/// The entries of the Call-IDs one home carries: their counts against the
/// budget when one is set, and the copy records of their retired server
/// transactions in every case.
pub(super) struct Budgets {
    /// The datagrams one Call-ID may carry; `None` counts nothing.
    messages: Option<u64>,
    /// The Call-IDs held at once ([`CallIdBudget::entries`]).
    bound: usize,
    /// The home whose Call-IDs these are, which a trip names.
    home: HomeId,
    entries: HashMap<String, Entry>,
    idle: IdleQueue,
}

impl Budgets {
    /// The entries of the first home under `budget`.
    #[cfg(test)]
    pub(super) fn new(budget: Option<CallIdBudget>) -> Self {
        Self::of_home(budget, HomeId::FIRST)
    }

    /// The entries of `home` under `budget`; with none, the map holds only
    /// the Call-IDs of resident transactions and copy records, the default
    /// number of them before it evicts.
    fn of_home(budget: Option<CallIdBudget>, home: HomeId) -> Self {
        Self {
            messages: budget.map(|b| b.messages),
            bound: budget.map_or(CallIdBudget::ENTRIES, |b| b.entries),
            home,
            entries: HashMap::new(),
            idle: IdleQueue::default(),
        }
    }

    /// Count one datagram under `call_id` at `now`. A muted Call-ID drops it
    /// and its mute runs 64·T1 from it; the datagram past the budget mutes
    /// its Call-ID and is dropped. A lapsed entry counts afresh. With no
    /// budget set, nothing is counted.
    pub(super) fn admit(&mut self, call_id: &str, now: Instant) -> Admission {
        let Some(budget) = self.messages else { return Admission::Counted };
        let counted = (call_id, self.home);
        if let Some(entry) = self.entries.get_mut(call_id) {
            return count(&mut self.idle, counted, entry, budget, now);
        }
        if !self.make_room() {
            return Admission::Uncounted;
        }
        let mut entry = Entry::new(now);
        self.idle.enqueue(call_id, &mut entry);
        let admission = count(&mut self.idle, counted, &mut entry, budget, now);
        self.entries.insert(call_id.to_string(), entry);
        admission
    }

    /// Whether `call_id` is muted at `now`, for a datagram outside the
    /// count: one it drops restarts the mute's 64·T1.
    pub(super) fn drops(&mut self, call_id: &str, now: Instant) -> bool {
        match self.entries.get_mut(call_id) {
            Some(entry) if entry.last_drop.is_some() && !entry.lapsed(now) => {
                entry.last_drop = Some(now);
                true
            }
            _ => false,
        }
    }

    /// A transaction of `call_id` entered the layer at `now`: attributed to
    /// `call_ref`, and opened by a tagless INVITE from `caller_tag`, when
    /// they are known. The entry lives while it does, made past the bound
    /// when the map is full.
    pub(super) fn opened(
        &mut self,
        call_id: &str,
        call_ref: Option<&str>,
        caller_tag: Option<&str>,
        now: Instant,
    ) {
        if let Some(entry) = self.entries.get_mut(call_id) {
            renew_lapsed(&mut self.idle, call_id, entry, now);
            open(entry, call_ref, caller_tag);
            return;
        }
        let mut entry = Entry::new(now);
        open(&mut entry, call_ref, caller_tag);
        self.entries.insert(call_id.to_string(), entry);
    }

    /// A transaction of `call_id`, [`opened`](Self::opened) attributed to no
    /// call, is attributed to `call_ref` now.
    pub(super) fn attributed(&mut self, call_id: &str, call_ref: &str) {
        if let Some(entry) = self.entries.get_mut(call_id) {
            note(&mut entry.call_refs, call_ref);
        }
    }

    /// A transaction of `call_id`, [`opened`](Self::opened) before, left the
    /// layer.
    pub(super) fn closed(&mut self, call_id: &str) {
        let entry = self.entries.get_mut(call_id);
        debug_assert!(
            entry.as_ref().is_some_and(|e| e.txns > 0),
            "a transaction closed under a Call-ID counting none"
        );
        let Some(entry) = entry else { return };
        entry.txns = entry.txns.saturating_sub(1);
        self.idle.enqueue(call_id, entry);
    }

    /// Keep `copies`, the record of the server transaction `key` of
    /// `call_id` leaving the layer at `now`, unless it lapsed: the entry
    /// holds it until 64·T1 after its last copy, made past the bound when
    /// the map is full. `cancel_ok` is the To-tag of the 200 a CANCEL's
    /// record was answered with.
    pub(super) fn retire(
        &mut self,
        call_id: &str,
        key: ServerTxnKey,
        copies: Copies,
        cancel_ok: Option<String>,
        now: Instant,
    ) {
        if copies.lapsed(now) {
            return;
        }
        let entry = self.entries.entry(call_id.to_string()).or_insert_with(|| Entry::new(now));
        entry.retired.insert(key, Record { copies, cancel_ok });
        entry.queued = None;
    }

    /// The copy of the request `id` names, of `call_id`, arriving at `now`
    /// with no transaction to hold it, met against the record its retired
    /// transaction left, unless that record lapsed. A record the copy
    /// re-opens leaves the entry with it; one that answers it stays.
    pub(super) fn copy_retired(
        &mut self,
        call_id: &str,
        id: ServerTxnId<'_>,
        now: Instant,
    ) -> Retired {
        let Some(entry) = self.entries.get_mut(call_id) else { return Retired::Unknown };
        let key = &id as &dyn ServerTxnIdentity;
        let Some(record) = entry.retired.get_mut(key) else { return Retired::Unknown };
        let retired = if record.copies.lapsed(now) {
            Retired::Unknown
        } else if !record.copies.copy(now) {
            return Retired::Absorbed;
        } else if let Some(to_tag) = &record.cancel_ok {
            return Retired::Answered(to_tag.clone());
        } else {
            Retired::Reopens(record.copies)
        };
        entry.retired.remove(key);
        self.idle.enqueue(call_id, entry);
        retired
    }

    /// Drop every copy record and entry lapsed at `now`, lifting the mutes
    /// among them, and the stale items of the idle queue.
    pub(super) fn expire(&mut self, now: Instant) {
        let idle = &mut self.idle;
        for (call_id, entry) in &mut self.entries {
            if entry.forget_lapsed_copies(now) {
                idle.enqueue(call_id, entry);
            }
        }
        let before = self.entries.len();
        self.entries.retain(|_, e| !e.lapsed(now));
        if self.entries.len() < before {
            super::shrink::shrink_idle(&mut self.entries);
        }
        let entries = &self.entries;
        let items = &mut self.idle.items;
        items.retain(|item| holds_ticket(entries, &item.call_id, item.ticket));
        super::shrink::shrink_idle_queue(items);
    }

    /// Room for one more entry: below the bound, or an idle entry evicted
    /// ([`IdleQueue::evict`]). `false` when no entry is idle; a lapsed mute
    /// frees its place at the next [`expire`](Self::expire).
    fn make_room(&mut self) -> bool {
        self.entries.len() < self.bound || self.idle.evict(&mut self.entries)
    }
}

/// Count a transaction opened by a tagless INVITE from `caller_tag`, of
/// `call_ref`, on `entry`.
fn open(entry: &mut Entry, call_ref: Option<&str>, caller_tag: Option<&str>) {
    entry.txns = entry.txns.saturating_add(1);
    entry.queued = None;
    if let Some(call_ref) = call_ref {
        note(&mut entry.call_refs, call_ref);
    }
    if let Some(tag) = caller_tag {
        note(&mut entry.caller_tags, tag);
    }
}

/// The entries of each home the layer serves, each its own [`Budgets`]
/// under the one budget (ADR-0079): a Call-ID counts, trips, is muted and
/// keeps its copy records per home, so nothing a party of one network sends
/// spends anything of another's. The bound on entries holds per home.
pub(super) struct HomeBudgets {
    budget: Option<CallIdBudget>,
    /// The first home's, reached with no lookup.
    first: Budgets,
    others: HashMap<HomeId, Budgets>,
}

impl HomeBudgets {
    /// The first home's entries under `budget`; another home's are made as
    /// it first counts.
    pub(super) fn new(budget: Option<CallIdBudget>) -> Self {
        let first = Budgets::of_home(budget, HomeId::FIRST);
        Self { budget, first, others: HashMap::new() }
    }

    /// The entries of `home`.
    pub(super) fn of(&mut self, home: HomeId) -> &mut Budgets {
        if home == HomeId::FIRST {
            return &mut self.first;
        }
        let budget = self.budget;
        self.others.entry(home).or_insert_with(|| Budgets::of_home(budget, home))
    }

    /// Drop every home's lapsed copy records and entries
    /// ([`Budgets::expire`]).
    pub(super) fn expire(&mut self, now: Instant) {
        self.first.expire(now);
        for budgets in self.others.values_mut() {
            budgets.expire(now);
        }
    }
}

/// Whether `call_id`'s entry still holds the idle queue's `ticket`.
fn holds_ticket(entries: &HashMap<String, Entry>, call_id: &str, ticket: u64) -> bool {
    entries.get(call_id).is_some_and(|e| e.queued == Some(ticket))
}

#[cfg(test)]
mod tests;
