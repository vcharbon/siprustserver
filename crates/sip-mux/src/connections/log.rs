//! When each connection of a party opened and ended, and how it ended: what tells a peer
//! that reconnected at once from one that was late. And each one the system opened to a
//! party and that did not come to carry SIP, with why.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;
use sip_clock::Clock;
use sip_net::stream::Insecure;
use tokio::sync::watch;
use tokio::time::Instant;

mod noting;
mod unsent;

pub(super) use noting::Noting;

/// The most events kept of connections the other ends opened: a run whose peers open more
/// says how many it left out. Those of the parties' own are all kept.
const KEPT: usize = 10_000;

/// The shortest wait between two looks at the connections.
const LEAST: Duration = Duration::from_millis(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Happened {
    /// Ready to carry SIP.
    Opened,
    /// The other end ended it, saying so first or not.
    Closed,
    /// It broke: no word of the other end for too long.
    Broken,
    /// This side let it go.
    Dropped,
    /// The other end opened it and it was not secured.
    Unsecured,
    /// The other end opened it to a party that does not listen: closed, nothing of it read.
    Refused,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionEvent {
    pub at_ms: i64,
    /// Where the party is bound.
    pub party: SocketAddr,
    /// The party opened it; the other end did otherwise.
    pub is_own: bool,
    /// The address of the system under test.
    pub to: SocketAddr,
    pub happened: Happened,
    /// Why it was not secured ([`Insecure::label`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub why: Option<&'static str>,
}

/// A connection of a party's own that ended, in the result of a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Loss {
    pub party: SocketAddr,
    pub to: SocketAddr,
    pub at_ms: i64,
    /// How it ended.
    pub ended: Happened,
    /// How long after it the party had one there again; `None` where it had not yet.
    pub again_after_ms: Option<i64>,
}

/// A connection a party keeps that is not open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NotOpen {
    pub party: SocketAddr,
    pub to: SocketAddr,
    pub why: String,
}

/// The end of a connection, in a call's record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConnectionEnd {
    pub at_ms: i64,
    /// How it ended.
    pub ended: Happened,
    /// How long after it the party had one there again; `None` where it had not yet.
    pub again_after_ms: Option<i64>,
}

/// How a party's own connections to one address stand.
#[derive(Default)]
struct Standing {
    open: usize,
    /// When the last of them opened.
    since: Option<Instant>,
    /// Why some did not open, or broke, each reason once.
    failed: BTreeSet<String>,
    /// Those that ended since one last opened, by their place among all ends.
    ended: Vec<usize>,
}

/// The end of a party's own connection.
struct Ended {
    loss: Loss,
    /// The party had none left there.
    was_last: bool,
}

impl Ended {
    /// Whether it is the end of a connection of one of `parties`, and came from `since` to
    /// `until` or left the party none there at `since`.
    fn is_met(&self, parties: &BTreeSet<SocketAddr>, since: i64, until: i64) -> bool {
        let Loss { party, at_ms, .. } = self.loss;
        parties.contains(&party) && at_ms <= until && (at_ms >= since || self.leaves_none_at(since))
    }

    /// Whether the party had no connection there at `at_ms` for this end.
    fn leaves_none_at(&self, at_ms: i64) -> bool {
        let Loss { at_ms: from, again_after_ms, .. } = self.loss;
        let is_again = |after: i64| from.saturating_add(after) < at_ms;
        self.was_last && from <= at_ms && !again_after_ms.is_some_and(is_again)
    }
}

#[derive(Default)]
struct Events {
    kept: Vec<ConnectionEvent>,
    /// How many of those are of connections the other ends opened.
    of_others: usize,
    left_out: u64,
    /// The party, and where the other end came from, of each connection it opened.
    by_others: BTreeSet<(SocketAddr, SocketAddr)>,
    opened: u64,
    refused: u64,
    /// How many the other ends opened were not secured, for each reason that is no limit of
    /// this side, and how many were not in time.
    unsecured: BTreeMap<&'static str, u64>,
    slow: u64,
    /// The ends of the parties' own, the first first.
    ended: Vec<Ended>,
    unsent: unsent::Unsent,
    /// By the party and the address it connects to.
    own: HashMap<(SocketAddr, SocketAddr), Standing>,
}

impl Standing {
    /// Why the party had no connection there all of the last `held`, where it had none.
    fn missing(standing: Option<&Self>, held: Duration) -> Option<String> {
        let open = standing.filter(|standing| standing.open > 0);
        let since = open.and_then(|standing| standing.since);
        if since.is_some_and(|since| since.elapsed() >= held) {
            return None;
        }
        let failed = standing.map(|standing| &standing.failed);
        if let Some(failed) = failed.filter(|failed| !failed.is_empty()) {
            return Some(failed.iter().map(String::as_str).collect::<Vec<_>>().join(", "));
        }
        let why = if open.is_some() { "opened just now" } else { "nobody took the connection" };
        Some(why.to_string())
    }
}

impl Events {
    fn note(&mut self, event: ConnectionEvent) {
        let ConnectionEvent { party, to, is_own, happened, why, .. } = event;
        if happened == Happened::Refused {
            self.refused = self.refused.saturating_add(1);
        }
        let is_ours = |why: &str| super::OWN_LIMITS.iter().any(|own| own.label() == why);
        if let Some(why) = why.filter(|why| !is_ours(why)) {
            let is_slow = why == Insecure::Slow.label();
            let of_reason = (!is_slow).then(|| self.unsecured.entry(why).or_default());
            let count = of_reason.unwrap_or(&mut self.slow);
            *count = count.saturating_add(1);
        }
        if is_own {
            self.note_own(&event);
            self.kept.push(event);
            return;
        }
        if happened == Happened::Opened {
            self.by_others.insert((party, to));
        }
        if self.of_others < KEPT {
            self.of_others = self.of_others.saturating_add(1);
            self.kept.push(event);
        } else {
            self.left_out = self.left_out.saturating_add(1);
        }
    }

    fn note_own(&mut self, event: &ConnectionEvent) {
        let ConnectionEvent { at_ms, party, to, happened, .. } = *event;
        let standing = self.own.entry((party, to)).or_default();
        if happened == Happened::Opened {
            self.opened = self.opened.saturating_add(1);
            standing.open = standing.open.saturating_add(1);
            standing.since = Some(Instant::now());
            for place in std::mem::take(&mut standing.ended) {
                if let Some(ended) = self.ended.get_mut(place) {
                    ended.loss.again_after_ms = Some(at_ms.saturating_sub(ended.loss.at_ms));
                }
            }
            return;
        }
        standing.open = standing.open.saturating_sub(1);
        standing.ended.push(self.ended.len());
        let loss = Loss { party, to, at_ms, ended: happened, again_after_ms: None };
        self.ended.push(Ended { loss, was_last: standing.open == 0 });
    }
}

pub struct ConnectionLog {
    clock: Clock,
    events: Mutex<Events>,
    /// How many the parties opened are open.
    open: watch::Sender<usize>,
}

impl ConnectionLog {
    pub(super) fn new(clock: Clock) -> Self {
        Self { clock, events: Mutex::default(), open: watch::Sender::new(0) }
    }

    fn note(&self, whose: Whose, happened: Happened) {
        self.note_why(whose, happened, None);
    }

    /// A connection the other end opened was not secured, for `why`.
    fn not_secured(&self, whose: Whose, why: Insecure) {
        self.note_why(whose, Happened::Unsecured, Some(why.label()));
    }

    fn note_why(&self, whose: Whose, happened: Happened, why: Option<&'static str>) {
        let Whose { party, to, is_own } = whose;
        let at_ms = self.clock.now_ms();
        let event = ConnectionEvent { at_ms, party, is_own, to, happened, why };
        self.events.lock().expect("the events").note(event);
        if is_own {
            self.open.send_modify(|open| {
                *open = match happened {
                    Happened::Opened => open.saturating_add(1),
                    _ => open.saturating_sub(1),
                }
            });
        }
    }

    fn failed(&self, Whose { party, to, .. }: Whose, why: String) {
        let mut events = self.events.lock().expect("the events");
        events.own.entry((party, to)).or_default().failed.insert(why);
    }

    /// Those of `kept`, each a party and the address it connects to, that were not open all
    /// of the last `held`.
    pub(super) fn not_open(
        &self,
        kept: &[(SocketAddr, SocketAddr)],
        held: Duration,
    ) -> Vec<NotOpen> {
        let events = self.events.lock().expect("the events");
        let missing = |(party, to): &(SocketAddr, SocketAddr)| {
            let why = Standing::missing(events.own.get(&(*party, *to)), held)?;
            Some(NotOpen { party: *party, to: *to, why })
        };
        kept.iter().filter_map(missing).collect()
    }

    /// Resolves once each of `kept` has been open for `held`.
    pub(super) async fn taken_up(&self, kept: &[(SocketAddr, SocketAddr)], held: Duration) {
        let mut open = self.open.subscribe();
        loop {
            open.borrow_and_update();
            if self.not_open(kept, held).is_empty() {
                return;
            }
            let _ = tokio::time::timeout(self.soonest(kept, held), open.changed()).await;
        }
    }

    /// How long until each of `kept` can have been open for `held`, were nothing to change.
    fn soonest(&self, kept: &[(SocketAddr, SocketAddr)], held: Duration) -> Duration {
        let events = self.events.lock().expect("the events");
        let since = kept.iter().filter_map(|pair| events.own.get(pair)?.since).max();
        since.map_or(held, |since| held.saturating_sub(since.elapsed())).max(LEAST)
    }

    /// The events so far, the first first, and how many more were left out.
    pub fn events(&self) -> (Vec<ConnectionEvent>, u64) {
        let events = self.events.lock().expect("the events");
        (events.kept.clone(), events.left_out)
    }

    /// How many events were left out so far.
    pub fn left_out(&self) -> u64 {
        self.events.lock().expect("the events").left_out
    }

    /// The party, and where the other end came from, of each connection the other ends
    /// opened.
    pub fn opened_by_others(&self) -> BTreeSet<(SocketAddr, SocketAddr)> {
        self.events.lock().expect("the events").by_others.clone()
    }

    /// The address at which the system takes SIP from `party`, for the address `from` of a
    /// connection it opened to that party; `None` for any other, and where it takes SIP from
    /// that party at two addresses of that IP.
    pub fn side_of(&self, party: SocketAddr, from: SocketAddr) -> Option<SocketAddr> {
        let events = self.events.lock().expect("the events");
        if !events.by_others.contains(&(party, from)) {
            return None;
        }
        let of_party =
            |(own, to): &&(SocketAddr, SocketAddr)| *own == party && to.ip() == from.ip();
        let mut its = events.own.keys().filter(of_party);
        let (_, side) = its.next()?;
        its.next().is_none().then_some(*side)
    }

    /// How many connections the parties opened.
    pub fn opened_so_far(&self) -> u64 {
        self.events.lock().expect("the events").opened
    }

    /// The end of each connection the parties opened, so far.
    pub fn losses(&self) -> Vec<Loss> {
        let events = self.events.lock().expect("the events");
        events.ended.iter().map(|ended| ended.loss.clone()).collect()
    }

    /// How many connections the system opened were not secured in time: nothing says which
    /// side was slow.
    pub fn slow(&self) -> u64 {
        self.events.lock().expect("the events").slow
    }

    /// How many connections the system opened were not secured, for each reason that is no
    /// limit of this side ([`MuxCore::turned_away`](crate::MuxCore::turned_away)), those not
    /// in time ([`slow`](Self::slow)) left out.
    pub fn unsecured(&self) -> BTreeMap<&'static str, u64> {
        self.events.lock().expect("the events").unsecured.clone()
    }

    /// The events of `parties` from `since` on.
    pub fn met(&self, parties: &BTreeSet<SocketAddr>, since: i64) -> Vec<ConnectionEvent> {
        let events = self.events.lock().expect("the events");
        let is_met =
            |event: &&ConnectionEvent| parties.contains(&event.party) && event.at_ms >= since;
        events.kept.iter().filter(is_met).cloned().collect()
    }

    /// The end that began each outage one of `parties` had an instant of from `since` to
    /// `until`: it left the party no connection to that address.
    pub fn outages(&self, parties: &BTreeSet<SocketAddr>, since: i64, until: i64) -> Vec<Loss> {
        let events = self.events.lock().expect("the events");
        let outages = events.ended.iter().filter(|ended| ended.was_last);
        let met = outages.filter(|ended| ended.is_met(parties, since, until));
        met.map(|ended| ended.loss.clone()).collect()
    }

    /// How many times the system connected to a party that does not listen.
    pub fn refused(&self) -> u64 {
        self.events.lock().expect("the events").refused
    }

    /// Each end of a connection one of `parties` opened that left it none there at an
    /// instant from `since` to `until`, or that came between them.
    fn ended(&self, parties: &BTreeSet<SocketAddr>, since: i64, until: i64) -> Vec<ConnectionEnd> {
        let events = self.events.lock().expect("the events");
        let is_met = |ended: &&Ended| ended.is_met(parties, since, until);
        let end = |ended: &Ended| {
            let Loss { at_ms, ended, again_after_ms, .. } = ended.loss;
            ConnectionEnd { at_ms, ended, again_after_ms }
        };
        events.ended.iter().filter(is_met).map(end).collect()
    }

    pub fn open_now(&self) -> usize {
        *self.open.borrow()
    }

    /// Resolves once `count` connections the parties opened are open.
    pub async fn opened(&self, count: usize) {
        let mut open = self.open.subscribe();
        let _ = open.wait_for(|open| *open >= count).await;
    }

    /// The events as JSON, one a line. Where some were left out, or this side turned away
    /// `turned_away` connections or failed to take one `accept_failures` times, a last line
    /// counts each, and those refused, not secured or not in time.
    pub fn lines(&self, turned_away: u64, accept_failures: u64) -> String {
        let (events, left_out) = self.events();
        let mut lines: Vec<String> =
            events.iter().map(|event| serde_json::to_string(event).unwrap_or_default()).collect();
        let (unsecured, slow) = (self.unsecured(), self.slow());
        if left_out > 0 || turned_away > 0 || accept_failures > 0 {
            let refused = self.refused();
            let mut counted = serde_json::json!({
                "leftOut": left_out, "refused": refused, "turnedAway": turned_away
            });
            if !unsecured.is_empty() {
                counted["unsecured"] = serde_json::json!(unsecured);
            }
            if slow > 0 {
                counted["slow"] = slow.into();
            }
            if accept_failures > 0 {
                counted["acceptFailures"] = accept_failures.into();
            }
            lines.push(counted.to_string());
        }
        lines.into_iter().map(|line| line + "\n").collect()
    }
}

/// The connections of the parties a call may have.
#[derive(Clone)]
pub struct PartyConnections {
    log: Arc<ConnectionLog>,
    /// Each role, and where it is bound.
    roles: Vec<(String, SocketAddr)>,
}

impl PartyConnections {
    pub fn new(log: Arc<ConnectionLog>, roles: &[(&str, SocketAddr)]) -> Self {
        let roles = roles.iter().map(|(role, at)| (role.to_string(), *at)).collect();
        Self { log, roles }
    }

    /// The end of each connection opened by a role that `took_part` and that was down at an
    /// instant from `since` to `until`, or ended between them.
    pub fn ended(
        &self,
        took_part: impl Fn(&str) -> bool,
        since: i64,
        until: i64,
    ) -> Vec<ConnectionEnd> {
        let of_call = self.roles.iter().filter(|(role, _)| took_part(role));
        let parties = of_call.map(|(_, at)| *at).collect();
        self.log.ended(&parties, since, until)
    }
}

/// One connection: the party's address, the other end, and which of them opened it.
#[derive(Clone, Copy)]
struct Whose {
    party: SocketAddr,
    to: SocketAddr,
    is_own: bool,
}

#[cfg(test)]
mod counted;
#[cfg(test)]
mod cut_off;
#[cfg(test)]
mod kept;
#[cfg(test)]
mod outage;
#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_call_met_the_ends_of_its_own_parties_alone() {
        let at = |port: u16| SocketAddr::from(([192, 0, 2, 1], port));
        let (alice, bob, charlie, outside) = (at(6000), at(6001), at(6002), at(5060));
        let log = Arc::new(ConnectionLog::new(Clock::test_at(1_000)));
        for party in [alice, bob, charlie] {
            log.note(Whose { party, to: outside, is_own: true }, Happened::Opened);
            log.note(Whose { party, to: outside, is_own: true }, Happened::Closed);
        }
        log.note(Whose { party: alice, to: outside, is_own: true }, Happened::Opened);
        let roles = [("alice", alice), ("bob", bob), ("charlie", charlie)];
        let parties = PartyConnections::new(log, &roles);
        let again: Vec<_> = parties
            .ended(|role| role != "charlie", 1_000, 1_000)
            .into_iter()
            .map(|end| end.again_after_ms)
            .collect();
        assert_eq!(again, [Some(0), None]);
        assert!(parties.ended(|role| role == "alice", 1_001, 2_000).is_empty());
        assert_eq!(parties.ended(|role| role == "bob", 1_001, 2_000).len(), 1, "still down");
    }

    /// A connection the system opened stands for the address the party connects to it at,
    /// of the same IP; a party's own, and one the system never opened, for none.
    #[tokio::test(start_paused = true)]
    async fn the_system_s_own_connection_stands_for_the_side_the_party_connects_to() {
        let at = |host: u8, port| SocketAddr::from(([192, 0, 2, host], port));
        let (party, side, from) = (at(1, 6000), at(9, 5060), at(9, 40_000));
        let log = ConnectionLog::new(Clock::test_at(0));
        log.note(Whose { party, to: side, is_own: true }, Happened::Opened);
        for to in [from, at(8, 40_000)] {
            log.note(Whose { party, to, is_own: false }, Happened::Opened);
        }
        assert_eq!(log.side_of(party, from), Some(side));
        for other in [side, at(9, 40_001), at(8, 40_000)] {
            assert_eq!(log.side_of(party, other), None, "{other}");
        }
        log.note(Whose { party, to: at(9, 5062), is_own: true }, Happened::Opened);
        assert_eq!(log.side_of(party, from), None, "of two sides");
    }
}
