//! When each connection of a party opened and ended, and how it ended: what tells a peer
//! that reconnected at once from one that was late. And each one the system opened to a
//! party that does not listen.

use std::collections::{BTreeSet, HashMap};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use serde::Serialize;
use sip_clock::Clock;
use sip_message::Transport;
use sip_net::stream::{ByteStream, Ends, Insecure, PeerName, Secured, Securing};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;

use super::ConnectedParty;

/// The most events kept: a run whose peers flap past it says how many it left out.
const KEPT: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Happened {
    /// Ready to carry SIP.
    Opened,
    /// The other end closed it cleanly.
    Closed,
    /// It broke: reset, or no word of the other end for too long.
    Broken,
    /// This side let it go.
    Dropped,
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
}

/// A connection of a party's own that ended, in the result of a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Loss {
    pub party: SocketAddr,
    pub to: SocketAddr,
    pub at_ms: i64,
    /// How long after it the party had one there again; `None` where it had not yet.
    pub again_after_ms: Option<i64>,
}

/// The end of a connection, in a call's record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConnectionEnd {
    pub at_ms: i64,
    /// How long after it the party had one there again; `None` where it had not yet.
    pub again_after_ms: Option<i64>,
}

/// How a party's own connections to one address stand.
#[derive(Default)]
struct Standing {
    open: usize,
    /// Why some did not open, or broke, each reason once.
    failed: BTreeSet<String>,
}

#[derive(Default)]
struct Events {
    kept: Vec<ConnectionEvent>,
    left_out: u64,
    opened: u64,
    refused: u64,
    /// By the party and the address it connects to.
    own: HashMap<(SocketAddr, SocketAddr), Standing>,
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
        let Whose { party, to, is_own } = whose;
        let event = ConnectionEvent { at_ms: self.clock.now_ms(), party, is_own, to, happened };
        if is_own {
            self.open.send_modify(|open| match happened {
                Happened::Opened => *open = open.saturating_add(1),
                _ => *open = open.saturating_sub(1),
            });
        }
        let mut events = self.events.lock().expect("the events");
        if happened == Happened::Refused {
            events.refused = events.refused.saturating_add(1);
        }
        if is_own {
            let is_open = happened == Happened::Opened;
            events.opened = events.opened.saturating_add(is_open.into());
            let standing = events.own.entry((party, to)).or_default();
            standing.open = match is_open {
                true => standing.open.saturating_add(1),
                false => standing.open.saturating_sub(1),
            };
        }
        if events.kept.len() < KEPT {
            events.kept.push(event);
        } else {
            events.left_out = events.left_out.saturating_add(1);
        }
    }

    fn failed(&self, Whose { party, to, .. }: Whose, why: String) {
        let mut events = self.events.lock().expect("the events");
        events.own.entry((party, to)).or_default().failed.insert(why);
    }

    /// Why `party` has no connection to `to`, where it has none.
    pub(super) fn missing(&self, party: SocketAddr, to: SocketAddr) -> Option<String> {
        let events = self.events.lock().expect("the events");
        match events.own.get(&(party, to)) {
            Some(standing) if standing.open > 0 => None,
            standing => {
                let failed = standing.map(|standing| &standing.failed);
                let failed = failed.filter(|failed| !failed.is_empty());
                Some(failed.map_or_else(
                    || "nobody took the connection".to_string(),
                    |failed| failed.iter().map(String::as_str).collect::<Vec<_>>().join(", "),
                ))
            }
        }
    }

    /// The events so far, the first first, and how many more were left out.
    pub fn events(&self) -> (Vec<ConnectionEvent>, u64) {
        let events = self.events.lock().expect("the events");
        (events.kept.clone(), events.left_out)
    }

    /// How many connections the parties opened.
    pub fn opened_so_far(&self) -> u64 {
        self.events.lock().expect("the events").opened
    }

    /// The end of each connection the parties opened, so far.
    pub fn losses(&self) -> Vec<Loss> {
        self.ends(|_| true)
    }

    /// How many times the system connected to a party that does not listen.
    pub fn refused(&self) -> u64 {
        self.events.lock().expect("the events").refused
    }

    /// Each end, from `since` to `until`, of a connection one of `parties` opened.
    fn ended(&self, parties: &[SocketAddr], since: i64, until: i64) -> Vec<ConnectionEnd> {
        let losses = self
            .ends(|event| (since..=until).contains(&event.at_ms) && parties.contains(&event.party));
        let end = |Loss { at_ms, again_after_ms, .. }| ConnectionEnd { at_ms, again_after_ms };
        losses.into_iter().map(end).collect()
    }

    /// The end of each connection the parties opened that `is_asked`.
    fn ends(&self, is_asked: impl Fn(&ConnectionEvent) -> bool) -> Vec<Loss> {
        let events = self.events.lock().expect("the events");
        let own = || events.kept.iter().enumerate().filter(|(_, event)| event.is_own);
        let ended =
            own().filter(|(_, event)| event.happened != Happened::Opened && is_asked(event));
        let again = |place: usize, end: &ConnectionEvent| {
            let mut later = own().filter(|(at, _)| *at > place).map(|(_, event)| event);
            let is_it = |event: &&ConnectionEvent| {
                (event.party, event.to, event.happened) == (end.party, end.to, Happened::Opened)
            };
            later.find(is_it).map(|event| event.at_ms.saturating_sub(end.at_ms))
        };
        let loss = |(at, end): (usize, &ConnectionEvent)| Loss {
            party: end.party,
            to: end.to,
            at_ms: end.at_ms,
            again_after_ms: again(at, end),
        };
        ended.map(loss).collect()
    }

    pub fn open_now(&self) -> usize {
        *self.open.borrow()
    }

    /// Resolves once `count` connections the parties opened are open.
    pub async fn opened(&self, count: usize) {
        let mut open = self.open.subscribe();
        let _ = open.wait_for(|open| *open >= count).await;
    }

    /// Resolves once fewer than `count` connections the parties opened are open.
    pub(super) async fn short_of(&self, count: usize) {
        let mut open = self.open.subscribe();
        let _ = open.wait_for(|open| *open < count).await;
    }

    /// The events as JSON, one a line, the last line saying how many were left out if any.
    pub fn lines(&self) -> String {
        let (events, left_out) = self.events();
        let mut lines: Vec<String> =
            events.iter().map(|event| serde_json::to_string(event).unwrap_or_default()).collect();
        if left_out > 0 {
            lines.push(format!("{{\"leftOut\":{left_out}}}"));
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

    /// Each end, from `since` to `until`, of a connection opened by a role that `took_part`.
    pub fn ended(
        &self,
        took_part: impl Fn(&str) -> bool,
        since: i64,
        until: i64,
    ) -> Vec<ConnectionEnd> {
        let of_call = self.roles.iter().filter(|(role, _)| took_part(role));
        let parties: Vec<SocketAddr> = of_call.map(|(_, at)| *at).collect();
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

/// What secures `party`, each connection noted, and each one opened to it refused where it
/// does not listen.
pub(super) struct Noting {
    party: ConnectedParty,
    log: Arc<ConnectionLog>,
}

impl Noting {
    pub fn new(party: ConnectedParty, log: Arc<ConnectionLog>) -> Self {
        Self { party, log }
    }

    fn noted(&self, secured: Secured, ends: Ends, is_own: bool) -> Secured {
        let whose = Whose { party: self.party.at, to: ends.peer, is_own };
        let log = self.log.clone();
        log.note(whose, Happened::Opened);
        let stream = Noted { inner: secured.stream, log, whose, has_ended: false };
        Secured { stream: Box::new(stream), ..secured }
    }
}

#[async_trait]
impl Securing for Noting {
    async fn accept(&self, stream: ByteStream, ends: Ends) -> Result<Secured, Insecure> {
        if !self.party.listens {
            let whose = Whose { party: self.party.at, to: ends.peer, is_own: false };
            self.log.note(whose, Happened::Refused);
            return Err(Insecure::Unnamed);
        }
        let secured = self.party.securing.accept(stream, ends).await;
        secured.map(|secured| self.noted(secured, ends, false))
    }

    async fn connect(
        &self,
        stream: ByteStream,
        ends: Ends,
        to: &PeerName,
    ) -> Result<Secured, Insecure> {
        let secured = self.party.securing.connect(stream, ends, to).await;
        if let Err(why) = &secured {
            let whose = Whose { party: self.party.at, to: ends.peer, is_own: true };
            self.log.failed(whose, why.to_string());
        }
        secured.map(|secured| self.noted(secured, ends, true))
    }

    fn transport(&self) -> Transport {
        self.party.securing.transport()
    }

    fn expected(&self, address: SocketAddr) -> Vec<PeerName> {
        self.party.securing.expected(address)
    }

    fn named_by(&self, address: SocketAddr) -> Option<PeerName> {
        self.party.securing.named_by(address)
    }

    fn places(&self, peer: &PeerName) -> Vec<SocketAddr> {
        self.party.securing.places(peer)
    }

    fn knows(&self, address: IpAddr) -> bool {
        self.party.securing.knows(address)
    }

    fn own_ends_at(&self) -> Option<Duration> {
        self.party.securing.own_ends_at()
    }

    fn kept(&self) -> Option<watch::Receiver<Arc<[PeerName]>>> {
        self.party.securing.kept()
    }
}

/// A connection whose end is noted, once.
struct Noted {
    inner: ByteStream,
    log: Arc<ConnectionLog>,
    whose: Whose,
    has_ended: bool,
}

impl Noted {
    fn end(&mut self, how: Happened) {
        if !std::mem::replace(&mut self.has_ended, true) {
            self.log.note(self.whose, how);
        }
    }

    fn seen<T>(&mut self, polled: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if let Poll::Ready(Err(why)) = &polled {
            if self.whose.is_own && !self.has_ended {
                self.log.failed(self.whose, why.to_string());
            }
            self.end(Happened::Broken);
        }
        polled
    }
}

impl Drop for Noted {
    fn drop(&mut self) {
        self.end(Happened::Dropped);
    }
}

impl AsyncRead for Noted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let (held, room) = (buf.filled().len(), buf.remaining());
        let polled = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(polled, Poll::Ready(Ok(()))) && room > 0 && buf.filled().len() == held {
            self.end(Happened::Closed);
        }
        self.seen(polled)
    }
}

impl AsyncWrite for Noted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.inner).poll_write(cx, bytes);
        self.seen(polled)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let polled = Pin::new(&mut self.inner).poll_flush(cx);
        self.seen(polled)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod kept;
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
        assert!(parties.ended(|_| true, 1_001, 2_000).is_empty());
    }
}
