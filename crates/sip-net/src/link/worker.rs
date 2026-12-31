//! The worker's end: it accepts the connections of the front proxies, and serves an
//! endpoint per outside address, which reads and sends as if the peers were connected
//! to it. The source of what it reads is the proxy, as over UDP.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use sip_clock::Clock;
use sip_message::header::Via;
use sip_message::{Bytes, CustomParser, SipMessage, SipParser, Transport};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::end::{bump, End, Inlet, LinkCounters};
use super::endpoint::{LinkEndpoint, Way, Whose};
use super::facts::{CameOn, GoesTo, OfTheLink, Outside};
use super::limits::LinkLimits;
use super::line::Line;
use super::outbox::{About, Given};
use super::proxy::LetGo;
use super::word;
use crate::net::UdpEndpoint;
use crate::parse_guard::parse_datagram;
use crate::poison;
use crate::stream::{
    canonical, ByteListener, ByteStreams, CloseReason, CountedStream, Ends, PeerKey, PeerKeys,
    PeerName, ANSWER,
};
use crate::types::{ConnectionId, Handed, PeerAt, Recipient, SendError, SendErrorKind, UdpPacket};

/// The wait after a failed accept, so that a lasting failure does not spin.
const ACCEPT_PAUSE: Duration = Duration::from_millis(10);

/// Whether an address may be a front proxy's.
pub type MayBeProxy = Arc<dyn Fn(IpAddr) -> bool + Send + Sync>;

/// What a worker serves its links with.
pub struct WorkerLinksOpts {
    /// The worker's own address: where the proxies reach it.
    pub local: SocketAddr,
    /// The outside addresses, each with an endpoint of its own.
    pub outsides: Vec<Outside>,
    /// The groups of those addresses that are one door: a peer whose call came by one may be
    /// connected to another. An address of no group is a door of its own.
    pub doors: Vec<Vec<SocketAddr>>,
    /// What a link says of a peer is believed, so a connection from any other address is
    /// closed unread.
    pub may_be_proxy: MayBeProxy,
    pub limits: LinkLimits,
    pub clock: Clock,
}

struct Shared {
    local: SocketAddr,
    may_be_proxy: MayBeProxy,
    doors: Vec<Vec<SocketAddr>>,
    end: End,
    serials: AtomicU32,
    keys: PeerKeys,
    /// The name of each peer heard, by its key: an answer names a connection, and so
    /// its peer.
    named: Mutex<HashMap<PeerKey, PeerName>>,
    is_leaving: AtomicBool,
}

struct Own {
    shared: Arc<Shared>,
    accepting: JoinHandle<()>,
}

impl Drop for Own {
    fn drop(&mut self) {
        self.accepting.abort();
        self.shared.end.release();
    }
}

/// The links of a worker, held as long as this or an endpoint of it is.
#[derive(Clone)]
pub struct WorkerLinks(Arc<Own>);

/// The [`doors`](WorkerLinksOpts::doors) of `outsides`, each an address and its realm.
pub fn doors<'a>(
    outsides: impl IntoIterator<Item = (SocketAddr, Option<&'a str>)>,
) -> Vec<Vec<SocketAddr>> {
    let mut doors: BTreeMap<&str, Vec<SocketAddr>> = BTreeMap::new();
    for (address, realm) in outsides {
        if let Some(realm) = realm {
            doors.entry(realm).or_default().push(address);
        }
    }
    doors.into_values().collect()
}

impl WorkerLinks {
    pub async fn listen(
        streams: Arc<dyn ByteStreams>,
        opts: WorkerLinksOpts,
    ) -> std::io::Result<Self> {
        let listener = streams.listen(opts.local).await?;
        let shared = Arc::new(Shared {
            local: listener.local_addr(),
            may_be_proxy: opts.may_be_proxy,
            doors: opts.doors,
            end: End::new(&opts.outsides, opts.limits, opts.clock),
            serials: AtomicU32::new(1),
            keys: PeerKeys::default(),
            named: Mutex::default(),
            is_leaving: AtomicBool::default(),
        });
        let accepting = tokio::spawn(shared_loop::run(accept(shared.clone(), listener)));
        Ok(Self(Arc::new(Own { shared, accepting })))
    }

    /// The endpoint of each outside address, in the order stated. The address a message
    /// is sent to is not read: it goes to a front proxy, whose the outside address is.
    pub fn endpoints(&self) -> Vec<Box<dyn UdpEndpoint>> {
        let endpoint = |inlet: &Arc<Inlet>| -> Box<dyn UdpEndpoint> {
            Box::new(LinkEndpoint { inlet: inlet.clone(), way: self.0.clone() })
        };
        self.0.shared.end.inlets().iter().map(endpoint).collect()
    }

    /// Each outside address a proxy is heard to hold, and where the links of that one leave
    /// from.
    pub fn holders(&self) -> Vec<(Outside, IpAddr)> {
        let inlets = self.0.shared.end.inlets().iter();
        inlets.filter_map(|inlet| Some((inlet.outside, inlet.holder.proxy()?))).collect()
    }

    pub fn counters(&self) -> LinkCounters {
        self.0.shared.end.counters()
    }
}

/// `message`, a request as a proxy was to write it, as this worker gave it to that proxy:
/// without the Via the proxy pushed.
fn as_given(message: Bytes) -> Option<Bytes> {
    #[expect(clippy::disallowed_methods, reason = "a proxy of this stack wrote it")]
    let parser = CustomParser::built();
    let parsed = parse_datagram(message, |raw| parser.parse_shared(raw));
    let SipMessage::Request(written) = parsed.ok()?.ok()? else { return None };
    Some(written.thaw().pop_top::<Via>().ok()?.freeze().ok()?.image().clone())
}

/// Whether `other` is another line of the proxy of `line`.
fn is_beside(other: &Line, line: &Line) -> bool {
    other.serial != line.serial && other.far.ip() == line.far.ip()
}

async fn accept(shared: Arc<Shared>, listener: Box<dyn ByteListener>) {
    loop {
        let Ok((stream, Ends { peer, .. })) = listener.accept().await else {
            tokio::time::sleep(ACCEPT_PAUSE).await;
            continue;
        };
        let proxy = canonical(peer);
        if !(shared.may_be_proxy)(proxy.ip()) {
            bump(&shared.end.tally.turned_away);
            tracing::warn!(from = %proxy, "a link from an address that is no front proxy's");
            continue;
        }
        let shared = shared.clone();
        tokio::spawn(shared_loop::run(async move { shared.serve(stream, proxy).await }));
    }
}

impl Shared {
    /// Carries the link of `proxy` on `stream`, and on each connection it opens in time for
    /// one that broke. What its machine may not have goes on that one, else on another line
    /// of that proxy, else on the most recent one: a proxy gone for good left its outside
    /// addresses to it. A copy has the branch of the first at any proxy (RFC 3261 §16.11): the
    /// transaction of the peer absorbs it while it is open.
    async fn serve(&self, stream: Box<dyn CountedStream>, proxy: SocketAddr) {
        if self.is_leaving.load(Relaxed) {
            return;
        }
        let Err(mut stream) = self.resume(stream, proxy) else {
            return self.end.count_resumed();
        };
        let serial = self.serials.fetch_add(1, Relaxed);
        let line = Arc::new(Line::new(serial, proxy, &self.end.limits));
        if !self.end.hold(&line, self.end.limits.max_lines) {
            return bump(&self.end.tally.turned_away);
        }
        let take_back = || {
            let another = |_: &Given| {
                let beside = self.end.line(|other| is_beside(other, &line));
                beside.or_else(|| self.end.line(|other| other.serial != line.serial))
            };
            let moved = self.end.take_back(&line, another, |inlet, to: GoesTo, message| {
                let its_own = if to.handed.is_some() { as_given(message) } else { Some(message) };
                if let Some(message) = its_own {
                    inlet.tell_unreached(&message, line.far);
                }
            });
            self.end.tally.to_the_other.fetch_add(moved, Relaxed);
        };
        let _held = LetGo { end: &self.end, line: &line, take_back: &take_back };
        loop {
            let take = |message: Bytes| self.take(&line, message);
            let counted = |stream: &_| CountedStream::unacknowledged(AsRef::as_ref(stream));
            let told = (take_back, || self.end.tell_settled());
            let ended = line.carry((stream, counted), &self.end.limits, take, told).await;
            if ended.reason == CloseReason::Framing {
                bump(&self.end.tally.misread);
            }
            if self.is_leaving.load(Relaxed) {
                tracing::info!(%proxy, reason = ended.reason.label(), "the link of a proxy ended");
                return;
            }
            tracing::warn!(%proxy, reason = ended.reason.label(), "the link of a proxy broke");
            if !ended.may_resume || self.end.line(|other| is_beside(other, &line)).is_some() {
                return;
            }
            line.outbox.rewind();
            let next = timeout(self.end.limits.resumed_within, line.next_connection()).await;
            let Ok(Ok(next)) = next else { return };
            stream = next;
        }
    }

    /// Has a line of `proxy` whose connection broke go on over `stream`; gives it back where
    /// none waits. The kernel gives a proxy another port for each, so its IP address tells it.
    fn resume(
        &self,
        stream: Box<dyn CountedStream>,
        proxy: SocketAddr,
    ) -> Result<(), Box<dyn CountedStream>> {
        let mut stream = stream;
        for line in self.end.lines_from(proxy.ip()) {
            match line.resume(stream) {
                Ok(()) => return Ok(()),
                Err(given_back) => stream = given_back,
            }
        }
        Err(stream)
    }

    async fn take(&self, line: &Line, message: Bytes) {
        let Some((came, message)) = self.end.read::<CameOn>(&message) else { return };
        match came.of_the_link {
            Some(OfTheLink::Leaving) => return,
            Some(OfTheLink::Held { ago }) => return self.hear(line, (came.outside, ago), message),
            None => {}
        }
        if let Some(handed) = came.handed {
            return self.hand_on(line, (came.outside, handed), message);
        }
        if came.unreached && !message.starts_with(ANSWER) {
            return bump(&self.end.tally.misread);
        }
        let key = came.peer.as_ref().map(|peer| {
            let key = self.keys.of(&peer.name);
            poison::link(&self.named).entry(key).or_insert_with(|| peer.name.clone());
            key
        });
        let connection = Some(ConnectionId::of_peer(u64::from(line.serial), key));
        let packet = UdpPacket::unparsed(message, line.far, 0);
        let unreached = came.unreached;
        let packet =
            UdpPacket { connection, peer: came.peer, zone: came.zone, unreached, ..packet };
        if let Some(inlet) = self.end.inlet(came.outside).filter(|_| !unreached) {
            inlet.holder.was(line.far.ip(), self.before(self.end.limits.settled_within));
        }
        self.end.deliver(line, came.outside, packet).await;
    }

    /// Has another proxy than that of `line`, which found nobody there, send `message` where
    /// `handed` says. With none, the request it was made of reached nobody.
    fn hand_on(&self, line: &Line, (outside, handed): (Outside, Handed), message: Bytes) {
        let or_on = handed.peer.as_ref().map(|_| self.beside(outside.address));
        let handed = Handed { or_on: or_on.unwrap_or_default(), ..handed };
        let facts = GoesTo { outside, peer: None, of_the_link: None, handed: Some(handed) };
        let another = || Some((self.end.line(|other| other.far.ip() != line.far.ip())?, None));
        if self.end.put(another, &facts, &message).is_ok() {
            return bump(&self.end.tally.handed);
        }
        if let (Some(inlet), Some(message)) = (self.end.inlet(outside), as_given(message)) {
            inlet.tell_unreached(&message, line.far);
        }
    }

    /// The time, on this worker's clock, `ago` from now.
    fn before(&self, ago: Duration) -> i64 {
        let ago = i64::try_from(ago.as_millis()).unwrap_or(i64::MAX);
        self.end.clock.now_ms().saturating_sub(ago)
    }

    /// The proxy of `line` says, by `said`, that a connection opened at `outside`, `ago`.
    fn hear(&self, line: &Line, (outside, ago): (Outside, Duration), said: Bytes) {
        let Some(inlet) = self.end.inlet(outside) else {
            return self.end.count_unserved(line, outside);
        };
        inlet.holder.was(line.far.ip(), self.before(ago));
        let of_the_link = Some(OfTheLink::Held { ago });
        let stated = GoesTo { outside, peer: None, of_the_link, handed: None };
        let answer = move || word::answers(&stated, &said);
        line.outbox.say(About::Holding(outside), Box::new(answer));
    }

    /// The other addresses of the door `address` is of.
    fn beside(&self, address: SocketAddr) -> Vec<SocketAddr> {
        let door = self.doors.iter().find(|door| door.contains(&address));
        door.into_iter().flatten().copied().filter(|other| *other != address).collect()
    }

    /// The line of `connection` where it is still open and its proxy holds `outside`, else
    /// one of the proxy that does, else that of `connection`, else the most recent.
    fn line_for(&self, outside: Outside, connection: Option<ConnectionId>) -> Option<Arc<Line>> {
        let its_own = connection.map(|connection| connection.number());
        let its_own = its_own.and_then(|n| self.end.line(|line| u64::from(line.serial) == n));
        let holder = self.end.inlet(outside).and_then(|inlet| inlet.holder.proxy());
        if its_own.as_ref().is_some_and(|line| Some(line.far.ip()) == holder) {
            return its_own;
        }
        let held = holder.and_then(|proxy| self.end.line(|line| line.far.ip() == proxy));
        held.or(its_own).or_else(|| self.end.line(|_| true))
    }
}

#[async_trait]
impl Way for Own {
    fn local(&self) -> SocketAddr {
        self.shared.local
    }

    /// No other proxy is taken from here on, nor a connection in place of one that breaks.
    async fn leave(&self) -> bool {
        let shared = &self.shared;
        shared.is_leaving.store(true, Relaxed);
        self.accepting.abort();
        let Some(outside) = shared.end.inlets().first().map(|inlet| inlet.outside) else {
            return false;
        };
        let ends = |line: &Line| (shared.local, line.far);
        let asking = |line: &Line| word::asks_for_no_more(outside, ends(line), line.serial);
        shared.end.ask_for_no_more(asking).await;
        true
    }

    fn clock(&self) -> &Clock {
        &self.shared.end.clock
    }

    fn send(
        &self,
        buf: &[u8],
        outside: Outside,
        _: SocketAddr,
        whose: Whose<'_>,
    ) -> Result<(), SendError> {
        let (peer, connection) = match whose {
            Whose::To(Some(Recipient::Peer(peer))) => (Some(peer.clone()), None),
            Whose::To(Some(Recipient::Connection(connection))) => {
                let named = poison::link(&self.shared.named);
                let name = connection.peer().and_then(|key| named.get(&key).cloned());
                (name.map(PeerAt::from), Some(*connection))
            }
            Whose::To(None | Some(Recipient::Handed(_))) | Whose::Of(..) => (None, None),
        };
        let or_on = || self.shared.beside(outside.address);
        let peer = peer.map(|peer| PeerAt { or_on: or_on(), ..peer });
        if peer.is_some() != (outside.transport == Transport::Tls) {
            bump(&self.shared.end.tally.unsent);
            let message = "peers are named over TLS, and there alone".to_string();
            return Err(SendError { message, kind: SendErrorKind::NotConnected });
        }
        let facts = GoesTo { outside, peer, of_the_link: None, handed: None };
        let line = || Some((self.shared.line_for(outside, connection)?, None));
        self.shared.end.put(line, &facts, buf).map(drop)
    }

    fn reached(&self, outside: Outside, recipient: &Recipient) -> Option<SocketAddr> {
        let connection = match recipient {
            Recipient::Connection(connection) => Some(*connection),
            Recipient::Peer(_) | Recipient::Handed(_) => None,
        };
        self.shared.line_for(outside, connection).map(|line| line.far)
    }
}
