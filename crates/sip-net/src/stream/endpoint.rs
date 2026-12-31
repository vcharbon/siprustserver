//! A stream listener as an endpoint: messages in and out by address.

use std::net::SocketAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use sip_clock::Clock;
use sip_message::{Bytes, Transport};
use tokio::runtime::Handle;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::bytes::{ByteListener, ByteStream, ByteStreams};
use super::connection::{serve, Held};
use super::counters::{bump, CloseReason, StreamCounters, Tally};
use super::dials::{DialledTo, Dials};
use super::door::{Door, Guest, TurnedAway};
use super::inbound::Inbound;
use super::keeping::keep;
use super::limits::{places, BindStreamOpts, StreamLimits};
use super::outbox::{Given, Refused};
use super::secure::{Ends, Insecure, PeerKey, PeerKeys, PeerName, Securing};
use super::securings::Securings;
use super::table::{Connection, Table};
use super::zone::{zone_at, TrustZone, TrustZoneOf, Unplaced};
use crate::net::{Counters, UdpEndpoint};
use crate::traffic::{Counted, OpenedBy, Traffic};
use crate::types::{
    BindError, BindErrorReason, Closed, ConnectionId, OpenAt, PeerTap, PreIngressHook, Recipient,
    RecvTap, SendError, SendErrorKind, Sign, UdpEndpointCounters, UdpPacket, UnreachedTap, Unsent,
};

/// How a response begins.
pub(crate) const ANSWER: &[u8] = b"SIP/2.0 ";

/// The wait after a failed accept, so that a lasting failure (no descriptor
/// left) does not spin.
const ACCEPT_PAUSE: Duration = Duration::from_millis(10);

/// What the endpoint and its connections' tasks share.
pub(super) struct Shared {
    pub streams: Arc<dyn ByteStreams>,
    pub local: SocketAddr,
    pub limits: StreamLimits,
    pub table: Table,
    pub inbound: Inbound,
    pub datagrams: Counters,
    pub tally: Tally,
    pub traffic: Arc<Traffic>,
    pub pre_ingress: Option<PreIngressHook>,
    unreached: OnceLock<UnreachedTap>,
    signs: OnceLock<PeerTap>,
    pub clock: Clock,
    pub securing: Option<Arc<dyn Securing>>,
    zone_of: Option<TrustZoneOf>,
    securing_on: Handle,
    /// The accepted connections being secured.
    securings: Securings,
    /// The dialled ones that may be at once.
    pub securings_dialled: Arc<Semaphore>,
    pub dials: Arc<Dials>,
    door: Arc<Door>,
    pub peers: PeerKeys,
}

/// Leaves nothing of a connection served once dropped, however its task ends.
struct Served<'a> {
    shared: &'a Shared,
    connection: &'a Connection,
    counted: Counted,
}

impl Drop for Served<'_> {
    fn drop(&mut self) {
        self.shared.tally.closed(self.counted.ended);
        self.shared.forget(self.connection);
    }
}

impl Shared {
    pub async fn run(&self, connection: &Connection, held: Held, opened_by: OpenedBy) {
        let peer = held.peer.as_ref().map(|identity| &identity.name);
        let counted = Counted::open(self.traffic.met(peer), (self.transport(), opened_by));
        let mut served = Served { shared: self, connection, counted };
        served.counted.ended = serve(self, connection, held, opened_by).await;
        if served.counted.ended == CloseReason::RefusedByPeer {
            connection.outbox.finish();
            tracing::warn!(peer = %connection.peer, "the peer refused this side's connection");
            for given in connection.outbox.take_unheard() {
                self.lose(given, connection, false);
            }
        }
    }

    fn counters(&self) -> StreamCounters {
        let own_ends_at = self.securing.as_ref().and_then(|securing| {
            catch_unwind(AssertUnwindSafe(|| securing.own_ends_at())).unwrap_or_default()
        });
        let mut counters = self.tally.read();
        counters.securing = count(self.securings.count());
        counters.max_securing = count(self.securings.max());
        counters.inside = count(self.door.count());
        counters.max_inside = count(self.limits.door.max_connections);
        counters.unwritten = count(self.table.unwritten());
        counters.own_ends_at = own_ends_at;
        counters
    }

    pub fn transport(&self) -> Transport {
        self.securing.as_ref().map_or(Transport::Tcp, |securing| securing.transport())
    }

    /// Nothing is left on `connection` from here on.
    fn forget(&self, connection: &Connection) {
        connection.outbox.finish();
        self.table.remove(connection);
        connection.outbox.leave();
        let unsent = u64::try_from(connection.outbox.unwritten()).unwrap_or(u64::MAX);
        self.tally.unsent.fetch_add(unsent, Ordering::Relaxed);
    }

    /// [`forget`](Self::forget) a connection that never opened, each message
    /// that waited on it told to the unreached tap: `is_unanswered` where nobody answered.
    pub fn give_up(&self, connection: &Connection, is_unanswered: bool) {
        connection.outbox.give_up(is_unanswered);
        for given in connection.outbox.take_waiting() {
            self.lose(given, connection, is_unanswered);
        }
        self.forget(connection);
    }

    pub fn tell_sign(&self, connection: &Connection, sign: Sign) {
        if let Some(tap) = self.signs.get() {
            tap(connection.peer, sign);
        }
    }

    fn tell_unreached(&self, unsent: Unsent) {
        if let Some(tap) = self.unreached.get() {
            bump(&self.tally.unreached);
            tap(unsent);
        }
    }

    /// Tells that `given`, which its sender takes for sent, never reached the peer
    /// of `connection`, `is_unanswered` where nobody answered there; or counts it as unsent
    /// where nobody listens.
    pub fn lose(&self, given: Given, connection: &Connection, is_unanswered: bool) {
        self.traffic.of(connection.meant_for.as_ref()).unreached();
        if self.unreached.get().is_none() {
            bump(&self.tally.unsent);
        }
        let (to, peer) = (connection.peer, connection.meant_for.clone());
        let Given { message, is_handed } = given;
        let may_leave_elsewhere = is_unanswered && !is_handed;
        self.tell_unreached(Unsent { message, to, peer, may_leave_elsewhere });
    }

    /// What `securing` makes of a connection by `deadline`, on the runtime for
    /// it, unless it is `given_up` before. A panic there refuses the connection. One that
    /// holds its thread is waited for no longer; what it holds is let go of once that
    /// thread goes on.
    pub async fn secured<T: Send + 'static>(
        &self,
        (deadline, given_up): (Instant, impl std::future::Future<Output = ()>),
        securing: impl std::future::Future<Output = Result<T, Insecure>> + Send + 'static,
    ) -> Result<T, Insecure> {
        let bounded = async move {
            tokio::time::timeout_at(deadline, securing).await.unwrap_or(Err(Insecure::Slow))
        };
        let mut task = self.securing_on.spawn(bounded);
        let given_up = tokio::select! {
            biased;
            secured = &mut task => return secured.unwrap_or(Err(Insecure::Fault)),
            () = tokio::time::sleep_until(deadline) => Insecure::Slow,
            () = given_up => Insecure::Crowded,
        };
        task.abort();
        Err(given_up)
    }

    /// Serves `stream`, which `peer` opened, once its peer is known where the
    /// listener secures connections. Its place among those being secured, and
    /// `guest`, are kept as long as its socket is: what never ends piles up no further
    /// than the places.
    async fn admit(&self, stream: ByteStream, ends: Ends, guest: Guest) {
        let peer = ends.peer;
        let Some(securing) = self.securing.clone() else {
            return match self.zone_of(peer) {
                Ok(zone) => self.serve_accepted(Held::plain(stream, zone), peer, guest).await,
                Err(Unplaced) => self.turn_away(TurnedAway::Unplaced, peer, None),
            };
        };
        let deadline = self.limits.secured_by();
        let is_known = securing.knows(peer.ip());
        let Some(entered) = self.securings.enter(peer.ip(), is_known) else {
            return self.leave_unsecured(Insecure::Crowded, peer);
        };
        let mut given_up = std::pin::pin!(entered.given_up());
        let place = tokio::select! {
            place = self.securings.place(entered.listed) => place,
            () = tokio::time::sleep_until(deadline) => None,
            () = &mut given_up => None,
        };
        let Some(place) = place else {
            return self.leave_unsecured(Insecure::Crowded, peer);
        };
        let securing = async move {
            let _place = place;
            securing.accept(stream, ends).await.map(|secured| (secured, guest))
        };
        match self.secured((deadline, given_up), securing).await {
            Ok((secured, guest)) => {
                self.serve_accepted(Held::secured(secured), peer, guest).await;
            }
            Err(reason) => self.leave_unsecured(reason, peer),
        }
    }

    /// The zone of the peer at `peer` on a plain connection; `None` where the host tells
    /// none apart.
    pub fn zone_of(&self, peer: SocketAddr) -> Result<Option<TrustZone>, Unplaced> {
        zone_at(self.zone_of.as_ref(), peer.ip())
    }

    /// Counts and tells why `peer` is not let in: nothing it sent is told.
    fn leave_unsecured(&self, reason: Insecure, peer: SocketAddr) {
        self.tally.insecure(reason);
        tracing::debug!(%peer, %reason, "a peer's connection was not secured");
    }

    /// Counts and tells why `peer`, authenticated or not, is not let in.
    fn turn_away(&self, reason: TurnedAway, peer: SocketAddr, name: Option<&PeerName>) {
        self.tally.turned_away(reason);
        let name = name.map(PeerName::as_str);
        tracing::debug!(%peer, name, reason = reason.label(), "a connection was not let in");
    }

    async fn serve_accepted(&self, held: Held, peer: SocketAddr, mut guest: Guest) {
        let who = held.peer.as_ref().map(|identity| self.peers.of(&identity.name));
        if let Some(Err(reason)) = who.map(|who| guest.is(who)) {
            return self.turn_away(reason, peer, held.peer.as_ref().map(|i| &i.name));
        }
        let Some(connection) = self.table.add(peer, who) else { return };
        bump(&self.tally.accepted);
        self.run(&connection, held, OpenedBy::Peer).await;
    }

    /// The most recent connection a message to `dst` goes on, or a new one its
    /// caller opens. Where connections are secured it is that of the
    /// peer expected at `dst`, and none where nobody is, or several are: an address
    /// says who is there to nobody.
    fn way_to(&self, dst: SocketAddr) -> Way {
        if self.securing.is_none() {
            return self.way_at(dst, None);
        }
        let name = self.peer_at(dst).ok_or(Refused::Unserved)?;
        self.way_at(dst, Some((self.peers.of(&name), name)))
    }

    /// The connection to `whom` at `dst`, or a new one, which goes on to the other
    /// places of `whom` should `dst` not answer. None is opened once the endpoint is
    /// released: another machine may reach it.
    fn way_at(&self, dst: SocketAddr, whom: Option<(PeerKey, PeerName)>) -> Way {
        let found = self.table.newest_or_new(dst, whom);
        let (connection, is_new) = found.ok_or(Refused::Unserved)?;
        let others = || {
            let places = connection.meant_for.iter().flat_map(|name| self.places(name));
            places.filter(|place| *place != dst).collect()
        };
        let opening = is_new.then(others);
        Ok(Found { connection, opening, to: DialledTo::Ask })
    }

    /// Where this side connects to `name`, the first to try first, of the addresses
    /// its own leads to.
    fn places(&self, name: &PeerName) -> Vec<SocketAddr> {
        let Some(securing) = self.securing.as_ref() else { return Vec::new() };
        let mut places = securing.places(name);
        places.iter_mut().for_each(|place| *place = canonical(*place));
        places.retain(|place| place.is_ipv4() == self.local.is_ipv4());
        places
    }

    /// The only peer expected at `dst`.
    fn peer_at(&self, dst: SocketAddr) -> Option<PeerName> {
        self.securing.as_ref()?.named_by(dst)
    }

    /// The connection a message for `recipient` goes on, any it named being
    /// closed.
    fn way_of(&self, recipient: &Recipient, dst: SocketAddr, is_answer: bool) -> Way {
        match self.key_of(recipient) {
            Some(who) => self.way_with(who, recipient, dst),
            None if matches!(recipient, Recipient::Handed(_)) && self.securing.is_none() => {
                let mut found = self.way_to(dst)?;
                if is_answer {
                    found.to = DialledTo::Answer;
                }
                Ok(found)
            }
            None if matches!(recipient, Recipient::Connection(_)) => {
                let mut found = self.way_to(dst)?;
                found.to = DialledTo::Answer;
                Ok(found)
            }
            None => Err(Refused::Unserved),
        }
    }

    /// The authenticated peer `recipient` is or was; `None` where nobody is
    /// authenticated.
    fn key_of(&self, recipient: &Recipient) -> Option<PeerKey> {
        match recipient {
            Recipient::Connection(connection) => connection.peer(),
            Recipient::Peer(_) | Recipient::Handed(_) => {
                self.securing.as_ref()?;
                recipient.name().map(|name| self.peers.of(name))
            }
        }
    }

    /// The open connection a message for `recipient`, the peer `who`, goes on, or
    /// where one is opened for it. Several boxes may prove one name: the one meant is
    /// sought first, at `dst`, where it listens, then at that IP address, then by
    /// opening a connection to `dst` where the peer is expected there; and only then
    /// wherever the peer is connected from, or where this side connects to it. Of
    /// several connections one side of a choice takes, the one the peer was last heard
    /// on comes first, then the newest.
    fn open_or_place(&self, who: PeerKey, recipient: &Recipient, dst: SocketAddr) -> Leads {
        let last_at = match recipient {
            Recipient::Peer(peer) => peer.last_at.map(canonical),
            Recipient::Connection(_) | Recipient::Handed(_) => None,
        };
        let open = |is_there: &dyn Fn(SocketAddr) -> bool| {
            let last = last_at.filter(|at| is_there(*at));
            let last = last.and_then(|last| self.table.open_of(who, |at| at == last));
            last.or_else(|| self.table.open_of(who, is_there))
        };
        let there = self.table.open_of(who, |at| at == dst);
        if let Some(there) = there.or_else(|| open(&|at| at.ip() == dst.ip())) {
            return Leads::Open(there);
        }
        if let Some(name) = self.expected_as(who, dst) {
            return Leads::Place(name, dst);
        }
        if let Some(elsewhere) = open(&|_| true) {
            return Leads::Open(elsewhere);
        }
        let Some(name) = recipient.name() else { return Leads::Nowhere };
        let first = self.places(name).into_iter().next();
        first.map_or(Leads::Nowhere, |first| Leads::Place(name.clone(), first))
    }

    fn way_with(&self, who: PeerKey, recipient: &Recipient, dst: SocketAddr) -> Way {
        match self.open_or_place(who, recipient, dst) {
            Leads::Open(connection) => Ok(Found::open(connection)),
            Leads::Place(name, at) => self.way_at(at, Some((who, name))),
            Leads::Nowhere => Err(Refused::Unserved),
        }
    }

    /// The connection this side opens to `name`, at the first of its places.
    fn way_opened_to(&self, name: &PeerName) -> Way {
        let first = self.places(name).into_iter().next().ok_or(Refused::Unserved)?;
        self.way_at(first, Some((self.peers.of(name), name.clone())))
    }

    /// The connection this side opened to `name` last, or opens now. `None` where it
    /// has no place to.
    pub fn connected_to(self: &Arc<Self>, name: &PeerName) -> Option<Arc<Connection>> {
        let opened = self.table.opened_to(self.peers.of(name));
        opened.or_else(|| self.way_opened_to(name).ok().map(|found| self.begin(found)))
    }

    /// The connection `found`, one that is new being opened from here on.
    fn begin(self: &Arc<Self>, found: Found) -> Arc<Connection> {
        let Found { connection, opening, to } = found;
        if let Some(others) = opening {
            self.traffic.met(connection.meant_for.as_ref());
            let (shared, connection) = (self.clone(), connection.clone());
            tokio::spawn(shared_loop::run(
                async move { shared.dial(connection, others, to).await },
            ));
        }
        connection
    }

    /// The name of `who`, where that peer is expected at `dst`.
    fn expected_as(&self, who: PeerKey, dst: SocketAddr) -> Option<PeerName> {
        let expected = self.securing.as_ref()?.expected(dst);
        expected.into_iter().find(|name| self.peers.of(name) == who)
    }

    /// The connection `recipient` names, while it is open.
    fn named_by(&self, recipient: &Recipient) -> Option<Arc<Connection>> {
        match recipient {
            Recipient::Connection(connection) => self.table.get(*connection),
            Recipient::Peer(_) | Recipient::Handed(_) => None,
        }
    }

    /// The address of the connection a send to `recipient` takes, or opens.
    fn reached_on(&self, recipient: &Recipient, dst: SocketAddr) -> SocketAddr {
        if let Some(open) = self.named_by(recipient) {
            return open.peer;
        }
        let Some(who) = self.key_of(recipient) else { return dst };
        match self.open_or_place(who, recipient, dst) {
            Leads::Open(open) => open.peer,
            Leads::Place(_, at) => at,
            Leads::Nowhere => dst,
        }
    }
}

/// Where a message for a peer leads.
enum Leads {
    Open(Arc<Connection>),
    /// To a connection opened to the peer at this address, or being opened.
    Place(PeerName, SocketAddr),
    Nowhere,
}

/// The connection a message goes on.
struct Found {
    connection: Arc<Connection>,
    /// Of one to open, where else its peer may be reached.
    opening: Option<Vec<SocketAddr>>,
    to: DialledTo,
}

impl Found {
    fn open(connection: Arc<Connection>) -> Self {
        Self { connection, opening: None, to: DialledTo::Ask }
    }
}

type Way = Result<Found, Refused>;

async fn accept(shared: Arc<Shared>, listener: Box<dyn ByteListener>) {
    loop {
        let Ok((stream, ends)) = listener.accept().await else {
            bump(&shared.tally.accept_errors);
            tokio::time::sleep(ACCEPT_PAUSE).await;
            continue;
        };
        let ends = Ends { local: canonical(ends.local), peer: canonical(ends.peer) };
        let guest = match shared.door.enter(ends.peer.ip()) {
            Ok(guest) => guest,
            Err(reason) => {
                shared.turn_away(reason, ends.peer, None);
                continue;
            }
        };
        let shared = shared.clone();
        tokio::spawn(shared_loop::run(async move { shared.admit(stream, ends, guest).await }));
    }
}

/// `address` in its one form, an IPv4 one written as IPv6 (RFC 4291 §2.5.5.2) being
/// the IPv4 one: connections are held, sought and opened under it.
pub fn canonical(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(address.ip().to_canonical(), address.port())
}

/// A bound stream listener. A message to an address goes on the most recent
/// connection to it, else on a new one opened there; a message received states
/// the connection it came in on ([`UdpPacket::connection`]).
///
/// Where the listener secures its connections, one is found and read once its
/// peer is known, a message states that peer ([`UdpPacket::peer`]), and a send
/// names a connection received on, or an address where a peer is expected: what
/// is for a peer goes to it or to nobody.
///
/// Dropped, it accepts nothing more, and each connection ends once what waited
/// on it is written.
pub struct StreamEndpoint {
    shared: Arc<Shared>,
    accepting: JoinHandle<()>,
    /// Holds the connections kept open whatever there is to send.
    keeping: Option<JoinHandle<()>>,
}

impl StreamEndpoint {
    /// Listens on `opts.bind.addr` over `streams`.
    pub async fn bind(
        streams: Arc<dyn ByteStreams>,
        opts: BindStreamOpts,
    ) -> Result<Self, BindError> {
        let BindStreamOpts { bind, limits, securing, zone_of, securing_on, traffic } = opts;
        limits.validate().map_err(|message| BindError {
            reason: BindErrorReason::OsError,
            addr: bind.addr,
            message,
        })?;
        let listener = streams.listen(bind.addr).await.map_err(|e| BindError {
            reason: match e.kind() {
                std::io::ErrorKind::AddrInUse => BindErrorReason::AddrInUse,
                _ => BindErrorReason::OsError,
            },
            addr: bind.addr,
            message: e.to_string(),
        })?;
        let door = Door::new(limits.door, securing.is_some());
        let shared = Arc::new(Shared {
            streams,
            local: listener.local_addr(),
            limits,
            table: Table::new(limits.max_unwritten),
            inbound: Inbound::new(bind.queue_max),
            datagrams: Counters::default(),
            tally: Tally::default(),
            traffic,
            pre_ingress: bind.pre_ingress,
            unreached: OnceLock::new(),
            signs: OnceLock::new(),
            clock: bind.clock,
            securing,
            zone_of,
            securing_on: securing_on.unwrap_or_else(Handle::current),
            securings: Securings::new(&limits),
            securings_dialled: Arc::new(places(limits.max_securing_dialled)),
            dials: Dials::new(limits.dials),
            door,
            peers: PeerKeys::default(),
        });
        let accepting = tokio::spawn(shared_loop::run(accept(shared.clone(), listener)));
        let kept = shared.securing.as_ref().and_then(|securing| securing.kept());
        let keeping = kept.map(|kept| tokio::spawn(keep(shared.clone(), kept)));
        Ok(Self { shared, accepting, keeping })
    }

    /// Puts `given` on the connection `way` gives, and opens a new one.
    fn put(&self, given: &Given, way: Way) -> Result<(), Refused> {
        let found = way?;
        let put = found.connection.outbox.push(given.clone());
        self.shared.begin(found);
        put
    }

    /// Accepts and opens nothing more, and ends each connection once it is drained.
    fn end_all(&self) {
        self.accepting.abort();
        self.keeping.iter().for_each(JoinHandle::abort);
        self.shared.table.release();
    }

    /// What tells of this endpoint once it is dropped.
    pub fn watch(&self) -> StreamWatch {
        StreamWatch(self.shared.clone())
    }
}

fn count(of: usize) -> u64 {
    u64::try_from(of).unwrap_or(u64::MAX)
}

fn refusal(refused: Refused) -> SendError {
    let (message, kind) = match refused {
        Refused::Full => ("the peer does not read", SendErrorKind::WouldBlock),
        Refused::Ending => ("the connection is ending", SendErrorKind::WouldBlock),
        Refused::Unserved => (
            "no connection is open with the peer, and none is opened there",
            SendErrorKind::NotConnected,
        ),
    };
    SendError { message: message.to_string(), kind }
}

/// A stream endpoint seen from outside, dropped or not.
#[derive(Clone)]
pub struct StreamWatch(Arc<Shared>);

impl StreamWatch {
    pub fn local_addr(&self) -> SocketAddr {
        self.0.local
    }

    /// The messages queued for its reader; 0 once it is dropped.
    pub fn queue_depth(&self) -> usize {
        self.0.inbound.load().depth
    }

    pub fn counters(&self) -> StreamCounters {
        self.0.counters()
    }
}

#[async_trait]
impl UdpEndpoint for StreamEndpoint {
    /// `Ok` says the message waits on a connection to `dst`, one being opened
    /// included.
    async fn send_to(&self, buf: &[u8], dst: SocketAddr) -> Result<(), SendError> {
        let dst = canonical(dst);
        let message = Bytes::copy_from_slice(buf);
        let given = Given::from(message.clone());
        let put = match self.put(&given, self.shared.way_to(dst)) {
            Err(Refused::Ending) => self.put(&given, self.shared.way_to(dst)),
            put => put,
        };
        if let Err(refused) = put {
            let may_leave_elsewhere = refused == Refused::Unserved;
            let peer = self.shared.peer_at(dst);
            self.shared.tell_unreached(Unsent { message, to: dst, peer, may_leave_elsewhere });
        }
        put.map_err(refusal)
    }

    async fn send_on(
        &self,
        buf: &[u8],
        dst: SocketAddr,
        recipient: &Recipient,
    ) -> Result<(), SendError> {
        let dst = canonical(dst);
        let message = Bytes::copy_from_slice(buf);
        let shared = &self.shared;
        let open = shared.named_by(recipient);
        let open = open.map(Found::open);
        let is_handed = matches!(recipient, Recipient::Handed(_));
        let given = Given { message: message.clone(), is_handed };
        let mut put = self.put(&given, open.ok_or(Refused::Ending));
        for _ in 0..2 {
            if put == Err(Refused::Ending) {
                put = self.put(&given, shared.way_of(recipient, dst, buf.starts_with(ANSWER)));
            }
        }
        let is_told = !matches!(recipient, Recipient::Connection(_));
        if let (Err(refused), true) = (put, is_told) {
            let may_leave_elsewhere = refused == Refused::Unserved && !is_handed;
            let peer = recipient.name().cloned();
            shared.tell_unreached(Unsent { message, to: dst, peer, may_leave_elsewhere });
        }
        put.map_err(refusal)
    }

    fn reached_on(&self, recipient: &Recipient, dst: SocketAddr) -> SocketAddr {
        self.shared.reached_on(recipient, canonical(dst))
    }

    fn connection_of(&self, number: u64, peer: Option<&PeerName>) -> Option<ConnectionId> {
        let who = peer.map(|name| self.shared.peers.of(name));
        Some(ConnectionId::of_peer(number, who))
    }

    fn peer_at(&self, dst: SocketAddr) -> Option<PeerName> {
        self.shared.peer_at(canonical(dst))
    }

    fn address_of(&self, name: &PeerName) -> Option<SocketAddr> {
        self.shared.securing.as_ref()?;
        let (who, places) = (self.shared.peers.of(name), self.shared.places(name));
        let open = self.shared.table.open_first_at(who, &places).map(|open| open.peer);
        open.or_else(|| places.first().copied())
    }

    fn is_open_to(&self, name: &PeerName, at: OpenAt) -> bool {
        if self.shared.securing.is_none() {
            return false;
        }
        let (who, table) = (self.shared.peers.of(name), &self.shared.table);
        let from = |is_there: &dyn Fn(SocketAddr) -> bool| table.open_of(who, is_there).is_some();
        match at {
            OpenAt::On(connection) => {
                connection.peer() == Some(who) && table.get(connection).is_some()
            }
            OpenAt::Exactly(address) => from(&|peer| peer == canonical(address)),
            OpenAt::From(ip) => from(&|peer| peer.ip() == ip.to_canonical()),
            OpenAt::Anywhere => from(&|_| true),
        }
    }

    async fn recv(&self) -> Option<UdpPacket> {
        self.shared.inbound.take().await
    }

    fn try_recv(&self) -> Option<UdpPacket> {
        self.shared.inbound.poll()
    }

    fn peek_queued(&self) -> Vec<UdpPacket> {
        self.shared.inbound.peek_all()
    }

    fn local_addr(&self) -> SocketAddr {
        self.shared.local
    }

    fn queue_depth(&self) -> usize {
        self.shared.inbound.load().depth
    }

    fn queue_wait(&self) -> Duration {
        self.shared.inbound.load().wait
    }

    fn arrival_age(&self, arrival_ms: u64) -> Duration {
        crate::types::arrival_age(arrival_ms, &self.shared.clock)
    }

    fn queue_max(&self) -> usize {
        self.shared.inbound.capacity()
    }

    fn counters(&self) -> UdpEndpointCounters {
        self.shared.datagrams.snapshot()
    }

    fn transport(&self) -> Transport {
        self.shared.transport()
    }

    fn traffic(&self) -> Option<Arc<Traffic>> {
        Some(self.shared.traffic.clone())
    }

    fn stream_counters(&self) -> Option<StreamCounters> {
        Some(self.shared.counters())
    }

    fn install_recv_tap(&self, tap: RecvTap) -> bool {
        self.shared.inbound.install_tap(tap);
        true
    }

    fn install_unreached_tap(&self, tap: UnreachedTap) -> bool {
        self.shared.unreached.set(tap).is_ok()
    }

    fn install_peer_tap(&self, tap: PeerTap) -> bool {
        if self.shared.signs.set(tap.clone()).is_err() {
            return false;
        }
        if let Some(peer) = self.shared.table.any_open() {
            tap(peer, Sign::Opened);
        }
        true
    }

    fn close_connections(&self, which: Closed) {
        match which {
            Closed::OpenNow => self.shared.table.finish_open(),
            Closed::ForGood => {
                self.end_all();
                self.shared.table.cut_unopened();
            }
        }
        if let Some(tap) = self.shared.signs.get() {
            tap(self.shared.local, Sign::Left);
        }
    }
}

impl Drop for StreamEndpoint {
    fn drop(&mut self) {
        self.end_all();
        self.shared.inbound.close();
    }
}
