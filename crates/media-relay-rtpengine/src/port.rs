//! The port: each command of the media port as the relay's requests, each
//! reply as the port's answer.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use b2bua::anchor::{
    AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, AnchorSideId, Answer, Direction, Far,
    GrantedKeys, MediaSource, Open, Probe, RelayKey, Renew, SideSecurity, Unreachable,
};
use rtpengine_ng::bencode::Dict;
use rtpengine_ng::frame;
use rtpengine_ng::reply::{self, Outcome, ReplyError, Statistics, UNKNOWN_CALL};
use rtpengine_ng::{description, Cookie, CookieMint, Learning, Request, RetryTable, Side, Slot};
use sip_net::SignalingNetwork;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::channel::{Channel, NoReply, Patience, CLOSED, LOCKS};
use crate::counters::{Counters, PortCounters};
use crate::sessions::{Facing, Session, Sessions};
use crate::settings::Settings;

/// Why a port did not start.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error("rtpengine settings refused: {0}")]
    Settings(String),
    #[error("rtpengine control socket: {0}")]
    Bind(String),
    #[error("rtpengine callback listener: {0}")]
    Listen(String),
}

/// What a session's query found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Queried {
    /// The relay holds the session; what it carried so far.
    Held(Statistics),
    /// The relay holds no session of that name.
    Gone,
    /// The relay refused the query; the reason.
    Refused(String),
}

/// The cookies of one port: its mint, its retry table and the table's
/// origin of time.
struct Cookies {
    mint: CookieMint,
    retries: RetryTable,
    /// The origin of the retry table's time: the port's start.
    started: tokio::time::Instant,
}

/// An rtpengine relay driven as a media port.
///
/// A session is one relay call named by the session's name. An opening is
/// an `offer` of a placeholder, whose reply's port is where the relay
/// receives the callee side, then an `answer` of a placeholder, whose
/// reply's port is where it receives the caller side. The offer also lists
/// every dynamic payload number, so the relay counts no party's packet as an
/// error for a dynamic type ([`description::DYNAMIC_PAYLOAD_TYPES`]); each address is the
/// media address of the side's interface, from the settings: the relay
/// serves an interface name it does not know on its default interface and
/// says nothing, so a name the settings give must be one the relay has. An
/// interface the settings do not map is refused before the relay is asked:
/// the wiring checks its names at start. An opening of a session the relay
/// holds, no side of it secured, answers the same ports, and also sets both sides back to the
/// placeholder: the engine states both sides after every opening, and a
/// statement after an opening is always sent anew. A side the engine then
/// states [`AnchorCommand::Unaddressed`] keeps no far address, as a side
/// whose party is named by a domain has none.
///
/// A session with a side secured by SDES is commanded by sequences of its
/// own, its replies checked (`secured`): opened again it keeps its keys and
/// its parties, and is refused if it is asked otherwise. The port alone
/// knows what it was granted, so one that did not open it answers a secured
/// side not held.
///
/// A side's far address is an `answer` toward that side's tag; with no RTCP
/// address, the relay sends the side's RTCP to the port above its RTP's.
/// The relay refuses it for a session it does not hold (`Unknown call-id`,
/// answered [`Answer::NotHeld`]) and never creates one. A release is a
/// `delete` at once, of the call whatever its tags: an `offer` applied past
/// the release makes one without the caller's, so a session's name is one
/// call's alone, whose owners may each open it. A `delete` warned that the call is
/// not found is answered [`Answer::NotHeld`]. A `delete` reply's SSRC table
/// is passed over, and its statistics too when they hold more values than
/// the reader reads: such a release is answered with no report, counted,
/// and one whose statistics are no dictionary is unreadable.
/// Every `offer` and `answer` states the settings' callback address, when
/// they give one ([`Settings::callback`]): the relay calls it back when it
/// lets a session go on its own timer, and a [`crate::NoticeListener`]
/// hears it. With none, a session the relay ends on its own timer is
/// learned from [`Self::list`] or from a far address answered not held.
///
/// A session's retry cookies go when an opening or a renewal of it starts and
/// when it ends, granted, refused or given up, and when a release of it is
/// answered: the relay set its sides back, made it again or let it go, and
/// would answer an equal command from its cache without applying it. A retry
/// that loses its cookie so is applied again, which a far address and a
/// release bear: each states the whole of what it asks.
pub struct RtpenginePort {
    settings: Settings,
    channel: Arc<Channel>,
    cookies: Mutex<Cookies>,
    pub(crate) sessions: Mutex<Sessions>,
    pub(crate) counters: Arc<Counters>,
}

impl RtpenginePort {
    /// The port `settings` state, its control socket bound on `net`, its
    /// cookies of the boot nonce `nonce`, and the task reading the relay's
    /// replies, spawned on the runtime this is called on. The task's handle
    /// resolves when the socket closes: the port has then failed closed,
    /// every command unreachable and every opening refused at once, and the
    /// host that holds the handle ends the process (ADR-0051 §5). `nonce` is 64 bits
    /// of the operating system's random source, drawn at each start: a host
    /// that saw no cookie of this start cannot predict one. A host that saw
    /// one can: the rest of the start's cookies differ from it by their
    /// counter alone, so it can answer the requests that follow ahead of the
    /// relay, from the relay's address.
    pub async fn start(
        settings: Settings,
        net: &dyn SignalingNetwork,
        nonce: u64,
    ) -> Result<(Arc<RtpenginePort>, JoinHandle<()>), StartError> {
        if let Some(refusal) = settings.refusal() {
            return Err(StartError::Settings(refusal));
        }
        let counters = Arc::new(Counters::default());
        let (channel, reader) = Channel::start(net, &settings, counters.clone())
            .await
            .map_err(|e| StartError::Bind(format!("{}: {e}", settings.bind)))?;
        let cookies = Cookies {
            mint: CookieMint::new(&settings.instance, nonce),
            retries: RetryTable::new(settings.retry_max, settings.retry_lifetime),
            started: tokio::time::Instant::now(),
        };
        let sessions = Mutex::new(Sessions::new(settings.granted_max));
        let port =
            RtpenginePort { settings, channel, cookies: Mutex::new(cookies), sessions, counters };
        Ok((Arc::new(port), reader))
    }

    /// What the port counted, and holds secured now.
    pub fn counters(&self) -> PortCounters {
        let secured_held = self.sessions(|sessions| sessions.secured_held());
        PortCounters { secured_held, ..self.counters.snapshot() }
    }

    /// The address the control socket is bound on.
    pub fn local_addr(&self) -> SocketAddr {
        self.channel.local_addr()
    }

    /// The requests awaiting a reply now.
    pub fn pending(&self) -> usize {
        self.channel.pending()
    }

    /// The commands the retry table holds a cookie for now.
    pub fn retries(&self) -> usize {
        LOCKS.mutex(&self.cookies, "rtpengine_cookies").retries.len()
    }

    /// What the relay holds of session `session`.
    pub async fn query(&self, session: &str) -> Result<Queried, Unreachable> {
        let raw = self.exchange_fresh(&Request::query(session), Patience::Bounded).await?;
        self.queried_in(&raw)
    }

    /// [`Self::query`], awaited as an opening is.
    pub(crate) async fn queried(&self, session: &str) -> Result<Queried, AnchorRefused> {
        let raw = self.exchange_fresh(&Request::query(session), Patience::Awaited).await;
        if let Ok(queried) = raw.and_then(|raw| self.queried_in(&raw)) {
            return Ok(queried);
        }
        self.channel.until_closed().await;
        Err(AnchorRefused(CLOSED.to_owned()))
    }

    fn queried_in(&self, raw: &[u8]) -> Result<Queried, Unreachable> {
        let frame = reply::read_passing(raw, reply::NOT_READ);
        let frame = frame.map_err(|e| self.unreadable(e.to_string()))?;
        match reply::outcome(&frame.body).map_err(|e| self.unreadable(e.to_string()))? {
            Outcome::Ok { .. } => reply::statistics(&frame.body)
                .map(Queried::Held)
                .map_err(|e| self.unreadable(e.to_string())),
            Outcome::Error(UNKNOWN_CALL) => Ok(Queried::Gone),
            Outcome::Error(reason) | Outcome::LoadLimit(reason) => {
                Ok(Queried::Refused(reason.to_owned()))
            }
            Outcome::Pong => Err(self.unreadable("a pong".to_owned())),
        }
    }

    pub(crate) fn unreadable(&self, why: String) -> Unreachable {
        Counters::bump(&self.counters.unreadable);
        Unreachable(format!("rtpengine reply unreadable: {why}"))
    }

    fn mint(&self) -> Cookie {
        LOCKS.mutex(&self.cookies, "rtpengine_cookies").mint.mint()
    }

    async fn exchange_fresh(
        &self,
        request: &Request,
        patience: Patience,
    ) -> Result<Zeroizing<Vec<u8>>, Unreachable> {
        let cookie = self.mint();
        let body = Zeroizing::new(request.body());
        let reply = self.channel.exchange(&cookie, &body, patience).await;
        reply.map_err(unreachable)
    }

    /// The media address of `interface`, the default one for `None`, and
    /// the interface's name.
    fn interface(&self, interface: Option<&str>) -> Result<(&str, IpAddr), AnchorRefused> {
        let name = interface.unwrap_or(&self.settings.default_interface);
        match self.settings.media.get_key_value(name) {
            Some((name, ip)) => Ok((name.as_str(), *ip)),
            None => Err(AnchorRefused(format!("interface {name:?} has no media address"))),
        }
    }

    /// What `read` reads of the reply `raw`, the relay's refusal, or `None`
    /// for a reply that is no reply of an opening's request.
    fn granted<T>(
        &self,
        raw: &[u8],
        read: impl Fn(&Dict<'_>) -> Result<T, ReplyError>,
    ) -> Option<Result<T, AnchorRefused>> {
        let body = match frame::read(raw) {
            Ok(frame) => frame.body,
            Err(e) => return self.unreadable_opening(e.to_string()),
        };
        match reply::outcome(&body) {
            Ok(Outcome::Ok { .. }) => match read(&body) {
                Ok(granted) => Some(Ok(granted)),
                Err(e) => self.unreadable_opening(e.to_string()),
            },
            Ok(Outcome::Error(reason) | Outcome::LoadLimit(reason)) => {
                Some(Err(AnchorRefused(reason.to_owned())))
            }
            Ok(Outcome::Pong) => self.unreadable_opening("a pong".to_owned()),
            Err(e) => self.unreadable_opening(e.to_string()),
        }
    }

    /// No answer, the reply `why` does not read counted.
    fn unreadable_opening<T>(&self, why: String) -> Option<T> {
        self.unreadable(why);
        None
    }

    /// One request of an opening, sent under a fresh cookie and awaited as
    /// long as the opening is: what `read` reads of its reply, or the
    /// relay's refusal. A reply that is no reply of it is counted and
    /// answered as silence is, by no end: a refusal counts as an answer, and
    /// a relay that answers what it was not asked is no relay that answers.
    /// Once the channel is closed it is refused, at once: a port that cannot
    /// hear its relay is no relay to wait for.
    pub(crate) async fn opening<T>(
        &self,
        request: Request,
        read: impl Fn(&Dict<'_>) -> Result<T, ReplyError>,
    ) -> Result<T, AnchorRefused> {
        let raw = self.exchange_fresh(&request, Patience::Awaited).await;
        if let Some(granted) = raw.ok().and_then(|raw| self.granted(&raw, read)) {
            return granted;
        }
        self.channel.until_closed().await;
        Err(AnchorRefused(CLOSED.to_owned()))
    }

    /// The sides of a session that secures nothing.
    async fn open_plain(
        &self,
        session: &str,
        interfaces: Option<[&str; 2]>,
    ) -> Result<Session, AnchorRefused> {
        let plain = |port| Facing::new(port, SideSecurity::Plain, Vec::new());
        let offer = Request::offer(session, &description::opening_offer(), interfaces, true);
        let callee = self.opening(self.calling_back(offer), reply::granted_port).await?;
        let answer = Request::answer(session, Side::Callee, &description::placeholder(), true);
        let caller = self.opening(self.calling_back(answer), reply::granted_port).await?;
        Ok(Session::new(plain(caller), plain(callee)))
    }

    /// `request` on `session`'s `slot`, under its retry cookie: the reply's
    /// datagram, the slot settled once one came.
    pub(crate) async fn command(
        &self,
        session: &str,
        slot: Slot,
        request: &Request,
    ) -> Result<Zeroizing<Vec<u8>>, Unreachable> {
        let body = Zeroizing::new(request.body());
        let cookie = {
            let mut cookies = LOCKS.mutex(&self.cookies, "rtpengine_cookies");
            let Cookies { mint, retries, started } = &mut *cookies;
            retries.cookie(session, slot, &body, started.elapsed(), mint)
        };
        let raw = self.channel.exchange(&cookie, &body, Patience::Bounded).await;
        let raw = raw.map_err(unreachable)?;
        LOCKS.mutex(&self.cookies, "rtpengine_cookies").retries.settle(session, slot, &cookie);
        Ok(raw)
    }

    /// `request`, an `offer` or an `answer`, stating the settings' callback
    /// address when they give one.
    pub(crate) fn calling_back(&self, request: Request) -> Request {
        match self.settings.callback {
            Some(ip) => request.with_callback(ip),
            None => request,
        }
    }

    pub(crate) fn forget(&self, session: &str) {
        LOCKS.mutex(&self.cookies, "rtpengine_cookies").retries.forget(session);
    }

    /// The retry cookies of `session` go when this is dropped.
    pub(crate) fn forgets<'a>(&'a self, session: &'a str) -> Forgets<'a> {
        Forgets { port: self, session }
    }

    /// `session` is gone from the relay: its cookies and what it was granted go.
    pub(crate) fn let_go(&self, session: &str) {
        self.forget(session);
        self.sessions(|sessions| sessions.release(session));
    }

    async fn far(&self, far: &Far) -> Result<Answer, Unreachable> {
        if let Some(answer) = self.far_secured(far).await {
            return answer;
        }
        let side = side_of(far.side);
        let stream = rtpengine_ng::Stream {
            rtp: far.rtp,
            rtcp: far.rtcp,
            direction: direction_of(far.direction),
        };
        let request = Request::answer(&far.session, side, &description::of_stream(&stream), false)
            .learning(learning_of(far.source));
        let request = self.calling_back(request);
        let raw = self.command(&far.session, Slot::Far(side), &request).await?;
        let frame = frame::read(&raw).map_err(|e| self.unreadable(e.to_string()))?;
        let outcome = reply::outcome(&frame.body).map_err(|e| self.unreadable(e.to_string()))?;
        self.answered(outcome)
    }

    /// The port's answer to a side stated, counted.
    pub(crate) fn answered(&self, outcome: Outcome<'_>) -> Result<Answer, Unreachable> {
        let answer = match outcome {
            Outcome::Ok { warning } => {
                if warning.is_some() {
                    Counters::bump(&self.counters.warnings);
                }
                Answer::Taken
            }
            Outcome::Error(UNKNOWN_CALL) => Answer::NotHeld,
            Outcome::Error(reason) | Outcome::LoadLimit(reason) => {
                Answer::Refused(reason.to_owned())
            }
            Outcome::Pong => return Err(self.unreadable("a pong".to_owned())),
        };
        if answer != Answer::Taken {
            Counters::bump(&self.counters.refused);
        }
        Ok(answer)
    }
}

/// An opening or a renewal under way, whose end forgets its session's retry
/// cookies: a command equal to one sent before is a new one from then on.
pub(crate) struct Forgets<'a> {
    port: &'a RtpenginePort,
    session: &'a str,
}

impl Drop for Forgets<'_> {
    fn drop(&mut self) {
        self.port.forget(self.session);
    }
}

#[async_trait]
impl AnchorPort for RtpenginePort {
    fn pair(&self) -> &str {
        &self.settings.pair
    }

    async fn open(&self, open: &Open) -> Result<AnchorGrant, AnchorRefused> {
        let (caller_interface, caller_ip) = self.interface(open.caller.interface.as_deref())?;
        let (callee_interface, callee_ip) = self.interface(open.callee.interface.as_deref())?;
        let named = open.caller.interface.is_some() || open.callee.interface.is_some();
        let interfaces = named.then_some([caller_interface, callee_interface]);
        let granted = |session: &Session| AnchorGrant {
            caller: SocketAddr::new(caller_ip, session.caller.port),
            callee: SocketAddr::new(callee_ip, session.callee.port),
            keys: GrantedKeys {
                caller: session.caller.keys.clone(),
                callee: session.callee.keys.clone(),
            },
        };
        if let Some(grant) = self.opened(open, granted).await? {
            return Ok(grant);
        }
        self.forget(&open.session);
        let _forgets = self.forgets(&open.session);
        let is_plain = [&open.caller, &open.callee].iter().all(|s| s.security.suites().is_none());
        let _place = if is_plain { None } else { Some(self.place(&open.session)?) };
        let session = match is_plain {
            true => self.open_plain(&open.session, interfaces).await?,
            false => self.open_secured(open, interfaces).await?,
        };
        let grant = granted(&session);
        if self.sessions(|sessions| sessions.grant(&open.session, session)) {
            Counters::bump(&self.counters.granted);
        }
        Ok(grant)
    }

    async fn renew(&self, renew: &Renew) -> Result<Vec<RelayKey>, AnchorRefused> {
        self.renewed(renew).await
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        match command {
            AnchorCommand::Far(far) => self.far(far).await,
            AnchorCommand::Unaddressed(_) => {
                Counters::bump(&self.counters.unaddressed);
                Ok(Answer::Taken)
            }
            AnchorCommand::Release(release) => self.release(&release.session).await,
        }
    }

    fn release_given_up(&self, session: &str) {
        self.releasing(session);
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        let limit = self.settings.list_limit;
        let raw = self.exchange_fresh(&Request::list(limit), Patience::Bounded).await?;
        let frame = frame::read(&raw).map_err(|e| self.unreadable(e.to_string()))?;
        match reply::outcome(&frame.body).map_err(|e| self.unreadable(e.to_string()))? {
            Outcome::Ok { .. } => {}
            Outcome::Error(reason) | Outcome::LoadLimit(reason) => {
                return Err(Unreachable(format!("rtpengine refused the list: {reason}")));
            }
            Outcome::Pong => return Err(self.unreadable("a pong".to_owned())),
        }
        let names = reply::names(&frame.body).map_err(|e| self.unreadable(e.to_string()))?;
        if u32::try_from(names.len()).map_or(true, |held| held >= limit) {
            Counters::bump(&self.counters.lists_cut);
            return Err(Unreachable(format!(
                "rtpengine listed {} names, its limit: the list may be cut",
                names.len()
            )));
        }
        Ok(names.into_iter().collect())
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        let held = self.list().await?;
        let counters = self.counters.snapshot();
        Ok(Probe { held, granted: counters.granted, released: counters.released })
    }

    fn learns_sources(&self) -> bool {
        true
    }

    fn secures_media(&self) -> bool {
        true
    }
}

/// The port's answer to an exchange that gave no reply.
fn unreachable(no_reply: NoReply) -> Unreachable {
    match no_reply {
        NoReply::Silent => Unreachable("rtpengine did not answer".to_owned()),
        NoReply::Closed => Unreachable(CLOSED.to_owned()),
    }
}

pub(crate) fn side_of(side: AnchorSideId) -> Side {
    match side {
        AnchorSideId::Caller => Side::Caller,
        AnchorSideId::Callee => Side::Callee,
    }
}

/// The relay's learning of a side whose source is `source`: `heuristic`
/// with the flags' `strict source`, which holds the source taken.
pub(crate) fn learning_of(source: MediaSource) -> Learning {
    match source {
        MediaSource::Stated => Learning::Off,
        MediaSource::Learned => Learning::Heuristic,
    }
}

pub(crate) fn direction_of(direction: Direction) -> rtpengine_ng::Direction {
    match direction {
        Direction::SendRecv => rtpengine_ng::Direction::SendRecv,
        Direction::SendOnly => rtpengine_ng::Direction::SendOnly,
        Direction::RecvOnly => rtpengine_ng::Direction::RecvOnly,
        Direction::Inactive => rtpengine_ng::Direction::Inactive,
    }
}
