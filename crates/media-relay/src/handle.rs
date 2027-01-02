//! The relay's command side: a cloneable handle whose every call is one
//! command to the control task, answered on its own channel.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use media_relay_core::{
    ExpectFarError, FarAddress, FarChange, PortPair, RelayCounters, Release, SessionId,
    SessionReport, Side, SideCounters,
};
use sip_net::BindError;
use srtp::Suite;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use crate::grants::{GrantedKey, SideGrant, StatedKeys, StatedSecurity};
use crate::ledger::Names;

/// One command to the control task, with the channel its answer goes back on.
pub(crate) enum Command {
    Allocate {
        session: SessionId,
        name: Option<Arc<str>>,
        side: Side,
        /// None: the first.
        interface: Option<Arc<str>>,
        /// None: in the clear.
        suites: Vec<Suite>,
        reply: oneshot::Sender<Result<SideGrant, AllocateFailure>>,
    },
    Renew {
        session: SessionId,
        side: Side,
        suites: Vec<Suite>,
        reply: oneshot::Sender<Result<Vec<GrantedKey>, RenewFailure>>,
    },
    ExpectFar {
        session: SessionId,
        side: Side,
        far: FarAddress,
        security: StatedSecurity,
        notices: Option<Arc<str>>,
        reply: oneshot::Sender<Result<FarChange, ExpectFarFailure>>,
    },
    Release {
        session: SessionId,
        reply: oneshot::Sender<Release>,
    },
    #[cfg(feature = "testkit")]
    Expire {
        session: SessionId,
        reply: oneshot::Sender<bool>,
    },
    #[cfg(feature = "testkit")]
    OnOwner {
        session: SessionId,
        step: Box<dyn FnOnce() + Send>,
    },
    Query {
        session: SessionId,
        reply: oneshot::Sender<Option<SessionReport>>,
    },
    Status {
        reply: oneshot::Sender<RelayStatus>,
    },
    Interfaces {
        reply: oneshot::Sender<Vec<InterfaceStatus>>,
    },
    Names {
        reply: oneshot::Sender<Names>,
    },
    Close {
        reply: oneshot::Sender<()>,
    },
}

/// The commands the handles asked that the control task has not answered.
#[derive(Debug, Clone, Default)]
pub(crate) struct Unanswered(Arc<AtomicUsize>);

impl Unanswered {
    /// One more, until the answer drops.
    fn one(&self) -> OneUnanswered {
        self.0.fetch_add(1, Ordering::Release);
        OneUnanswered(self.clone())
    }

    pub(crate) fn any(&self) -> bool {
        self.0.load(Ordering::Acquire) > 0
    }
}

pub(crate) struct OneUnanswered(Unanswered);

impl Drop for OneUnanswered {
    fn drop(&mut self) {
        self.0 .0.fetch_sub(1, Ordering::Release);
    }
}

/// A command on its way, counted [`Unanswered`] until it is done.
pub(crate) struct Asked {
    pub(crate) command: Command,
    pub(crate) unanswered: OneUnanswered,
}

/// The relay has ended: a handle closed it, or a media owner is gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the relay is closed")]
pub struct RelayClosed;

/// The operating system gave no random bytes, or as many keys were drawn for
/// the session as are told from its parties' own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("no key can be drawn for the side")]
pub struct NoKey;

/// Why a side was not allocated.
#[derive(Debug, Clone, thiserror::Error)]
pub enum AllocateFailure {
    #[error("every pair of the interface is held")]
    Exhausted,
    /// The relay has no interface of this name.
    #[error("the relay has no interface {0:?}")]
    UnknownInterface(Arc<str>),
    /// The network refused a bind: a port of every free pair is taken, this
    /// error the last pair's, or the refusal is not that the port is taken,
    /// and no other pair was tried. The relay holds nothing for the side.
    #[error("bind: {0}")]
    Bind(BindError),
    /// As many notices wait unread as the ranges have pairs: the relay has no
    /// room to tell that one more session is gone.
    #[error("the relay's notices are not read")]
    NoticesUnread,
    /// The session ended while the side was allocated, on a panic or a port
    /// that ceased to receive; the relay holds nothing for it.
    #[error("the session ended while the side was allocated")]
    Gone,
    /// The side is held, on another interface or secured otherwise than it is
    /// asked; it stays as it is.
    #[error("the side is held, on another interface or secured otherwise")]
    HeldOtherwise,
    /// The session is held under another name; it stays as it is.
    #[error("the session is held under another name")]
    OtherName,
    #[error(transparent)]
    NoKey(#[from] NoKey),
    #[error(transparent)]
    Closed(#[from] RelayClosed),
}

/// Why a side's keys were not renewed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RenewFailure {
    #[error("the session or its side is not held")]
    NotHeld,
    /// The side keeps the keys it had.
    #[error(transparent)]
    NoKey(#[from] NoKey),
    #[error(transparent)]
    Closed(#[from] RelayClosed),
}

/// Why a statement of a side's far address was not applied. The side keeps what
/// it had.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ExpectFarFailure {
    /// The side is secured and the statement of one in the clear, or the reverse.
    #[error("side {0:?} is not secured as the statement says")]
    SecuredOtherwise(Side),
    /// The key of ours the statement gives is not the one the side was granted
    /// under this tag since its keys were last drawn.
    #[error("the key tagged {0} is none the side was granted")]
    NotGranted(u32),
    /// The party's key is one the relay drew for the session: under it, the
    /// party's indices would be ours.
    #[error("the party's key is one of the relay's")]
    OwnKey,
    /// The core refused it; the side keeps the address it had.
    #[error(transparent)]
    Refused(#[from] ExpectFarError),
    #[error(transparent)]
    Closed(#[from] RelayClosed),
}

/// The relay's counters and what its tasks count of the network, over the
/// relay's life. Each datagram that reached a port is counted once: on its
/// session's side ([`SessionReport`]), or here. In no count are those of a port
/// whose own endpoint panicked.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RelayStatus {
    pub counters: RelayCounters,
    /// Datagrams decided and not sent: refused by the network; waiting to be
    /// sent when their session was released, or their destination moved,
    /// was put on hold or was secured anew; or past those a port may have to
    /// send. In the clear a side's `sent` counts them all; toward a secured side
    /// it counts what was sealed, so of them those the network refused alone. What the side's keys do not
    /// seal is counted there (`SideCounters::unsealed`), and not here.
    pub send_errors: u64,
    /// Datagrams of a bind that was no longer their port's when they came to
    /// be taken: the port released, or bound again, those left at it then
    /// included. The core never sees one.
    pub stale_arrivals: u64,
    /// Datagrams that found their port's room full: its socket's receive
    /// buffer, as the kernel counts them, or its queue on a network that
    /// keeps one. What an overloaded relay loses shows here.
    pub overflowed: u64,
    /// Panics met and ports that ceased to receive, each for one session,
    /// which ended if it was held; and one for a relay that ended on a defect.
    pub panics: u64,
    /// Inactivity notices dropped, the controller reading none.
    pub notices_dropped: u64,
    /// Sessions opened.
    pub opened: u64,
    /// Sessions a controller released.
    pub released: u64,
    /// Sessions that ended with no release, each told
    /// [`Gone`](media_relay_core::Notice::Gone).
    pub gone: u64,
}

/// An interface of the relay, and what its sides counted over the relay's life,
/// those of the sessions gone included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceStatus {
    /// Its name in the configuration.
    pub name: String,
    /// The pairs of its range.
    pub pairs: usize,
    /// The pairs no session holds: one another binder holds on the network
    /// counts as free.
    pub free_pairs: usize,
    pub counters: SideCounters,
}

/// What a relay had counted as it ended, its sessions over: it holds nothing. What
/// an owner that was gone had counted is not in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastCounts {
    pub status: RelayStatus,
    pub interfaces: Vec<InterfaceStatus>,
}

/// A handle on a running relay. Clones command the same relay; the relay
/// ends at [`close`](Self::close), or when every handle is dropped, and
/// unbinds every port it holds first.
#[derive(Debug, Clone)]
pub struct RelayHandle {
    pub(crate) commands: mpsc::Sender<Asked>,
    pub(crate) unanswered: Unanswered,
    pub(crate) last: Arc<OnceLock<LastCounts>>,
    pub(crate) origin: Instant,
}

impl RelayHandle {
    /// How long the relay runs, on the clock every instant it reports is on.
    pub fn since_origin(&self) -> Duration {
        self.origin.elapsed()
    }

    async fn ask<T>(
        &self,
        command: impl FnOnce(oneshot::Sender<T>) -> Command,
    ) -> Result<T, RelayClosed> {
        let (reply, answer) = oneshot::channel();
        let asked = Asked { command: command(reply), unanswered: self.unanswered.one() };
        self.commands.send(asked).await.map_err(|_| RelayClosed)?;
        answer.await.map_err(|_| RelayClosed)
    }

    /// Allocate `side` of `session` on the first interface and bind its pair; a
    /// side already allocated there answers its pair again.
    pub async fn allocate(
        &self,
        session: SessionId,
        side: Side,
    ) -> Result<PortPair, AllocateFailure> {
        let (name, interface, suites) = (None, None, Vec::new());
        let command = |reply| Command::Allocate { session, name, side, interface, suites, reply };
        Ok(self.ask(command).await??.ports)
    }

    /// [`allocate`](Self::allocate) `side` of `session`, the session named
    /// `name` in [`names`](Self::names) until it is released.
    pub async fn open(
        &self,
        session: SessionId,
        name: &str,
        side: Side,
    ) -> Result<PortPair, AllocateFailure> {
        Ok(self.open_secured(session, name, side, &[]).await?.ports)
    }

    /// [`open_on`](Self::open_on) the first interface.
    pub async fn open_secured(
        &self,
        session: SessionId,
        name: &str,
        side: Side,
        suites: &[Suite],
    ) -> Result<SideGrant, AllocateFailure> {
        self.open_on(None, session, name, side, suites).await
    }

    /// [`open`](Self::open) `side` of `session` on the interface named
    /// `interface`, or the first, secured (RFC 3711) under a key drawn for it for
    /// each of `suites`, in that order; with none, in the clear. A side already
    /// allocated answers the same grant again, or is refused where it is on
    /// another interface or not secured under those suites; nothing of it changes
    /// either way.
    pub async fn open_on(
        &self,
        interface: Option<&str>,
        session: SessionId,
        name: &str,
        side: Side,
        suites: &[Suite],
    ) -> Result<SideGrant, AllocateFailure> {
        let (name, interface) = (Some(Arc::from(name)), interface.map(Arc::from));
        let suites = suites.to_vec();
        self.ask(|reply| Command::Allocate { session, name, side, interface, suites, reply })
            .await?
    }

    /// Have `side` of `session` cross secured under new keys, one for each of
    /// `suites`, or with none in the clear. When this answers, nothing leaves
    /// under a key the side had, what was decided and not sent included; the side
    /// hears no one and is sent nothing until it is stated again. The other side
    /// keeps its keys and its far address.
    pub async fn renew(
        &self,
        session: SessionId,
        side: Side,
        suites: &[Suite],
    ) -> Result<Vec<GrantedKey>, RenewFailure> {
        let suites = suites.to_vec();
        self.ask(|reply| Command::Renew { session, side, suites, reply }).await?
    }

    /// State the far address of `side` of `session`, a side in the clear, at the
    /// relay's clock's instant: the source it hears, or on a learned side the
    /// sources its window admits from then on
    /// ([`media_relay_core::MediaSessions::expect_far`]), and where it sends. One
    /// the relay does not send to is refused.
    pub async fn expect_far(
        &self,
        session: SessionId,
        side: Side,
        far: FarAddress,
    ) -> Result<FarChange, ExpectFarFailure> {
        self.state(session, side, far, StatedSecurity::Plain, None).await
    }

    /// [`expect_far`](Self::expect_far), the session's notices going to
    /// `notices` from then on, the address of the node that states it; with
    /// `None`, the address the session had stays. A refused statement
    /// changes neither.
    pub async fn expect_far_notifying(
        &self,
        session: SessionId,
        side: Side,
        far: FarAddress,
        notices: Option<&str>,
    ) -> Result<FarChange, ExpectFarFailure> {
        self.state(session, side, far, StatedSecurity::Plain, notices).await
    }

    /// [`expect_far_notifying`](Self::expect_far_notifying) of a secured side,
    /// its party spoken to and heard under `keys`
    /// ([`media_relay_core::MediaSessions::expect_secured_far`]); `None` where
    /// `far` closes the side. Ours is compared with the key granted under its
    /// tag, and never used.
    pub async fn expect_secured_far(
        &self,
        session: SessionId,
        side: Side,
        far: FarAddress,
        keys: Option<StatedKeys>,
        notices: Option<&str>,
    ) -> Result<FarChange, ExpectFarFailure> {
        self.state(session, side, far, StatedSecurity::Secured(keys), notices).await
    }

    async fn state(
        &self,
        session: SessionId,
        side: Side,
        far: FarAddress,
        security: StatedSecurity,
        notices: Option<&str>,
    ) -> Result<FarChange, ExpectFarFailure> {
        let notices = notices.map(Arc::from);
        self.ask(|reply| Command::ExpectFar { session, side, far, security, notices, reply })
            .await?
    }

    /// Release `session`: its ports are unbound when this answers.
    pub async fn release(&self, session: SessionId) -> Result<Release, RelayClosed> {
        self.ask(|reply| Command::Release { session, reply }).await
    }

    /// A test control: let `session` go as a relay lets go a session on its
    /// own, with no release from its controller. Its ports are unbound and
    /// its pairs freed as at a release, a named session is counted released
    /// in [`names`](Self::names), and a [`Notice::Gone`](media_relay_core::Notice::Gone)
    /// goes out on the notice channel with the session's name and its last
    /// notice address. `false`, nothing changed, when the relay holds no
    /// such session.
    #[cfg(feature = "testkit")]
    pub async fn expire(&self, session: SessionId) -> Result<bool, RelayClosed> {
        self.ask(|reply| Command::Expire { session, reply }).await
    }

    /// A test control: run `step` on the thread of the owner `session` is or would
    /// be with, apart from any session: a panic of it ends that owner, and the relay.
    #[cfg(feature = "testkit")]
    pub async fn on_owner_of(&self, session: SessionId, step: impl FnOnce() + Send + 'static) {
        let command = Command::OnOwner { session, step: Box::new(step) };
        let asked = Asked { command, unanswered: self.unanswered.one() };
        let _ = self.commands.send(asked).await;
    }

    /// What `session` is now, when the relay holds it.
    pub async fn query(&self, session: SessionId) -> Result<Option<SessionReport>, RelayClosed> {
        self.ask(|reply| Command::Query { session, reply }).await
    }

    /// The relay's counters.
    pub async fn status(&self) -> Result<RelayStatus, RelayClosed> {
        self.ask(|reply| Command::Status { reply }).await
    }

    /// Each interface, in the configuration's order. Each media owner reads its
    /// sessions once for it, in one step of its thread.
    pub async fn interfaces(&self) -> Result<Vec<InterfaceStatus>, RelayClosed> {
        self.ask(|reply| Command::Interfaces { reply }).await
    }

    /// The names the relay holds its sessions under, and the named sessions
    /// it granted and released ([`Names`]).
    pub async fn names(&self) -> Result<Names, RelayClosed> {
        self.ask(|reply| Command::Names { reply }).await
    }

    /// What the relay had counted as it ended, there once its notices' channel is
    /// closed; `None` while it runs.
    pub fn last_counts(&self) -> Option<&LastCounts> {
        self.last.get()
    }

    /// End the relay. Every port it held is unbound when this answers.
    pub async fn close(&self) -> Result<(), RelayClosed> {
        self.ask(|reply| Command::Close { reply }).await
    }
}
