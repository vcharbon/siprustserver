//! The relay's command side: a cloneable handle whose every call is one
//! command to the control task, answered on its own channel.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use media_relay_core::{
    ExpectFarError, FarAddress, FarChange, PortPair, RelayCounters, Release, SessionId,
    SessionReport, Side,
};
use sip_net::BindError;
use tokio::sync::{mpsc, oneshot};

use crate::ledger::Names;

/// One command to the control task, with the channel its answer goes back on.
pub(crate) enum Command {
    Allocate {
        session: SessionId,
        name: Option<Arc<str>>,
        side: Side,
        reply: oneshot::Sender<Result<PortPair, AllocateFailure>>,
    },
    ExpectFar {
        session: SessionId,
        side: Side,
        far: FarAddress,
        notices: Option<Arc<str>>,
        reply: oneshot::Sender<Result<FarChange, ExpectFarError>>,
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
    Query {
        session: SessionId,
        reply: oneshot::Sender<Option<SessionReport>>,
    },
    Status {
        reply: oneshot::Sender<RelayStatus>,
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

/// Why a side was not allocated.
#[derive(Debug, Clone, thiserror::Error)]
pub enum AllocateFailure {
    #[error("every pair of the range is held")]
    Exhausted,
    /// The network refused a bind: a port of every free pair is taken, this
    /// error the last pair's, or the refusal is not that the port is taken,
    /// and no other pair was tried. The relay holds nothing for the side.
    #[error("bind: {0}")]
    Bind(BindError),
    /// As many notices wait unread as the range has pairs: the relay has no
    /// room to tell that one more session is gone.
    #[error("the relay's notices are not read")]
    NoticesUnread,
    /// The session ended while the side was allocated, on a panic or a port
    /// that ceased to receive; the relay holds nothing for it.
    #[error("the session ended while the side was allocated")]
    Gone,
    #[error(transparent)]
    Closed(#[from] RelayClosed),
}

/// Why a statement of a side's far address was not applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ExpectFarFailure {
    /// The core refused it; the side keeps the address it had.
    #[error(transparent)]
    Refused(#[from] ExpectFarError),
    #[error(transparent)]
    Closed(#[from] RelayClosed),
}

/// The relay's counters and what its tasks count of the network, over the
/// relay's life. Each datagram that reached a port is counted once: on its
/// session's side ([`SessionReport`]), or here. In no count are those of a
/// session that ended on a panic, whose counts went with its state, and those
/// of a port whose own endpoint panicked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayStatus {
    pub counters: RelayCounters,
    /// Datagrams decided and not sent: refused by the network, or left when
    /// their session was released, their destination moved by a statement, or
    /// their port had as many to send as a socket holds. A side's `sent`
    /// counts them.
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
    /// which ended if it was held.
    pub panics: u64,
    /// Inactivity notices dropped, the controller reading none.
    pub notices_dropped: u64,
}

/// A handle on a running relay. Clones command the same relay; the relay
/// ends at [`close`](Self::close), or when every handle is dropped, and
/// unbinds every port it holds first.
#[derive(Debug, Clone)]
pub struct RelayHandle {
    pub(crate) commands: mpsc::Sender<Asked>,
    pub(crate) unanswered: Unanswered,
}

impl RelayHandle {
    async fn ask<T>(
        &self,
        command: impl FnOnce(oneshot::Sender<T>) -> Command,
    ) -> Result<T, RelayClosed> {
        let (reply, answer) = oneshot::channel();
        let asked = Asked { command: command(reply), unanswered: self.unanswered.one() };
        self.commands.send(asked).await.map_err(|_| RelayClosed)?;
        answer.await.map_err(|_| RelayClosed)
    }

    /// Allocate `side` of `session` and bind its pair; a side already
    /// allocated answers its pair again.
    pub async fn allocate(
        &self,
        session: SessionId,
        side: Side,
    ) -> Result<PortPair, AllocateFailure> {
        self.ask(|reply| Command::Allocate { session, name: None, side, reply }).await?
    }

    /// [`allocate`](Self::allocate) `side` of `session`, the session named
    /// `name` in [`names`](Self::names) until it is released.
    pub async fn open(
        &self,
        session: SessionId,
        name: &str,
        side: Side,
    ) -> Result<PortPair, AllocateFailure> {
        let name = Some(Arc::from(name));
        self.ask(|reply| Command::Allocate { session, name, side, reply }).await?
    }

    /// State the far address of `side` of `session` at the relay's clock's
    /// instant: the source it hears, or on a learned side the sources its
    /// window admits from then on ([`media_relay_core::MediaSessions::expect_far`]),
    /// and where it sends. One the relay does not send to is refused.
    pub async fn expect_far(
        &self,
        session: SessionId,
        side: Side,
        far: FarAddress,
    ) -> Result<FarChange, ExpectFarFailure> {
        Ok(self
            .ask(|reply| Command::ExpectFar { session, side, far, notices: None, reply })
            .await??)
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
        let notices = notices.map(Arc::from);
        Ok(self.ask(|reply| Command::ExpectFar { session, side, far, notices, reply }).await??)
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

    /// What `session` is now, when the relay holds it.
    pub async fn query(&self, session: SessionId) -> Result<Option<SessionReport>, RelayClosed> {
        self.ask(|reply| Command::Query { session, reply }).await
    }

    /// The relay's counters.
    pub async fn status(&self) -> Result<RelayStatus, RelayClosed> {
        self.ask(|reply| Command::Status { reply }).await
    }

    /// The names the relay holds its sessions under, and the named sessions
    /// it granted and released ([`Names`]).
    pub async fn names(&self) -> Result<Names, RelayClosed> {
        self.ask(|reply| Command::Names { reply }).await
    }

    /// End the relay. Every port it held is unbound when this answers.
    pub async fn close(&self) -> Result<(), RelayClosed> {
        self.ask(|reply| Command::Close { reply }).await
    }
}
