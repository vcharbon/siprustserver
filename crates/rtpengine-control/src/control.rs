//! The control channel with its cookies: a request under a fresh cookie, or a
//! session's command under its retry cookie.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use rtpengine_ng::bencode::DecodeError;
use rtpengine_ng::frame::{Frame, FrameError};
use rtpengine_ng::{reply, CookieMint, Request, RetryTable, Slot};
use sip_net::{BindError, SignalingNetwork};
use task_restart::Restarts;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::channel::{Channel, NoReply, Patience, Reply, LOCKS};
use crate::counters::{ControlCounters, Counters};
use crate::settings::ControlSettings;

/// The cookies of one channel: its mint, its retry table and the table's
/// origin of time.
struct Cookies {
    mint: CookieMint,
    retries: RetryTable,
    /// The origin of the retry table's time: the channel's start.
    started: tokio::time::Instant,
}

/// The control channel toward one relay.
pub struct Control {
    channel: Arc<Channel>,
    cookies: Mutex<Cookies>,
    counters: Arc<Counters>,
}

impl Control {
    /// The channel `settings` state, its socket bound on `net`, its cookies of
    /// the boot nonce `nonce`, and the task reading the relay's replies,
    /// spawned on the runtime this is called on, its restarts counted in
    /// `restarts` under `reader`. The task's handle resolves when the socket
    /// closes: every request then fails at once, and the host that holds the
    /// handle ends the process (ADR-0051 §5). `nonce` is 64 bits of the
    /// operating system's random source, drawn at each start: a host that saw
    /// no cookie of this start cannot predict one. A host that saw one can: the
    /// rest of the start's cookies differ from it by their counter alone.
    pub async fn start<const N: usize>(
        settings: &ControlSettings,
        net: &dyn SignalingNetwork,
        nonce: u64,
        restarts: &'static Restarts<N>,
        reader: &'static str,
    ) -> Result<(Control, JoinHandle<()>), BindError> {
        let counters = Arc::new(Counters::default());
        let started = Channel::start(net, settings, counters.clone(), restarts, reader);
        let (channel, reader) = started.await?;
        let cookies = Cookies {
            mint: CookieMint::new(&settings.instance, nonce),
            retries: RetryTable::new(settings.retry_max, settings.retry_lifetime),
            started: tokio::time::Instant::now(),
        };
        Ok((Control { channel, cookies: Mutex::new(cookies), counters }, reader))
    }

    /// What the channel counted.
    pub fn counters(&self) -> ControlCounters {
        self.counters.snapshot()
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

    /// Resolves once the channel is closed.
    pub async fn until_closed(&self) {
        self.channel.until_closed().await;
    }

    /// `request` under a cookie of its own: the reply's datagram.
    pub async fn exchange(&self, request: &Request, patience: Patience) -> Result<Reply, NoReply> {
        let cookie = LOCKS.mutex(&self.cookies, "rtpengine_cookies").mint.mint();
        let body = Zeroizing::new(request.body());
        self.channel.exchange(&cookie, &body, patience).await
    }

    /// `request` on `session`'s `slot`, under its retry cookie: the reply's
    /// datagram, the slot settled once one came.
    pub async fn command(
        &self,
        session: &str,
        slot: Slot,
        request: &Request,
    ) -> Result<Reply, NoReply> {
        let body = Zeroizing::new(request.body());
        let cookie = {
            let mut cookies = LOCKS.mutex(&self.cookies, "rtpengine_cookies");
            let Cookies { mint, retries, started } = &mut *cookies;
            retries.cookie(session, slot, &body, started.elapsed(), mint)
        };
        let raw = self.channel.exchange(&cookie, &body, Patience::Bounded).await?;
        LOCKS.mutex(&self.cookies, "rtpengine_cookies").retries.settle(session, slot, &cookie);
        Ok(raw)
    }

    /// `session`'s retry cookies go: a command equal to one sent before is a
    /// new one from then on.
    pub fn forget(&self, session: &str) {
        LOCKS.mutex(&self.cookies, "rtpengine_cookies").retries.forget(session);
    }
}

/// The frame of a `delete` reply, its SSRC table passed over, and its
/// statistics too when they hold more values than the reader reads.
pub fn released_frame(raw: &[u8]) -> Result<Frame<'_>, FrameError> {
    match reply::read_passing(raw, reply::NOT_READ) {
        Err(FrameError::Body(DecodeError::TooManyItems)) => {
            reply::read_passing(raw, reply::STATISTICS_PASSED)
        }
        read => read,
    }
}
