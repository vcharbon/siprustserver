//! The listener of the relay's callbacks: an HTTP server on the host's
//! transport seam that answers every request at once, `200` with an empty
//! body, and takes a callback only from an address the settings list, by
//! `POST` to the callback path, its body the frame that names a session
//! ([`rtpengine_ng::callback`]). Each session taken is queued for its
//! confirmation (`confirm`), off the answer: the relay sends one tick's
//! callbacks one at a time, and sends one again after a fault, a close or
//! 5 s of silence, so the answer waits for nothing. Every request answered
//! is counted once ([`NoticeCounters`]).
//!
//! Nothing in a callback authenticates the relay: its source address is the
//! relay host's address on its route to the listener, which need not be the
//! control address, from a port of its own each time. A source the
//! settings do not list is dropped, and the relay's `query` of each name
//! taken is what lets it reach the worker.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use b2bua::anchor::NoticeSender;
use http_net::{peer, HttpRequest, HttpResponse, HttpServerHandle, HttpService, HttpTransport};
use rtpengine_ng::callback;
use tokio::sync::mpsc::error::TrySendError;
use tokio::task::JoinHandle;

use crate::confirm::{self, Queue};
use crate::notice_counters::{NoticeCounters, NoticeCounts};
use crate::port::{RtpenginePort, StartError};

/// Where the listener binds, what it takes, and from whom.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoticeSettings {
    /// The address the listener binds. The relay's callback URL names its
    /// port, one for every node of a relay, and the port states its IP as
    /// each session's callback address ([`crate::Settings::callback`]).
    pub bind: SocketAddr,
    /// The path of the relay's callback URL: a request to any other path is
    /// dropped.
    pub path: String,
    /// The addresses a callback is taken from: the relay host's addresses
    /// on its routes to the listener.
    pub sources: BTreeSet<IpAddr>,
    /// The most callbacks waiting for their confirmation; past it a
    /// callback is dropped and counted, and its session is learned as one
    /// the relay holds no more by other means.
    pub queue_max: usize,
}

impl NoticeSettings {
    /// The listener at `bind`, taking callbacks to `path` from `source`
    /// alone, 1,024 of them waiting for their confirmation at most.
    pub fn new(bind: SocketAddr, path: impl Into<String>, source: IpAddr) -> Self {
        Self { bind, path: path.into(), sources: BTreeSet::from([source]), queue_max: 1_024 }
    }

    /// These settings taking callbacks from `source` too.
    pub fn with_source(mut self, source: IpAddr) -> Self {
        self.sources.insert(source);
        self
    }

    /// Why these settings cannot listen, if they cannot.
    pub fn refusal(&self) -> Option<String> {
        let mut refusals = Vec::new();
        let visible = self.path.bytes().all(|b| b.is_ascii_graphic());
        if !self.path.starts_with('/') || !visible {
            refusals.push(format!(
                "the callback path {:?} is not '/' and visible ASCII after it",
                self.path
            ));
        }
        if self.sources.is_empty() {
            refusals.push("no callback source is listed".to_owned());
        }
        if self.sources.iter().any(|ip| ip.to_canonical().is_unspecified()) {
            refusals.push("a callback source is unspecified".to_owned());
        }
        if self.queue_max == 0 {
            refusals.push("the confirmation queue's bound is zero".to_owned());
        }
        (!refusals.is_empty()).then(|| refusals.join("; "))
    }
}

/// The listener of the relay's callbacks for one port.
///
/// Dropped, it stops listening and its confirmation task ends.
pub struct NoticeListener {
    hearing: Arc<Hearing>,
    server: Box<dyn HttpServerHandle>,
    confirmer: JoinHandle<()>,
}

impl NoticeListener {
    /// The listener `settings` state, served on `http`, each callback it
    /// takes confirmed by `port`'s `query` and, confirmed, delivered
    /// through `notices`; its confirmation task spawned on the runtime this
    /// is called on.
    pub async fn start(
        port: Arc<RtpenginePort>,
        settings: NoticeSettings,
        http: &dyn HttpTransport,
        notices: NoticeSender,
    ) -> Result<NoticeListener, StartError> {
        if let Some(refusal) = settings.refusal() {
            return Err(StartError::Settings(refusal));
        }
        let counts = Arc::new(NoticeCounts::default());
        let (queue, confirmer) = confirm::start(settings.queue_max, port, notices, counts.clone());
        let sources = settings.sources.iter().map(IpAddr::to_canonical).collect();
        let hearing = Arc::new(Hearing { path: settings.path, sources, queue, counts });
        match http.serve(settings.bind, hearing.clone()).await {
            Ok(server) => Ok(NoticeListener { hearing, server, confirmer }),
            Err(refused) => {
                confirmer.abort();
                Err(StartError::Listen(format!("{}: {refused}", settings.bind)))
            }
        }
    }

    /// The answer to `request` from `peer`, as the transport answers each
    /// request it serves: `200` with an empty body, whatever the request,
    /// the callback it carries taken or dropped first, waiting for nothing.
    /// `peer` is the address the transport states the request came from;
    /// `None`, it states none, and the request is dropped as foreign.
    pub fn hear(&self, peer: Option<SocketAddr>, request: &HttpRequest) -> HttpResponse {
        self.hearing.hear(peer, request)
    }

    /// What the listener counted.
    pub fn counters(&self) -> NoticeCounters {
        self.hearing.counts.snapshot()
    }

    /// The address the listener is bound on.
    pub fn local_addr(&self) -> SocketAddr {
        self.server.local_addr()
    }
}

impl Drop for NoticeListener {
    fn drop(&mut self) {
        self.confirmer.abort();
    }
}

/// The listener's service: what it takes, from whom, and where it queues
/// it.
struct Hearing {
    path: String,
    /// The sources listed, each in its canonical form.
    sources: BTreeSet<IpAddr>,
    queue: Queue,
    counts: Arc<NoticeCounts>,
}

impl Hearing {
    fn hear(&self, peer: Option<SocketAddr>, request: &HttpRequest) -> HttpResponse {
        NoticeCounts::bump(self.take(peer, request));
        HttpResponse::status(200)
    }

    /// The counter of what becomes of `request` from `peer`: dropped by its
    /// reason, or dropped as the queue is full; none once queued, its
    /// confirmation counting it.
    fn take(
        &self,
        peer: Option<SocketAddr>,
        request: &HttpRequest,
    ) -> &std::sync::atomic::AtomicU64 {
        let counts = &self.counts;
        let listed = peer.is_some_and(|peer| self.sources.contains(&peer.ip().to_canonical()));
        if !listed {
            return &counts.foreign;
        }
        if request.method != "POST" || request.path != self.path {
            return &counts.misrouted;
        }
        let Ok(session) = callback::session_of(&request.body) else {
            return &counts.unreadable;
        };
        match self.queue.try_send(session.to_owned()) {
            Ok(()) => &counts.queued,
            Err(TrySendError::Full(_) | TrySendError::Closed(_)) => &counts.unqueued,
        }
    }
}

#[async_trait]
impl HttpService for Hearing {
    async fn handle(&self, request: HttpRequest) -> HttpResponse {
        self.hear(peer::current(), &request)
    }
}
