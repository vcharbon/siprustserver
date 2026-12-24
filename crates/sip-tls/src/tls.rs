//! [`Tls`]: the handshakes, and the watch kept on each open connection.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::Acceptor;
use rustls::{CommonState, ProtocolVersion};
use sip_clock::Clock;
use sip_net::stream::{
    ByteStream, Ends, Insecure, PeerCertificate, PeerIdentity, PeerName, Secured, Securing,
    TlsVersion, Unfit,
};
use tokio::sync::{watch, Semaphore};
use tokio_rustls::{LazyConfigAcceptor, TlsConnector};

use crate::crypto::CertificateTime;
use crate::judging::Asked;
use crate::reason;
use crate::settings::{Serving, SettingsRefused, TlsSettings};
use crate::stream::Telling;

/// Between two connections judged again as the settings change, so that many of
/// them leave the calls their time.
const JUDGED_APART: Duration = Duration::from_millis(20);

/// The connections judged again in turn before two are judged together: all are
/// within 5 s.
const JUDGED_IN_TURN: u32 = 250;

/// The connections judged again at one time as something changed, so that all of
/// them take no more than so many processors.
const JUDGED_AT_ONCE: usize = 2;

/// TLS for the connections of one listener.
pub struct Tls {
    serving: watch::Sender<Arc<Serving>>,
    clock: CertificateTime,
    /// Numbers the connections, so they are judged again in turn.
    nth: AtomicU32,
    judged_at_once: Arc<Semaphore>,
}

/// Who opened a connection, and so how its peer is judged.
#[derive(Clone, Copy)]
enum OpenedBy {
    Peer,
    Us,
}

impl Serving {
    fn judge(
        &self,
        opened_by: OpenedBy,
        chain: &[CertificateDer<'_>],
        peer: SocketAddr,
        now: UnixTime,
        asked: Asked,
    ) -> Result<(PeerName, Option<PeerCertificate>), Insecure> {
        match opened_by {
            OpenedBy::Peer => self.client(chain, peer, now, asked),
            OpenedBy::Us => {
                let ready = self.destinations.get(&canonical(peer));
                ready.ok_or(Insecure::Unnamed)?.server(chain, now, asked)
            }
        }
    }
}

fn canonical(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(address.ip().to_canonical(), address.port())
}

fn version_of(session: &CommonState) -> Option<TlsVersion> {
    match session.protocol_version() {
        Some(ProtocolVersion::TLSv1_3) => Some(TlsVersion::V1_3),
        Some(ProtocolVersion::TLSv1_2) => Some(TlsVersion::V1_2),
        _ => None,
    }
}

/// A connection after its handshake, judged again as long as it is open.
struct Watched {
    serving: watch::Receiver<Arc<Serving>>,
    /// The settings it was last judged under, and the changes of what their check
    /// of revocations answers.
    under: Arc<Serving>,
    revocations: Option<watch::Receiver<u64>>,
    open: Arc<Open>,
    /// Its wait before it is judged under new settings.
    turn: Duration,
    /// Held by each while it is judged as something changed.
    judged_at_once: Arc<Semaphore>,
}

/// Who a connection is with, as its handshake told.
struct Open {
    clock: CertificateTime,
    opened_by: OpenedBy,
    chain: Vec<CertificateDer<'static>>,
    peer: SocketAddr,
    name: PeerName,
}

impl Open {
    /// Whether the peer is still who it was. A revocation that cannot be told
    /// ends no connection; one that can does, and so does all else.
    fn holds(&self, serving: &Serving, asked: Asked) -> bool {
        let Some(now) = self.clock.now() else { return false };
        let judged = serving.judge(self.opened_by, &self.chain, self.peer, now, asked);
        judged.is_ok_and(|(name, _)| name == self.name)
    }
}

impl Watched {
    /// [`Open::holds`], away from the runtime: a change has every connection read its
    /// lists again, long ones maybe, while calls go on.
    async fn holds_still(&self, serving: &Arc<Serving>) -> bool {
        let Ok(_place) = self.judged_at_once.acquire().await else { return false };
        let (open, serving) = (self.open.clone(), serving.clone());
        let judged = tokio::task::spawn_blocking(move || open.holds(&serving, Asked::IfRevoked));
        judged.await.unwrap_or(false)
    }

    /// Resolves once the peer, accepted as the watch began, is accepted no more. A
    /// check that fails as it is asked where its changes are told is asked again at
    /// the next judgement.
    async fn until_unfit(mut self) {
        loop {
            let is_told = tokio::select! {
                () = told(Some(&mut self.serving)) => true,
                () = told(self.revocations.as_mut()) => true,
                () = tokio::time::sleep(self.under.judged_every) => false,
            };
            if is_told {
                tokio::time::sleep(self.turn).await;
            }
            let serving = self.serving.borrow_and_update().clone();
            let is_changed = is_told || !Arc::ptr_eq(&serving, &self.under);
            let revocations = is_changed.then(|| serving.revocations());
            let holds = match is_changed {
                true => self.holds_still(&serving).await,
                false => self.open.holds(&serving, Asked::Nothing),
            };
            if !holds {
                return;
            }
            if let Some(Ok(revocations)) = revocations {
                self.revocations = revocations;
                self.under = serving;
            }
        }
    }
}

/// Resolves as what `changes` watches changes; never once nobody is left to change
/// it.
async fn told<T>(changes: Option<&mut watch::Receiver<T>>) {
    let is_told = match changes {
        Some(changes) => changes.changed().await.is_ok(),
        None => false,
    };
    if !is_told {
        std::future::pending::<()>().await;
    }
}

impl Tls {
    /// Serves `settings`, certificates judged at the time `clock` tells: that of
    /// the listener. Refused where they do not serve.
    pub fn new(settings: &TlsSettings, clock: Clock) -> Result<Self, SettingsRefused> {
        let clock = CertificateTime(clock);
        let serving = Arc::new(settings.serving(&clock)?);
        Ok(Self {
            serving: watch::Sender::new(serving),
            clock,
            nth: AtomicU32::new(0),
            judged_at_once: Arc::new(Semaphore::new(JUDGED_AT_ONCE)),
        })
    }

    /// Serves `settings` from now on. Refused where they do not serve, and then
    /// nothing changes. Each open connection is judged again under them within
    /// 5 s, and cut where its peer is accepted no more or is another.
    pub fn replace(&self, settings: &TlsSettings) -> Result<(), SettingsRefused> {
        let serving = Arc::new(settings.serving(&self.clock)?);
        self.serving.send_replace(serving);
        Ok(())
    }

    fn now_serving(&self) -> Arc<Serving> {
        self.serving.borrow().clone()
    }

    /// The connection `stream` after its handshake, once its peer is known from
    /// what it showed on that connection, by the settings served now: they may
    /// have changed since the handshake began, and later ones judge it as an open
    /// connection.
    fn known(
        &self,
        opened_by: OpenedBy,
        stream: impl Into<tokio_rustls::TlsStream<ByteStream>>,
        ends: Ends,
    ) -> Result<Secured, Insecure> {
        let stream = stream.into();
        let (_, session) = stream.get_ref();
        let version = version_of(session).ok_or(Insecure::Fault)?;
        let shown = session.peer_certificates().unwrap_or_default();
        let chain: Vec<_> = shown.iter().map(|der| der.clone().into_owned()).collect();
        let now = self.clock.now().ok_or(Insecure::Fault)?;
        let mut current = self.serving.subscribe();
        let serving = current.borrow_and_update().clone();
        let revocations = serving.revocations()?;
        let (name, certificate) =
            serving.judge(opened_by, &chain, ends.peer, now, Asked::Whether)?;
        let nth = self.nth.fetch_add(1, Ordering::Relaxed) % JUDGED_IN_TURN;
        let watched = Watched {
            serving: current,
            under: serving.clone(),
            revocations,
            open: Arc::new(Open {
                clock: self.clock.clone(),
                opened_by,
                chain,
                peer: ends.peer,
                name: name.clone(),
            }),
            turn: JUDGED_APART.saturating_mul(nth),
            judged_at_once: self.judged_at_once.clone(),
        };
        let unfit: Unfit = Box::pin(watched.until_unfit());
        let peer = PeerIdentity { name, certificate, ends, version };
        Ok(Secured { stream: Box::new(Telling(stream)), peer, unfit })
    }

    async fn accepted(&self, stream: ByteStream, ends: Ends) -> Result<Secured, Insecure> {
        let serving = self.now_serving();
        let hello = LazyConfigAcceptor::new(Acceptor::default(), stream).await;
        let hello = hello.map_err(|e| reason::of_handshake(&e))?;
        if !serving.answers_to(hello.client_hello().server_name()) {
            return Err(Insecure::ServerName);
        }
        let stream = hello.into_stream(serving.config_for(ends.peer)).await;
        let stream = stream.map_err(|e| reason::of_handshake(&e))?;
        self.known(OpenedBy::Peer, stream, ends)
    }

    async fn dialled(&self, stream: ByteStream, ends: Ends) -> Result<Secured, Insecure> {
        let serving = self.now_serving();
        let ready = serving.destinations.get(&canonical(ends.peer)).ok_or(Insecure::Unnamed)?;
        let connector = TlsConnector::from(ready.config.clone());
        let stream: io::Result<_> = connector.connect(ready.name.clone(), stream).await;
        let stream = stream.map_err(|e| reason::of_handshake(&e))?;
        self.known(OpenedBy::Us, stream, ends)
    }
}

#[async_trait]
impl Securing for Tls {
    async fn accept(&self, stream: ByteStream, ends: Ends) -> Result<Secured, Insecure> {
        self.accepted(stream, ends).await
    }

    async fn connect(&self, stream: ByteStream, ends: Ends) -> Result<Secured, Insecure> {
        self.dialled(stream, ends).await
    }

    fn expected(&self, address: SocketAddr) -> Option<PeerName> {
        self.serving.borrow().destinations.get(&canonical(address)).map(|to| to.peer.clone())
    }
}
