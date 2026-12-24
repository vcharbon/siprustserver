//! [`Tls`]: the handshakes, and the watch kept on each open connection.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rustls::pki_types::CertificateDer;
use rustls::server::Acceptor;
use rustls::{CommonState, ProtocolVersion};
use sip_clock::Clock;
use sip_net::stream::{
    ByteStream, Ends, Insecure, PeerCertificate, PeerIdentity, PeerName, Secured, Securing,
    TlsVersion, Unfit,
};
use tokio::sync::watch;
use tokio_rustls::{LazyConfigAcceptor, TlsConnector};

use crate::crypto::CertificateTime;
use crate::judging::Asked;
use crate::reason;
use crate::settings::{Serving, SettingsRefused, TlsSettings};
use crate::stream::Telling;
use crate::turns::{Turn, Turns};

/// Between two connections judged again as the settings change, so that many of
/// them leave the calls their time.
const JUDGED_APART: Duration = Duration::from_millis(20);

/// The connections judged again in turn before two are judged together: all are
/// within 5 s.
const JUDGED_IN_TURN: u32 = 250;

/// TLS for the connections of one listener.
pub struct Tls {
    serving: watch::Sender<Arc<Serving>>,
    clock: CertificateTime,
    /// Numbers the connections, so they are judged again in turn.
    nth: AtomicU32,
}

/// Who opened a connection, and so how its peer is judged.
#[derive(Clone, Copy)]
enum OpenedBy {
    Peer,
    Us,
}

/// Who a peer is, and what its certificate states.
type Known = (PeerName, Option<PeerCertificate>);

/// Who a connection is with, as its handshake told.
struct Met {
    clock: CertificateTime,
    opened_by: OpenedBy,
    chain: Vec<CertificateDer<'static>>,
    peer: SocketAddr,
}

impl Met {
    fn judge(&self, serving: &Serving, asked: Asked) -> Result<Known, Insecure> {
        let now = self.clock.now().ok_or(Insecure::Fault)?;
        match self.opened_by {
            OpenedBy::Peer => serving.client(&self.chain, self.peer, now, asked),
            OpenedBy::Us => {
                let ready = serving.destinations.get(&canonical(self.peer));
                ready.ok_or(Insecure::Unnamed)?.server(&self.chain, now, asked)
            }
        }
    }

    /// [`Self::judge`] away from the runtime, where `turn` tells that lists may be
    /// read: long ones take a while, and calls go on.
    async fn judged(
        self: &Arc<Self>,
        serving: &Arc<Serving>,
        asked: Asked,
        turn: Option<Turn>,
    ) -> Result<Known, Insecure> {
        let Some(turn) = turn else { return self.judge(serving, asked) };
        let (met, serving) = (self.clone(), serving.clone());
        let judging = tokio::task::spawn_blocking(move || {
            let _turn = turn;
            met.judge(&serving, asked)
        });
        judging.await.unwrap_or(Err(Insecure::Fault))
    }

    /// The turns this connection takes: of the first authority that vouches for it.
    /// None where it showed no certificate, and so no list is read.
    fn turns(&self, serving: &Serving) -> Result<Option<Turns>, Insecure> {
        let (_, certificate) = self.judge(serving, Asked::Nothing)?;
        let Some(certificate) = certificate else { return Ok(None) };
        let authorities = match self.opened_by {
            OpenedBy::Peer => &serving.authorities,
            OpenedBy::Us => {
                let ready = serving.destinations.get(&canonical(self.peer));
                &ready.ok_or(Insecure::Unnamed)?.chain.authorities
            }
        };
        let first = certificate.authorities.first();
        let first = authorities.iter().find(|authority| Some(authority.label()) == first);
        first.map(|authority| Some(authority.turns().clone())).ok_or(Insecure::Fault)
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
    met: Arc<Met>,
    name: PeerName,
    /// Its wait before it is judged under new settings.
    wait: Duration,
    turns: Option<Turns>,
}

impl Watched {
    /// Resolves once the peer, accepted as the watch began, is accepted no more. A
    /// revocation that cannot be told ends no connection; one that can does, and so
    /// does all else. A check that fails as it is asked where its changes are told is
    /// asked again at the next judgement.
    async fn until_unfit(mut self) {
        loop {
            let is_told = tokio::select! {
                () = told(Some(&mut self.serving)) => true,
                () = told(self.revocations.as_mut()) => true,
                () = tokio::time::sleep(self.under.judged_every) => false,
            };
            if is_told {
                tokio::time::sleep(self.wait).await;
            }
            let holds = match is_told || !Arc::ptr_eq(&self.serving.borrow(), &self.under) {
                true => self.holds_as_changed().await,
                false => self.is_as_named(self.met.judge(&self.under, Asked::Nothing)),
            };
            if !holds {
                return;
            }
        }
    }

    fn is_as_named(&self, judged: Result<Known, Insecure>) -> bool {
        judged.is_ok_and(|(name, _)| name == self.name)
    }

    /// Whether the peer is still who it was, by the settings and the answers of the
    /// moment its turn comes.
    async fn holds_as_changed(&mut self) -> bool {
        let turn = match &self.turns {
            Some(turns) => match turns.of_an_open_one().await {
                Ok(turn) => Some(turn),
                Err(_) => return false,
            },
            None => None,
        };
        let serving = self.serving.borrow_and_update().clone();
        let revocations = serving.revocations();
        let judged = self.met.judged(&serving, Asked::IfRevoked, turn).await;
        if let Ok(revocations) = revocations {
            self.revocations = revocations;
            self.under = serving;
        }
        self.is_as_named(judged)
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
        Ok(Self { serving: watch::Sender::new(serving), clock, nth: AtomicU32::new(0) })
    }

    /// Serves `settings` from now on. Refused where they do not serve, and then
    /// nothing changes. Each open connection is judged again under them within 5 s,
    /// or as those of its authority before it are, and cut where its peer is
    /// accepted no more or is another.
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
    async fn known(
        &self,
        opened_by: OpenedBy,
        stream: impl Into<tokio_rustls::TlsStream<ByteStream>>,
        ends: Ends,
    ) -> Result<Secured, Insecure> {
        let stream = stream.into();
        let (_, session) = stream.get_ref();
        let version = version_of(session).ok_or(Insecure::Fault)?;
        let shown = session.peer_certificates().unwrap_or_default();
        let chain = shown.iter().map(|der| der.clone().into_owned()).collect();
        let met = Met { clock: self.clock.clone(), opened_by, chain, peer: ends.peer };
        let met = Arc::new(met);
        let turns = met.turns(&self.now_serving())?;
        let turn = match &turns {
            Some(turns) => Some(turns.of_a_new_one().await?),
            None => None,
        };
        let mut current = self.serving.subscribe();
        let under = current.borrow_and_update().clone();
        let revocations = under.revocations()?;
        let (name, certificate) = met.judged(&under, Asked::Whether, turn).await?;
        let nth = self.nth.fetch_add(1, Ordering::Relaxed) % JUDGED_IN_TURN;
        let watched = Watched {
            serving: current,
            under,
            revocations,
            met,
            name: name.clone(),
            wait: JUDGED_APART.saturating_mul(nth),
            turns,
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
        self.known(OpenedBy::Peer, stream, ends).await
    }

    async fn dialled(&self, stream: ByteStream, ends: Ends) -> Result<Secured, Insecure> {
        let serving = self.now_serving();
        let ready = serving.destinations.get(&canonical(ends.peer)).ok_or(Insecure::Unnamed)?;
        let connector = TlsConnector::from(ready.config.clone());
        let stream: io::Result<_> = connector.connect(ready.name.clone(), stream).await;
        let stream = stream.map_err(|e| reason::of_handshake(&e))?;
        self.known(OpenedBy::Us, stream, ends).await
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
