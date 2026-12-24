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
use tokio::sync::watch;
use tokio_rustls::{LazyConfigAcceptor, TlsConnector};

use crate::crypto::CertificateTime;
use crate::reason;
use crate::settings::{Serving, SettingsRefused, TlsSettings};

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

impl Serving {
    fn judge(
        &self,
        opened_by: OpenedBy,
        chain: &[CertificateDer<'_>],
        peer: SocketAddr,
        now: UnixTime,
    ) -> Result<(PeerName, Option<PeerCertificate>), Insecure> {
        match opened_by {
            OpenedBy::Peer => self.client(chain, peer, now),
            OpenedBy::Us => {
                let ready = self.destinations.get(&canonical(peer));
                ready.ok_or(Insecure::Unnamed)?.server(chain, now)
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
    clock: CertificateTime,
    opened_by: OpenedBy,
    chain: Vec<CertificateDer<'static>>,
    peer: SocketAddr,
    name: PeerName,
    /// Its wait before it is judged under new settings.
    turn: Duration,
}

impl Watched {
    /// Whether the peer is still who it was. A revocation that cannot be told
    /// ends no connection: a list nobody renewed would end them all.
    fn holds(&self, serving: &Serving) -> bool {
        let Some(now) = self.clock.now() else { return false };
        match serving.judge(self.opened_by, &self.chain, self.peer, now) {
            Ok((name, _)) => name == self.name,
            Err(why) => why == Insecure::RevocationUnknown,
        }
    }

    /// Resolves once the peer is accepted no more.
    async fn until_unfit(mut self) {
        loop {
            let serving = self.serving.borrow_and_update().clone();
            if !self.holds(&serving) {
                return;
            }
            tokio::select! {
                changed = self.serving.changed() => match changed {
                    Ok(()) => tokio::time::sleep(self.turn).await,
                    Err(_) => tokio::time::sleep(serving.judged_every).await,
                },
                () = tokio::time::sleep(serving.judged_every) => {}
            }
        }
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

    /// The connection `stream` after its handshake under `serving`, once its
    /// peer is known from what it showed on that connection.
    fn known(
        &self,
        serving: &Serving,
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
        let (name, certificate) = serving.judge(opened_by, &chain, ends.peer, now)?;
        let nth = self.nth.fetch_add(1, Ordering::Relaxed) % JUDGED_IN_TURN;
        let watched = Watched {
            serving: self.serving.subscribe(),
            clock: self.clock.clone(),
            opened_by,
            chain,
            peer: ends.peer,
            name: name.clone(),
            turn: JUDGED_APART.saturating_mul(nth),
        };
        let unfit: Unfit = Box::pin(watched.until_unfit());
        let peer = PeerIdentity { name, certificate, ends, version };
        Ok(Secured { stream: Box::new(stream), peer, unfit })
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
        self.known(&serving, OpenedBy::Peer, stream, ends)
    }

    async fn dialled(&self, stream: ByteStream, ends: Ends) -> Result<Secured, Insecure> {
        let serving = self.now_serving();
        let ready = serving.destinations.get(&canonical(ends.peer)).ok_or(Insecure::Unnamed)?;
        let connector = TlsConnector::from(ready.config.clone());
        let stream: io::Result<_> = connector.connect(ready.name.clone(), stream).await;
        let stream = stream.map_err(|e| reason::of_handshake(&e))?;
        self.known(&serving, OpenedBy::Us, stream, ends)
    }
}

/// Tells why `peer` was refused, for who sets a peer up: nothing it sent is told.
fn told(refused: Insecure, peer: SocketAddr) -> Insecure {
    tracing::debug!(%peer, reason = refused.label(), "TLS connection refused");
    refused
}

#[async_trait]
impl Securing for Tls {
    async fn accept(&self, stream: ByteStream, ends: Ends) -> Result<Secured, Insecure> {
        self.accepted(stream, ends).await.map_err(|why| told(why, ends.peer))
    }

    async fn connect(&self, stream: ByteStream, ends: Ends) -> Result<Secured, Insecure> {
        self.dialled(stream, ends).await.map_err(|why| told(why, ends.peer))
    }

    fn expected(&self, address: SocketAddr) -> Option<PeerName> {
        self.serving.borrow().destinations.get(&canonical(address)).map(|to| to.peer.clone())
    }
}
