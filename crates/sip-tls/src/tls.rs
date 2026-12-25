//! [`Tls`]: the handshakes, and the watch kept on each open connection.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rustls::server::Acceptor;
use rustls::{CommonState, ProtocolVersion};
use sip_clock::Clock;
use sip_net::stream::{
    ByteStream, Ends, Insecure, PeerIdentity, PeerName, Secured, Securing, TlsVersion, Unfit,
};
use tokio::runtime::Handle;
use tokio::sync::watch;
use tokio_rustls::{LazyConfigAcceptor, TlsConnector};

use crate::crypto::CertificateTime;
use crate::judging::Asked;
use crate::met::{Met, OpenedBy};
use crate::reason;
use crate::settings::{Serving, SettingsRefused, TlsSettings};
use crate::stream::Telling;
use crate::watched::Watched;

/// Between two connections judged again as the settings change, so that many of
/// them leave the calls their time.
const JUDGED_APART: Duration = Duration::from_millis(20);

/// The connections judged again in turn before two are judged together: all are
/// within 5 s.
const JUDGED_IN_TURN: u32 = 250;

/// TLS for the connections of one listener.
pub struct Tls {
    serving: watch::Sender<Arc<Serving>>,
    /// The peers a connection is kept open to.
    kept: watch::Sender<Arc<[PeerName]>>,
    names_on: Option<Handle>,
    clock: CertificateTime,
    /// Numbers the connections, so they are judged again in turn.
    nth: AtomicU32,
}

fn version_of(session: &CommonState) -> Option<TlsVersion> {
    match session.protocol_version() {
        Some(ProtocolVersion::TLSv1_3) => Some(TlsVersion::V1_3),
        Some(ProtocolVersion::TLSv1_2) => Some(TlsVersion::V1_2),
        _ => None,
    }
}

impl Tls {
    /// Serves `settings`, certificates judged at the time `clock` tells: that of
    /// the listener. Refused where they do not serve. The names of destinations,
    /// those of later settings too, are looked up on the runtime it is called on.
    pub fn new(settings: &TlsSettings, clock: Clock) -> Result<Self, SettingsRefused> {
        let clock = CertificateTime(clock);
        let names_on = Handle::try_current().ok();
        let serving = Arc::new(settings.serving(&clock, (names_on.as_ref(), None))?);
        let kept = watch::Sender::new(serving.destinations.kept());
        let (serving, nth) = (watch::Sender::new(serving), AtomicU32::new(0));
        Ok(Self { serving, kept, names_on, clock, nth })
    }

    /// Serves `settings` from now on. Refused where they do not serve, and then
    /// nothing changes. Each open connection is judged again under them within 5 s,
    /// and cut where its peer is accepted no more or is another.
    pub fn replace(&self, settings: &TlsSettings) -> Result<(), SettingsRefused> {
        let before = self.now_serving();
        let mut serving = settings.serving(&self.clock, (self.names_on.as_ref(), Some(&before)))?;
        let kept = serving.destinations.kept();
        self.serving.send_modify(|current| {
            serving.keep_turns(current);
            *current = Arc::new(serving);
        });
        self.kept.send_if_modified(|before| {
            let is_other = *before != kept;
            *before = kept;
            is_other
        });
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
        let mut serving = self.serving.subscribe();
        let judged = met.judged(&mut serving, Asked::Whether).await?;
        let (revocations, (name, certificate)) = (judged.revocations?, judged.known?);
        let nth = self.nth.fetch_add(1, Ordering::Relaxed) % JUDGED_IN_TURN;
        let wait = JUDGED_APART.saturating_mul(nth);
        let watched = Watched { met, name: name.clone(), serving, revocations, wait };
        let unfit: Unfit = Box::pin(watched.until_unfit());
        let peer = PeerIdentity { name, certificate, ends, version };
        Ok(Secured { stream: Box::new(Telling(stream)), peer, unfit })
    }

    async fn accepted(&self, stream: ByteStream, ends: Ends) -> Result<Secured, Insecure> {
        let serving = self.now_serving();
        let hello = LazyConfigAcceptor::new(Acceptor::default(), stream);
        let hello = tokio::time::timeout(serving.hello_within, hello).await;
        let hello = hello.map_err(|_| Insecure::Slow)?.map_err(|e| reason::of_handshake(&e))?;
        if !serving.answers_to(hello.client_hello().server_name()) {
            return Err(Insecure::ServerName);
        }
        let stream = hello.into_stream(serving.config_for(ends.peer)).await;
        let stream = stream.map_err(|e| reason::of_handshake(&e))?;
        let secured = self.known(OpenedBy::Peer, stream, ends).await?;
        serving.proved(ends.peer.ip(), &secured.peer.name);
        Ok(secured)
    }

    async fn dialled(
        &self,
        stream: ByteStream,
        ends: Ends,
        to: &PeerName,
    ) -> Result<Secured, Insecure> {
        let serving = self.now_serving();
        let ready = serving.destinations.to(to, ends.peer).ok_or(Insecure::Unnamed)?;
        let connector = TlsConnector::from(ready.config.clone());
        let stream: io::Result<_> = connector.connect(ready.name.clone(), stream).await;
        let stream = stream.map_err(|e| reason::of_handshake(&e))?;
        self.known(OpenedBy::Us(to.clone()), stream, ends).await
    }
}

#[async_trait]
impl Securing for Tls {
    async fn accept(&self, stream: ByteStream, ends: Ends) -> Result<Secured, Insecure> {
        self.accepted(stream, ends).await
    }

    async fn connect(
        &self,
        stream: ByteStream,
        ends: Ends,
        to: &PeerName,
    ) -> Result<Secured, Insecure> {
        self.dialled(stream, ends, to).await
    }

    fn expected(&self, address: SocketAddr) -> Vec<PeerName> {
        self.serving.borrow().destinations.at(address)
    }

    fn named_by(&self, address: SocketAddr) -> Option<PeerName> {
        self.serving.borrow().destinations.named_by(address)
    }

    fn places(&self, peer: &PeerName) -> Vec<SocketAddr> {
        self.serving.borrow().destinations.places(peer)
    }

    fn knows(&self, address: IpAddr) -> bool {
        self.now_serving().knows(address)
    }

    fn own_ends_at(&self) -> Option<Duration> {
        Some(self.now_serving().own_ends_at)
    }

    fn kept(&self) -> Option<watch::Receiver<Arc<[PeerName]>>> {
        Some(self.kept.subscribe())
    }
}
