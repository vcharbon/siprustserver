//! TLS between the listeners of a simulated run: each has a certificate for its
//! own address, all from one authority made for the run, and each expects the
//! holder of an address at that address. The run's scenarios thus go through
//! the handshakes and checks of production, no line of theirs saying so.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use sip_clock::Clock;
use sip_net::stream::{ByteStream, Ends, Insecure, PeerName, Secured, Securing};
use sip_net_testkit::{SecuringAt, SimulatedStreams};
use sip_tls::{Authority, Destination, NamedPeers, OwnCertificate, PeerEntry, Tls, TlsSettings};
use sip_tls_testkit::{Holder, TestAuthority, DAY, NOW};

/// The domain of every listener of a run.
const DOMAIN: &str = "listeners.example";

/// Longer than any run's clock goes.
const LASTS: i64 = 3_650 * DAY;

struct Mesh {
    streams: SimulatedStreams,
    authority: TestAuthority,
    clock: Clock,
    /// The certificate of each listener, made once.
    own: Mutex<HashMap<SocketAddr, OwnCertificate>>,
    /// How each listener dials each address.
    dialling: Mutex<HashMap<(SocketAddr, SocketAddr), Arc<Tls>>>,
}

fn lock<T>(held: &Mutex<T>) -> MutexGuard<'_, T> {
    held.lock().unwrap_or_else(PoisonError::into_inner)
}

fn name_of(listener: SocketAddr) -> String {
    let ip = listener.ip().to_canonical().to_string().replace(['.', ':'], "-");
    format!("h{ip}-p{}.{DOMAIN}", listener.port())
}

impl Mesh {
    fn own_of(&self, listener: SocketAddr) -> OwnCertificate {
        let issue = || {
            let holder = Holder {
                dates: (NOW - DAY, NOW + LASTS),
                ..Holder::of(&[name_of(listener).as_str()])
            };
            let issued = self.authority.issue(&holder);
            OwnCertificate::new(issued.chain, issued.key)
        };
        lock(&self.own).entry(listener).or_insert_with(issue).clone()
    }

    /// TLS for the listener at `local`, which may dial `to`.
    fn tls(&self, local: SocketAddr, to: Option<SocketAddr>) -> Tls {
        let trusted = Authority::new("run", vec![self.authority.certificate()]);
        let trusted = trusted.expect("the run's authority reads");
        let entry = PeerEntry { pattern: format!("*.{DOMAIN}"), authority: None, peer: None };
        let destination = |address: SocketAddr| Destination {
            place: address.into(),
            server_name: name_of(address),
            peer: PeerName::new(&name_of(address)).expect("a listener's name"),
            authorities: vec![trusted.clone()],
            own: None,
            stay_connected: false,
        };
        let settings = TlsSettings {
            destinations: to.into_iter().map(destination).collect(),
            judged_every: Duration::from_secs(LASTS.unsigned_abs()),
            ..TlsSettings::new(
                self.own_of(local),
                vec![name_of(local)],
                vec![trusted.clone()],
                Arc::new(NamedPeers::new(vec![entry])),
            )
        };
        Tls::new(&settings, self.clock.clone()).expect("a listener's settings serve")
    }

    fn dialling(&self, ends: Ends) -> Arc<Tls> {
        let make = || Arc::new(self.tls(ends.local, Some(ends.peer)));
        lock(&self.dialling).entry((ends.local, ends.peer)).or_insert_with(make).clone()
    }
}

struct Listener {
    mesh: Arc<Mesh>,
    /// Made at the first connection, once the listener's port is known.
    accepting: Mutex<Option<Arc<Tls>>>,
}

#[async_trait]
impl Securing for Listener {
    async fn accept(&self, stream: ByteStream, ends: Ends) -> Result<Secured, Insecure> {
        let make = || Arc::new(self.mesh.tls(ends.local, None));
        let tls = lock(&self.accepting).get_or_insert_with(make).clone();
        let secured = tls.accept(stream, ends).await;
        self.mesh.streams.handshake_over(ends.local, ends.peer);
        secured
    }

    async fn connect(
        &self,
        stream: ByteStream,
        ends: Ends,
        to: &PeerName,
    ) -> Result<Secured, Insecure> {
        let secured = self.mesh.dialling(ends).connect(stream, ends, to).await;
        self.mesh.streams.handshake_over(ends.local, ends.peer);
        secured
    }

    fn expected(&self, address: SocketAddr) -> Vec<PeerName> {
        Vec::from_iter(PeerName::new(&name_of(address)))
    }
}

/// TLS for every listener of a run over `streams`, its handshakes taking no
/// time of the run's clock.
pub(crate) fn securing(streams: &SimulatedStreams) -> SecuringAt {
    streams.handshakes_at_once();
    let mesh = Arc::new(Mesh {
        streams: streams.clone(),
        authority: TestAuthority::new("run"),
        clock: Clock::test_at(NOW * 1_000),
        own: Mutex::default(),
        dialling: Mutex::default(),
    });
    SecuringAt::new(move |_| Arc::new(Listener { mesh: mesh.clone(), accepting: Mutex::default() }))
}
