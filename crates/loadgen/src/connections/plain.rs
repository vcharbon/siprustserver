//! Plain TCP: an address is its own name, proven by nothing.

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use sip_message::Transport;
use sip_net::stream::{ByteStream, Ends, Insecure, PeerIdentity, PeerName, Secured, Securing};
use tokio::sync::watch;

/// Connections kept open to stated addresses, each named by where it is. Whoever connects
/// here is taken too.
pub struct ByAddress {
    places: Vec<(PeerName, SocketAddr)>,
    kept: watch::Sender<Arc<[PeerName]>>,
}

impl ByAddress {
    pub fn new(addresses: &[SocketAddr]) -> Result<Self, String> {
        let places: Vec<_> =
            addresses.iter().map(|at| Ok((name_of(*at)?, *at))).collect::<Result<_, String>>()?;
        let kept = watch::Sender::new(places.iter().map(|(name, _)| name.clone()).collect());
        Ok(Self { places, kept })
    }
}

fn name_of(at: SocketAddr) -> Result<PeerName, String> {
    let text = at.to_string().replace([':', '[', ']', '%'], "-");
    PeerName::new(&format!("at-{text}")).map_err(|_| format!("{at} names no peer"))
}

#[async_trait]
impl Securing for ByAddress {
    async fn accept(&self, stream: ByteStream, ends: Ends) -> Result<Secured, Insecure> {
        let peer = name_of(ends.peer).map_err(|_| Insecure::Broken)?;
        self.connect(stream, ends, &peer).await
    }

    async fn connect(
        &self,
        stream: ByteStream,
        ends: Ends,
        to: &PeerName,
    ) -> Result<Secured, Insecure> {
        let peer = PeerIdentity::told(to.clone(), ends);
        Ok(Secured { stream, peer, unfit: Box::pin(std::future::pending()) })
    }

    fn transport(&self) -> Transport {
        Transport::Tcp
    }

    fn expected(&self, address: SocketAddr) -> Vec<PeerName> {
        let there = self.places.iter().filter(|(_, at)| *at == address);
        there.map(|(name, _)| name.clone()).collect()
    }

    fn places(&self, peer: &PeerName) -> Vec<SocketAddr> {
        self.places.iter().filter(|(name, _)| name == peer).map(|(_, at)| *at).collect()
    }

    fn kept(&self) -> Option<watch::Receiver<Arc<[PeerName]>>> {
        Some(self.kept.subscribe())
    }
}
