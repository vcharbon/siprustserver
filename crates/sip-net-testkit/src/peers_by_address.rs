//! Authentication without TLS, for a test whose subject is what one peer may do
//! to another.

use std::net::SocketAddr;

use async_trait::async_trait;
use sip_net::stream::{
    ByteStream, Ends, Insecure, PeerIdentity, PeerName, Secured, Securing, TlsVersion,
};

/// Knows each peer by its IP address, `box` and its last byte, with nothing
/// said on the connection. Those of the loopback, which share one, go by their port.
#[derive(Debug, Clone, Copy)]
pub struct PeersByAddress;

impl PeersByAddress {
    /// The name of the peer at `at`.
    pub fn name_of(at: SocketAddr) -> String {
        if at.ip().is_loopback() {
            return format!("box{}", at.port());
        }
        let ip = at.ip().to_string();
        format!("box{}", ip.rsplit('.').next().unwrap_or_default())
    }
}

fn named(at: SocketAddr) -> Result<PeerName, Insecure> {
    PeerName::new(&PeersByAddress::name_of(at)).map_err(|_| Insecure::Unnamed)
}

#[async_trait]
impl Securing for PeersByAddress {
    async fn accept(&self, stream: ByteStream, ends: Ends) -> Result<Secured, Insecure> {
        let (name, version) = (named(ends.peer)?, TlsVersion::V1_3);
        let peer = PeerIdentity { name, certificate: None, ends, version };
        Ok(Secured { stream, peer, unfit: Box::pin(std::future::pending()) })
    }

    async fn connect(
        &self,
        stream: ByteStream,
        ends: Ends,
        _to: &PeerName,
    ) -> Result<Secured, Insecure> {
        self.accept(stream, ends).await
    }

    fn expected(&self, address: SocketAddr) -> Vec<PeerName> {
        Vec::from_iter(named(address))
    }
}
