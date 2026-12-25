//! Authentication without TLS, for a test whose subject is what one peer may do
//! to another.

use std::net::SocketAddr;

use async_trait::async_trait;
use sip_net::stream::{
    ByteStream, Ends, Insecure, PeerIdentity, PeerName, Secured, Securing, TlsVersion,
};

/// Knows each peer by its IP address, `box` and its last byte, with nothing
/// said on the connection.
#[derive(Debug, Clone, Copy)]
pub struct PeersByAddress;

fn named(at: SocketAddr) -> Result<PeerName, Insecure> {
    let ip = at.ip().to_string();
    let last = ip.rsplit('.').next().unwrap_or_default();
    PeerName::new(&format!("box{last}")).map_err(|_| Insecure::Unnamed)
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
