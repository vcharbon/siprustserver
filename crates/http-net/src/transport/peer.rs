//! The remote address of the connection a served request arrived on, visible
//! to the service for the duration of its answer.
//!
//! Set by a transport around each request it hands a service: the real
//! transport always, the simulated fabric when its requests come from a
//! stated source.

use std::future::Future;
use std::net::SocketAddr;

tokio::task_local! {
    static PEER: SocketAddr;
}

/// Run `answer` with `peer` as the current request's remote address; a
/// transport calls it around each answer.
pub async fn scope<F: Future>(peer: SocketAddr, answer: F) -> F::Output {
    PEER.scope(peer, answer).await
}

/// The remote address of the request being answered, when the transport knows it.
pub fn current() -> Option<SocketAddr> {
    PEER.try_with(|peer| *peer).ok()
}
