//! The task of one port: it receives a datagram, has the port's owner decide
//! it, and sends it, then receives the next. What it does not keep up with
//! stays at the port, unread.

use std::future::{poll_fn, Future};
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;

use media_relay_core::Place;
use sip_net::{UdpEndpoint, UdpPacket};
use tokio::sync::oneshot;
use tokio::time::Instant;

use crate::contained::{contained_task, Panicked};
use crate::handle::Unanswered;
use crate::hosting::OwnerKey;

/// The datagrams a port takes in a row before its owner's other ports, each
/// of them ready, have theirs.
const TURN_MAX: usize = 16;

/// A port to serve.
pub(crate) struct Served {
    pub(crate) owner: OwnerKey,
    pub(crate) place: Place,
    /// The number of its bind, unique over the relay's life.
    pub(crate) bind: u64,
    pub(crate) endpoint: Arc<dyn UdpEndpoint>,
    pub(crate) unanswered: Unanswered,
}

/// A datagram read at a port.
pub(crate) struct Read {
    pub(crate) packet: UdpPacket,
    pub(crate) arrived_at: Instant,
    /// Whether the endpoint says when it arrived. A socket does not, and
    /// `arrived_at` is then the instant it was read.
    pub(crate) dated: bool,
}

impl Read {
    /// `packet`, read at `endpoint` now.
    pub(crate) fn now(endpoint: &dyn UdpEndpoint, packet: UdpPacket) -> Self {
        let dated = packet.arrival_ms != 0;
        let now = Instant::now();
        let age = endpoint.arrival_age(packet.arrival_ms);
        let arrived_at = now.checked_sub(age).unwrap_or(now);
        Self { packet, arrived_at, dated }
    }
}

/// A datagram to send, which the port at `place`, of the bind numbered
/// `bind`, received.
pub(crate) struct Departure {
    pub(crate) place: Place,
    pub(crate) bind: u64,
    pub(crate) packet: UdpPacket,
    pub(crate) from: Arc<dyn UdpEndpoint>,
    pub(crate) to: SocketAddr,
}

/// What an owner decided of a datagram read.
pub(crate) enum Decided {
    Sent(Departure),
    Dropped,
    /// The port's bind is no longer its session's.
    Stale,
}

/// Send `departure` at once or not at all ([`send_to`](UdpEndpoint::send_to)),
/// for `owner`, who is told of a refusal and of a panic.
pub(crate) async fn send(owner: OwnerKey, departure: Departure) {
    let Departure { place, bind, packet, from, to } = departure;
    match contained_task(async { from.send_to(&packet.raw, to).await }).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) => {
            owner.with(|owner| owner.unsent());
        }
        Err(Panicked) => {
            owner.with(|owner| owner.failed(place, bind));
        }
    }
}

/// Serve `port` until `stop` resolves, told or dropped, or its session is
/// over. The datagram being sent then is sent first. An endpoint that panics
/// or receives no more ends the port's session.
pub(crate) async fn serve(port: Served, stop: oneshot::Receiver<()>) {
    if contained_task(read_on(&port, stop)).await != Ok(Over::Asked) {
        port.owner.with(|owner| owner.failed(port.place, port.bind));
    }
}

/// How the serving of a port ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Over {
    Asked,
    /// The endpoint receives no more.
    Deaf,
}

enum Next {
    Datagram(UdpPacket),
    Over(Over),
}

async fn read_on(port: &Served, mut stop: oneshot::Receiver<()>) -> Over {
    let mut in_a_row = 0;
    loop {
        let packet = match next(port.endpoint.as_ref(), &mut stop, &mut in_a_row).await {
            Next::Datagram(packet) => packet,
            Next::Over(over) => return over,
        };
        let read = Read::now(port.endpoint.as_ref(), packet);
        if port.unanswered.any() {
            tokio::task::yield_now().await;
        }
        match port.owner.with(|owner| owner.datagram(port.place, port.bind, read)) {
            Some(Decided::Sent(departure)) => send(port.owner, departure).await,
            Some(Decided::Dropped) => {}
            Some(Decided::Stale) | None => return Over::Asked,
        }
        if in_a_row >= TURN_MAX {
            in_a_row = 0;
            tokio::task::yield_now().await;
        }
    }
}

/// The next datagram of `endpoint`, or `stop`. `in_a_row` counts the
/// datagrams had without a wait.
async fn next(
    endpoint: &dyn UdpEndpoint,
    stop: &mut oneshot::Receiver<()>,
    in_a_row: &mut usize,
) -> Next {
    let mut received = pin!(endpoint.recv());
    let mut stop = pin!(stop);
    poll_fn(|cx| match received.as_mut().poll(cx) {
        Poll::Ready(Some(packet)) => {
            *in_a_row = in_a_row.saturating_add(1);
            Poll::Ready(Next::Datagram(packet))
        }
        Poll::Ready(None) => Poll::Ready(Next::Over(Over::Deaf)),
        Poll::Pending => {
            *in_a_row = 0;
            stop.as_mut().poll(cx).map(|_| Next::Over(Over::Asked))
        }
    })
    .await
}
