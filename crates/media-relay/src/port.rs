//! The task of one port: it receives a datagram, has the port's owner decide
//! it, and sends it, then receives the next. It alone sends what its port
//! received, so a stream leaves in its order. What it does not keep up with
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

/// A datagram to send, which the port at `place` received.
pub(crate) struct Departure {
    pub(crate) place: Place,
    pub(crate) packet: UdpPacket,
    pub(crate) from: Arc<dyn UdpEndpoint>,
    pub(crate) to: SocketAddr,
}

/// The session of a port read is no longer held.
pub(crate) struct Stale;

/// Send `departure` at once or not at all ([`send_to`](UdpEndpoint::send_to)),
/// for `owner`, who is told of a refusal and of a panic.
async fn send(owner: OwnerKey, departure: Departure) {
    let Departure { place, packet, from, to } = departure;
    match contained_task(async { from.send_to(&packet.raw, to).await }).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) => {
            owner.with(|owner| owner.unsent());
        }
        Err(Panicked) => {
            owner.with(|owner| owner.failed(place));
        }
    }
}

/// Serve `port` until `stop` resolves, told or dropped, or its session is
/// over. The datagram being sent then is sent first. An endpoint that panics
/// or receives no more ends the port's session.
pub(crate) async fn serve(port: Served, stop: oneshot::Receiver<()>) {
    if contained_task(read_on(&port, stop)).await != Ok(Over::Asked) {
        port.owner.with(|owner| owner.failed(port.place));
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
    /// Decided by the owner out of the port's turn.
    Leaving(Departure),
    Datagram(UdpPacket),
    Over(Over),
}

async fn read_on(port: &Served, mut stop: oneshot::Receiver<()>) -> Over {
    let mut in_a_row = 0;
    loop {
        let departure = match next(port, &mut stop, &mut in_a_row).await {
            Next::Leaving(departure) => Some(departure),
            Next::Datagram(packet) => match decided(port, packet).await {
                Ok(departure) => departure,
                Err(Stale) => return Over::Asked,
            },
            Next::Over(over) => return over,
        };
        if let Some(departure) = departure {
            send(port.owner, departure).await;
        }
        if in_a_row >= TURN_MAX {
            in_a_row = 0;
            tokio::task::yield_now().await;
        }
    }
}

/// What the owner decides of `packet`, just received. While a command is
/// unanswered the owner holds it undecided and the command goes first: a
/// statement or a notice due takes it with what waits behind it.
async fn decided(port: &Served, packet: UdpPacket) -> Result<Option<Departure>, Stale> {
    let Served { owner, place, .. } = *port;
    let read = Read::now(port.endpoint.as_ref(), packet);
    let decided = if port.unanswered.any() {
        owner.with(|owner| owner.hold(place, read));
        tokio::task::yield_now().await;
        owner.with(|owner| owner.held(place))
    } else {
        owner.with(|owner| owner.datagram(place, read))
    };
    decided.unwrap_or(Err(Stale))
}

/// `stop`, which a port that never runs dry does not put off, then what the
/// owner has for the port to send, then the next datagram of its endpoint.
/// `in_a_row` counts those had without a wait.
async fn next(port: &Served, stop: &mut oneshot::Receiver<()>, in_a_row: &mut usize) -> Next {
    let mut received = pin!(port.endpoint.recv());
    let mut stop = pin!(stop);
    poll_fn(|cx| {
        if stop.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Next::Over(Over::Asked));
        }
        let leaving = port.owner.with(|owner| owner.leaving(port.place, cx.waker()));
        if let Some(departure) = leaving.flatten() {
            *in_a_row = in_a_row.saturating_add(1);
            return Poll::Ready(Next::Leaving(departure));
        }
        match received.as_mut().poll(cx) {
            Poll::Ready(Some(packet)) => {
                *in_a_row = in_a_row.saturating_add(1);
                Poll::Ready(Next::Datagram(packet))
            }
            Poll::Ready(None) => Poll::Ready(Next::Over(Over::Deaf)),
            Poll::Pending => {
                *in_a_row = 0;
                Poll::Pending
            }
        }
    })
    .await
}
