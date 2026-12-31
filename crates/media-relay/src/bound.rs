//! A bound relay port: its endpoint, and the task that hands each datagram it
//! receives to the owner of the port's session, a few at a time.

use std::net::SocketAddr;
use std::sync::Arc;

use media_relay_core::Place;
use sip_net::{BindError, BindUdpOpts, SignalingNetwork, UdpEndpoint, UdpPacket};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::contained::contained_task;
use crate::room;

/// The datagrams of one port an owner's queue holds at once. The owner takes
/// its queue in order, so a port that floods waits for its turn behind each
/// other port's, and each other port behind this many of its datagrams.
pub(crate) const PORT_TURNS: usize = 2;

/// What the reader of the port at `place`, of the bind numbered `bind`,
/// hands to the owner of its session.
pub(crate) struct Arrival {
    pub(crate) place: Place,
    pub(crate) bind: u64,
    /// `None`: the endpoint panicked or ended, and the port reads nothing
    /// more.
    pub(crate) datagram: Option<Datagram>,
}

/// A datagram that reached its port at `arrived_at`, however long it waited
/// there. Its port reads another in its place once `turn` is dropped.
pub(crate) struct Datagram {
    pub(crate) arrived_at: Instant,
    pub(crate) packet: UdpPacket,
    pub(crate) turn: OwnedSemaphorePermit,
}

/// A port held bound. Dropping it stops its reader; the port is unbound once
/// the reader and every sender on its endpoint are gone.
pub(crate) struct BoundPort {
    endpoint: Arc<dyn UdpEndpoint>,
    reader: Option<JoinHandle<()>>,
}

/// The datagrams an unbound port received and handed to no one. Those its
/// socket still held, which its endpoint never took, are in neither count.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Lost {
    /// Those that waited in its room at the unbind.
    pub(crate) unread: u64,
    /// Those that found no room.
    pub(crate) overflowed: u64,
}

impl BoundPort {
    /// Bind `addr`; what it receives waits in its room until it is
    /// [read](Self::read).
    pub(crate) async fn bind(
        net: &dyn SignalingNetwork,
        addr: SocketAddr,
    ) -> Result<Self, BindError> {
        let opts =
            BindUdpOpts::new(addr, room::DATAGRAMS_MAX).with_pre_ingress(room::bounded_in_bytes());
        let endpoint = Arc::from(net.bind_udp(opts).await?);
        Ok(Self { endpoint, reader: None })
    }

    /// The endpoint its session's owner sends on.
    pub(crate) fn endpoint(&self) -> Arc<dyn UdpEndpoint> {
        self.endpoint.clone()
    }

    /// Start handing what it receives to `arrivals`, as the port at `place`
    /// of the bind numbered `bind`.
    pub(crate) fn read(&mut self, place: Place, bind: u64, arrivals: mpsc::Sender<Arrival>) {
        let endpoint = self.endpoint.clone();
        self.reader = Some(tokio::spawn(stealable::run(async move {
            let _ = contained_task(hand_over(endpoint, place, bind, &arrivals)).await;
            let _ = arrivals.send(Arrival { place, bind, datagram: None }).await;
        })));
    }

    /// The datagrams that found no room at the port, its socket's included.
    pub(crate) fn overflowed(&self) -> u64 {
        let counters = self.endpoint.counters();
        counters
            .tail_dropped
            .saturating_add(counters.pre_ingress_dropped)
            .saturating_add(counters.kernel_rx_dropped)
    }

    /// Stop reading, stop receiving, then count and unbind: when this returns
    /// the address is free on the network, once no owner holds the endpoint.
    pub(crate) async fn unbind(mut self) -> Lost {
        if let Some(mut reader) = self.reader.take() {
            reader.abort();
            let _ = (&mut reader).await;
        }
        self.endpoint.close().await;
        let unread = u64::try_from(self.endpoint.queue_depth()).unwrap_or(u64::MAX);
        Lost { unread, overflowed: self.overflowed() }
    }
}

impl Drop for BoundPort {
    fn drop(&mut self) {
        if let Some(reader) = &self.reader {
            reader.abort();
        }
    }
}

/// Read `endpoint` into `arrivals`, [`PORT_TURNS`] datagrams there at once.
/// The turn and the place in the queue are had before the datagram is read,
/// so an abort leaves each datagram in the port's room or in the queue. It
/// ends when the endpoint receives no more, or the owner is gone. The
/// endpoint dates an arrival to the millisecond.
async fn hand_over(
    endpoint: Arc<dyn UdpEndpoint>,
    place: Place,
    bind: u64,
    arrivals: &mpsc::Sender<Arrival>,
) {
    #[expect(clippy::disallowed_methods, reason = "PORT_TURNS is below MAX_PERMITS")]
    let turns = Arc::new(Semaphore::new(PORT_TURNS));
    while let Ok(turn) = turns.clone().acquire_owned().await {
        let Ok(room) = arrivals.reserve().await else { return };
        let Some(packet) = endpoint.recv().await else { return };
        let now = Instant::now();
        let arrived_at = now.checked_sub(endpoint.arrival_age(packet.arrival_ms)).unwrap_or(now);
        let datagram = Some(Datagram { arrived_at, packet, turn });
        room.send(Arrival { place, bind, datagram });
    }
}
