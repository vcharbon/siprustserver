//! The host's own UDP sockets, as the relay reads them: who awaits a datagram
//! receives it from the socket itself. Nothing reads ahead and no queue stands
//! between, so what a busy relay has not read waits in the kernel, in the
//! socket's receive buffer, and what finds that full is dropped there and
//! counted ([`UdpEndpointCounters::kernel_rx_dropped`]).

use std::cell::RefCell;
use std::future::{poll_fn, ready, Future};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{ready, Context, Poll};
use std::time::Duration;

use sip_net::real::build_bound_socket;
use sip_net::socket_stats::{rx_dropped, socket_buffers};
use sip_net::{
    BindError, BindErrorReason, BindUdpOpts, SendError, SendErrorKind, SignalingNetwork,
    SocketBuffers, UdpEndpoint, UdpEndpointCounters, UdpPacket, UndeliveredPacket,
    MAX_UDP6_PAYLOAD,
};
use tokio::io::unix::AsyncFd;
use tokio::io::Interest;

/// A future as the network's traits answer it.
type Boxed<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The wait after a receive error, so a lasting one (memory exhausted) does
/// not spin the port's task.
const RECV_PAUSE: Duration = Duration::from_millis(10);

thread_local! {
    /// What a thread receives into: longer than any datagram, or Linux would
    /// cut one short.
    static RECEIVED: RefCell<Vec<u8>> = RefCell::new(vec![0; MAX_UDP6_PAYLOAD + 1]);
}

/// The network of a relay on real UDP. Each bind is one socket, registered
/// with the runtime it is bound on. A socket has no queue of ours, so a bind's
/// `queue_max` and pre-ingress hook bound nothing here: its receive buffer
/// does. It says of no datagram when it arrived.
#[derive(Debug, Default, Clone, Copy)]
pub struct MediaSockets;

struct MediaSocket {
    socket: AsyncFd<UdpSocket>,
    local: SocketAddr,
    queue_max: usize,
    recv_errors: AtomicU64,
    send_would_block: AtomicU64,
}

fn bound(opts: &BindUdpOpts) -> io::Result<MediaSocket> {
    let socket: UdpSocket = build_bound_socket(opts)?.into();
    rx_dropped(&socket)?;
    let local = socket.local_addr()?;
    #[expect(deprecated, reason = "its successor is unsafe; a std socket owned here keeps its fd")]
    let socket = AsyncFd::with_interest(socket, Interest::READABLE)?;
    Ok(MediaSocket {
        local,
        socket,
        queue_max: opts.queue_max,
        recv_errors: AtomicU64::new(0),
        send_would_block: AtomicU64::new(0),
    })
}

fn refused(addr: SocketAddr, error: &io::Error) -> BindError {
    let reason = match error.kind() {
        io::ErrorKind::AddrInUse => BindErrorReason::AddrInUse,
        _ => BindErrorReason::OsError,
    };
    BindError { reason, addr, message: error.to_string() }
}

impl SignalingNetwork for MediaSockets {
    fn bind_udp<'a, 'b>(
        &'a self,
        opts: BindUdpOpts,
    ) -> Boxed<'b, Result<Box<dyn UdpEndpoint>, BindError>>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            let socket = bound(&opts).map_err(|error| refused(opts.addr, &error))?;
            Ok(Box::new(socket) as Box<dyn UdpEndpoint>)
        })
    }

    fn drain_undeliverable<'a, 'b>(&'a self) -> Boxed<'b, Vec<UndeliveredPacket>>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(ready(Vec::new()))
    }

    fn transit_delay_ms(&self) -> Option<u64> {
        None
    }

    fn in_flight(&self) -> i64 {
        0
    }

    fn bump_in_flight(&self, _delta: i64) {}

    fn queue_depths(&self) -> Vec<(SocketAddr, usize)> {
        Vec::new()
    }

    fn await_in_flight<'a, 'b>(&'a self, _timeout: Duration) -> Boxed<'b, ()>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(ready(()))
    }
}

/// The datagram `socket` holds, or why there is none.
fn read(socket: &UdpSocket) -> io::Result<UdpPacket> {
    let received = RECEIVED.try_with(|buf| {
        let mut buf = buf.try_borrow_mut().map_err(io::Error::other)?;
        let (len, src) = socket.recv_from(&mut buf)?;
        let datagram = buf.get(..len).unwrap_or_default().to_vec();
        Ok(UdpPacket::unparsed(datagram, src, 0))
    });
    received.map_err(io::Error::other)?
}

enum Received {
    Datagram(UdpPacket),
    Failed,
    /// The socket's runtime is gone.
    Ended,
}

impl MediaSocket {
    fn poll_received(&self, cx: &mut Context<'_>) -> Poll<Received> {
        loop {
            let Ok(mut readable) = ready!(self.socket.poll_read_ready(cx)) else {
                return Poll::Ready(Received::Ended);
            };
            match readable.try_io(|socket| read(socket.get_ref())) {
                Ok(Ok(packet)) => return Poll::Ready(Received::Datagram(packet)),
                Ok(Err(_)) => return Poll::Ready(Received::Failed),
                Err(_no_more) => {}
            }
        }
    }

    async fn received(&self) -> Option<UdpPacket> {
        loop {
            match poll_fn(|cx| self.poll_received(cx)).await {
                Received::Datagram(packet) => return Some(packet),
                Received::Ended => return None,
                Received::Failed => {
                    self.recv_errors.fetch_add(1, Ordering::Relaxed);
                    tokio::time::sleep(RECV_PAUSE).await;
                }
            }
        }
    }

    /// One non-blocking `sendto`, whatever the reactor knows of the socket.
    fn send(&self, buf: &[u8], dst: SocketAddr) -> Result<(), SendError> {
        self.socket.get_ref().send_to(buf, dst).map(drop).map_err(|error| {
            let error = SendError::from(error);
            if error.kind == SendErrorKind::WouldBlock {
                self.send_would_block.fetch_add(1, Ordering::Relaxed);
            }
            error
        })
    }
}

impl UdpEndpoint for MediaSocket {
    fn send_to<'a, 'b, 'c>(
        &'a self,
        buf: &'b [u8],
        dst: SocketAddr,
    ) -> Boxed<'c, Result<(), SendError>>
    where
        'a: 'c,
        'b: 'c,
        Self: 'c,
    {
        Box::pin(ready(self.send(buf, dst)))
    }

    fn recv<'a, 'b>(&'a self) -> Boxed<'b, Option<UdpPacket>>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(self.received())
    }

    fn try_recv(&self) -> Option<UdpPacket> {
        read(self.socket.get_ref()).ok()
    }

    fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// The kernel does not say how many wait.
    fn queue_depth(&self) -> usize {
        0
    }

    fn arrival_age(&self, _arrival_ms: u64) -> Duration {
        Duration::ZERO
    }

    fn queue_max(&self) -> usize {
        self.queue_max
    }

    /// A bind is refused on a socket that does not say its drops.
    fn counters(&self) -> UdpEndpointCounters {
        UdpEndpointCounters {
            kernel_rx_dropped: rx_dropped(self.socket.get_ref()).unwrap_or(0),
            recv_errors: self.recv_errors.load(Ordering::Relaxed),
            send_would_block: self.send_would_block.load(Ordering::Relaxed),
            ..UdpEndpointCounters::default()
        }
    }

    fn socket_buffers(&self) -> Option<SocketBuffers> {
        socket_buffers(self.socket.get_ref()).ok()
    }
}
