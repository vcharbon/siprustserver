//! The receive pump beside one slow poll of its runtime, on real threads and a
//! real socket: it goes on reading on the free thread.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use shared_loop::testkit::on_one_of_two_threads;
use sip_net::{BindUdpOpts, PreIngressAction, RealSignalingNetwork, SignalingNetwork};

/// More datagrams than one budget reads, and fewer than a default receive
/// buffer holds.
const SENT: usize = 200;

/// A slow poll begins as the pump is out of its budget, datagrams waiting in
/// the socket.
#[test]
fn the_receive_pump_goes_on_while_its_thread_is_held() {
    let went_on = on_one_of_two_threads(|busy| async move {
        let (tell, told) = tokio::sync::oneshot::channel();
        let (tell, read) = (Mutex::new(Some(tell)), Arc::new(AtomicUsize::new(0)));
        let mut opts = BindUdpOpts::new("127.0.0.1:0".parse().unwrap(), 2 * SENT);
        opts.pre_ingress = Some(Arc::new(move |_, _, _| {
            if let Some(tell) = tell.lock().unwrap().take() {
                let read = read.clone();
                let _ = tell.send(busy.slow_poll(move || read.load(Ordering::SeqCst) == SENT));
            }
            read.fetch_add(1, Ordering::SeqCst);
            PreIngressAction::Accept
        }));
        let node = RealSignalingNetwork::new().bind_udp(opts).await.unwrap();
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        for _ in 0..SENT {
            peer.send_to(b"a datagram", node.local_addr()).unwrap();
        }
        told.await.unwrap().await.unwrap()
    });
    assert!(went_on, "the pump waited out the slow poll");
}
