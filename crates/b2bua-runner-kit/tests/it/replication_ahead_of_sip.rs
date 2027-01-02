//! A starting worker takes replication connections before its SIP socket is
//! bound: a worker that can receive an INVITE never refuses a peer's connect,
//! which reads a refusal as its process gone. Real sockets on the loopback.

use std::net::{SocketAddr, TcpListener, UdpSocket};

use b2bua_runner_kit::RunnerEnv;

/// A replicating worker behind a front proxy, taking SIP at `sip`, serving its
/// replication at `repl`.
fn replicating(sip: SocketAddr, repl: SocketAddr) -> RunnerEnv {
    let env = RunnerEnv::from_lookup(move |name| match name {
        "B2BUA_LISTEN" | "B2BUA_ADVERTISE" => Some(sip.to_string()),
        "B2BUA_MODE" => Some("proxied".to_string()),
        "B2BUA_OUTBOUND_PROXY" | "B2BUA_CONTACT_ADDRESS" => Some("192.0.2.1:5060".to_string()),
        "B2BUA_METRICS" => Some("127.0.0.1:0".to_string()),
        "B2BUA_REPL" => Some("on".to_string()),
        "B2BUA_CLUSTER_KEY" => Some("k".repeat(32)),
        "B2BUA_PEERS" => Some("w0@127.0.0.1,w1@127.0.0.2".to_string()),
        "B2BUA_REPL_LISTEN" => Some(repl.to_string()),
        _ => None,
    });
    env.unwrap_or_else(|refusal| panic!("{refusal}"))
}

/// The bound worker composes its dependencies next, its name lookups among
/// them: a peer that connects meanwhile is taken, and the replication set up
/// afterwards serves at that address.
#[tokio::test]
async fn a_bound_worker_takes_a_peers_connection_before_its_replication_is_set_up() {
    let sip = UdpSocket::bind("127.0.0.95:0").expect("a port").local_addr().expect("bound");
    let repl = TcpListener::bind("127.0.0.95:0").expect("a port").local_addr().expect("bound");
    let base = replicating(sip, repl).bind("replication-first").await.expect("bound");

    let peer = tokio::net::TcpStream::connect(repl).await;
    assert!(peer.is_ok(), "the peer's connect to a worker whose SIP socket is bound: {peer:?}");

    let setup = base.replication_setup_from_env().await.expect("set up").expect("replicating");
    assert_eq!(setup.listener.local_addr(), repl);
}

/// Neither address can be bound: the boot is refused for the replication one,
/// bound first.
#[tokio::test]
async fn the_replication_listener_is_bound_before_the_sip_socket() {
    let sip = UdpSocket::bind("127.0.0.96:0").expect("a port");
    let repl = TcpListener::bind("127.0.0.96:0").expect("a port");
    let (sip_at, repl_at) = (sip.local_addr().expect("bound"), repl.local_addr().expect("bound"));
    let refused = replicating(sip_at, repl_at).bind("replication-first").await;
    let refusal = refused.err().expect("an address in use refuses the boot");
    assert!(refusal.contains("B2BUA_REPL_LISTEN"), "the refusal names it: {refusal}");
}
