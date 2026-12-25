//! How long a peer that says little holds a place among the connections being secured.

use std::time::Duration;

use rustls::client::ClientConnection;
use rustls::pki_types::ServerName;
use sip_net::stream::{ByteStream, Ends, Insecure, Secured, Securing};
use sip_tls::Tls;
use std::sync::Arc;
use tokio::io::{duplex, AsyncWriteExt, DuplexStream};
use tokio::time::{sleep, timeout, Instant};

use crate::setup::*;

/// The first message of a client that shows a certificate.
fn hello(world: &World) -> Vec<u8> {
    let config = Arc::new(client(&world.a_box()));
    let server = ServerName::try_from(HERE).expect("a server name");
    let mut client = ClientConnection::new(config, server).expect("a client");
    let mut hello = Vec::new();
    client.write_tls(&mut hello).expect("writes");
    hello
}

/// Given up by the listener after its own time for the whole, as an endpoint does.
const WHOLE: Duration = Duration::from_secs(5);

async fn met_by(tls: &Tls) -> (DuplexStream, impl std::future::Future<Output = Met> + '_) {
    let (near, far) = duplex(64 * 1024);
    let near: ByteStream = Box::new(near);
    let ends = Ends { local: at(1), peer: at(7) };
    (far, async move { timeout(WHOLE, tls.accept(near, ends)).await.ok() })
}

type Met = Option<Result<Secured, Insecure>>;

#[tokio::test(start_paused = true)]
async fn a_peer_that_says_nothing_is_given_up_before_the_others() {
    let world = World::new();
    let tls = world.tls();
    let (_silent, met) = met_by(&tls).await;
    let from = Instant::now();
    assert_eq!(met.await.expect("given up").err(), Some(Insecure::Slow));
    assert_eq!(from.elapsed().as_secs(), 2);
}

/// The time is for the whole message: a byte now and then buys no more of it.
#[tokio::test(start_paused = true)]
async fn a_first_message_that_drips_is_given_up_as_none() {
    let world = World::new();
    let tls = world.tls();
    let (mut dripping, met) = met_by(&tls).await;
    let hello = hello(&world);
    assert!(hello.len() > 100);
    let drips = async {
        for byte in hello {
            sleep(Duration::from_millis(100)).await;
            if dripping.write_all(&[byte]).await.is_err() {
                break;
            }
        }
    };
    let from = Instant::now();
    let (met, ()) = tokio::join!(met, drips);
    assert_eq!(met.expect("given up").err(), Some(Insecure::Slow));
    assert!(from.elapsed() < Duration::from_millis(2_300), "{:?}", from.elapsed());
}

/// Past its first message, a peer has the time the listener gives for the whole.
#[tokio::test(start_paused = true)]
async fn a_slow_peer_has_its_time_once_it_said_who_it_wants() {
    let world = World::new();
    let tls = world.tls();
    let (mut stalled, met) = met_by(&tls).await;
    stalled.write_all(&hello(&world)).await.expect("writes");
    let from = Instant::now();
    assert!(met.await.is_none(), "the listener's own time ends it");
    assert_eq!(from.elapsed(), WHOLE);
}
