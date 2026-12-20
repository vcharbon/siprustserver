use super::*;

use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};

use super::chain::Chain;
use crate::SimulatedSignalingNetwork;

const FAR: &str = "198.51.100.1:5000";

async fn bound(net: &SimulatedSignalingNetwork, at: &str) -> Box<dyn UdpEndpoint> {
    net.bind_udp(BindUdpOpts::new(at.parse().unwrap(), 1024)).await.unwrap()
}

/// How many copies of each of `datagrams` datagrams leave `hops`.
fn crossed(hops: &[Hop], datagrams: usize) -> Vec<usize> {
    let chain = Chain::new(hops, 7);
    (0..datagrams).map(|_| chain.cross().len()).collect()
}

#[test]
fn a_loss_takes_its_share_in_runs_of_its_burst() {
    for burst in [1, 4] {
        let copies = crossed(&[Hop::Loss { percent: 20, burst }], 20_000);
        let lost = copies.iter().filter(|copies| **copies == 0).count();
        assert!((3_500..4_500).contains(&lost), "20 % of 20000 in runs of {burst}: {lost}");
        let runs = copies.windows(2).filter(|w| w[0] != 0 && w[1] == 0).count();
        let mean = lost / runs;
        assert!((usize::from(burst)..=usize::from(burst) + 1).contains(&mean), "{mean}");
    }
    assert_eq!(crossed(&[Hop::Loss { percent: 100, burst: 3 }], 9), [0; 9]);
    assert_eq!(crossed(&[Hop::Loss { percent: 0, burst: 3 }], 9), [1; 9]);
}

#[test]
fn hops_apply_in_order_and_the_same_seed_draws_the_same() {
    let twice_then_lost = [Hop::Duplicate { percent: 100 }, Hop::Loss { percent: 50, burst: 1 }];
    let copies = crossed(&twice_then_lost, 1000);
    assert!(copies.contains(&1), "each copy is lost on its own");
    assert_eq!(copies, crossed(&twice_then_lost, 1000));
    let lost_then_twice = [Hop::Loss { percent: 50, burst: 1 }, Hop::Duplicate { percent: 100 }];
    assert!(!crossed(&lost_then_twice, 1000).contains(&1), "what is lost is not repeated");
}

#[test]
fn a_delay_holds_within_its_jitter() {
    let (by, jitter) = (Duration::from_millis(30), Duration::from_millis(40));
    let chain = Chain::new(&[Hop::Delay { by, jitter }], 7);
    let took: Vec<Duration> = (0..1000).flat_map(|_| chain.cross()).collect();
    assert!(took.iter().all(|took| *took >= by && *took <= by + jitter));
    assert!(took.iter().min() < Some(&(by + jitter / 8)));
    assert!(took.iter().max() > Some(&(by + jitter * 7 / 8)));
}

#[tokio::test(start_paused = true)]
async fn a_cut_loses_what_is_sent_until_it_is_over() {
    let net = SimulatedSignalingNetwork::new(0);
    let far = bound(&net, FAR).await;
    let path = Path::new(Vec::new(), false);
    let near = PathEndpoint::new(&path, bound(&net, "192.0.2.1:4000").await, Vec::new(), 1);
    path.cut(Duration::from_millis(100));
    near.send_to(b"lost", far.local_addr()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    near.send_to(b"kept", far.local_addr()).await.unwrap();
    assert_eq!(&far.recv().await.unwrap().raw[..], b"kept");
}

/// A filtering translator lets in only the address something left to, and
/// after a rebind the party sends from its next public port and hears on
/// that one alone, a read already waiting included.
#[tokio::test(start_paused = true)]
async fn a_translator_filters_and_rebinds() {
    let net = SimulatedSignalingNetwork::new(0);
    let far = bound(&net, FAR).await;
    let other = bound(&net, "198.51.100.2:5000").await;
    let path = Path::new(Vec::new(), true);
    let first = bound(&net, "192.0.2.1:4000").await;
    let then = vec![bound(&net, "192.0.2.1:4002").await];
    let (old, new) = (first.local_addr(), then[0].local_addr());
    let near = PathEndpoint::new(&path, first, then, 1);

    far.send_to(b"early", old).await.unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(near.try_recv().is_none(), "nothing left to its source yet");
    near.send_to(b"a", far.local_addr()).await.unwrap();
    assert_eq!(far.recv().await.unwrap().src, old);
    other.send_to(b"stray", old).await.unwrap();

    let waiting = async {
        let heard = near.recv().await.unwrap();
        (heard.raw.to_vec(), heard.src)
    };
    let sending = async {
        tokio::time::sleep(Duration::from_millis(10)).await;
        path.rebind();
        near.send_to(b"b", far.local_addr()).await.unwrap();
        assert_eq!(far.recv().await.unwrap().src, new);
        far.send_to(b"to the old port", old).await.unwrap();
        far.send_to(b"to the new port", new).await.unwrap();
    };
    let ((raw, src), ()) = tokio::join!(waiting, sending);
    assert_eq!((raw.as_slice(), src), (&b"to the new port"[..], far.local_addr()));
    assert_eq!(near.local_addr(), new);
}
