//! A worker that stops on purpose asks its proxies for no more: it has all they wrote
//! before, writes on until it ends, and what they are given meanwhile goes to the other
//! owner of the call; never two of them.

use std::sync::Arc;
use std::time::Duration;

use sip_clock::testkit::advance_settled;
use sip_clock::Clock;
use sip_message::Transport;
use sip_net::link::{
    LinkLimits, Outside, ProxyLinks, ProxyLinksOpts, WorkerLinks, WorkerLinksOpts,
};
use sip_net::stream::ByteStreams;
use sip_net::Origin;
use sip_net_testkit::{Cutting, SimulatedStreams};
use tokio::sync::watch;

use crate::link::{
    asks, at, over, proxy_to, received, worker_at, OTHER_PROXY, PROXY, TRANSIT, WORKER,
};
use crate::link_lost::{lengths, sends, two_owners};

const MS: Duration = Duration::from_millis(1);

fn long(lengths: &[usize]) -> Vec<usize> {
    lengths.iter().map(|len| asks(*len).len()).collect()
}

/// Whatever the instant the worker asks at, among the messages of both ways: it has those
/// written before, the other owner those after, and the proxy all the worker wrote.
#[tokio::test(start_paused = true)]
async fn each_message_goes_to_one_owner_and_the_worker_writes_until_it_ends() {
    let mut held = 0;
    for asks_at in 0..12 {
        let streams = SimulatedStreams::new(TRANSIT);
        streams.cut(Cutting::Seeded(asks_at));
        let (proxy, its, other) = two_owners(&streams).await;
        let mut leaving = None;
        for step in 0..12 {
            if step == asks_at {
                let asked = its.links.endpoints().remove(0);
                leaving = Some(tokio::spawn(async move { asked.leave().await }));
            }
            sends(&proxy, 100 + usize::try_from(step).unwrap()).await;
            its.tcp.send_to(&asks(500), at(9)).await.expect("the worker writes on");
            advance_settled(MS).await;
        }
        advance_settled(20 * MS).await;
        assert!(leaving.is_some_and(|leaving| leaving.is_finished()), "asked at {asks_at}");
        let mut had = lengths(&*its.tcp);
        its.tcp.send_to(&asks(600), at(9)).await.expect("and once it has everything");
        advance_settled(20 * MS).await;
        assert!(lengths(&*other.tcp).is_empty(), "its owner has not ended");
        assert_eq!(proxy.links.counters().left, 1);
        drop(its);
        advance_settled(20 * MS).await;
        let moved = lengths(&*other.tcp);
        assert_eq!(proxy.links.counters().to_the_other, moved.len() as u64);
        held += moved.len();
        had.extend(moved);
        assert_eq!(had, long(&(100..112).collect::<Vec<_>>()), "asked at {asks_at}");
        let written = [vec![500; 12], vec![600]].concat();
        assert_eq!(lengths(&*proxy.tcp), long(&written), "asked at {asks_at}");
    }
    assert!(held > 12, "messages met the exit: {held}");
}

/// The worker dies between its request and its end: what its machine never had goes to the
/// other owner with what waited, in order, and no link is opened to it again.
#[tokio::test(start_paused = true)]
async fn a_worker_that_dies_as_it_leaves_is_a_lost_one() {
    let streams = SimulatedStreams::new(TRANSIT);
    let (proxy, its, other) = two_owners(&streams).await;
    let asked = its.links.endpoints().remove(0);
    let leaving = tokio::spawn(async move { asked.leave().await });
    advance_settled(20 * MS).await;
    assert!(leaving.is_finished());
    sends(&proxy, 7).await;
    sends(&proxy, 8).await;
    assert_eq!(streams.reset(at(PROXY), at(WORKER)), 1);
    advance_settled(20 * MS).await;
    assert_eq!(lengths(&*other.tcp), long(&[7, 8]));
    assert!(!proxy.links.serves(at(WORKER)));
}

/// A worker that asked and does not end holds its messages no longer than `left_within`.
#[tokio::test(start_paused = true)]
async fn a_worker_that_does_not_end_loses_its_messages_in_time() {
    let streams = SimulatedStreams::new(TRANSIT);
    let (proxy, its, other) = two_owners(&streams).await;
    its.tcp.leave().await;
    sends(&proxy, 7).await;
    advance_settled(LinkLimits::DEFAULT.left_within - 100 * MS).await;
    assert!(lengths(&*other.tcp).is_empty());
    advance_settled(200 * MS).await;
    assert_eq!(lengths(&*other.tcp), long(&[7]));
}

/// What no other owner may take comes back once, as from a lost worker.
#[tokio::test(start_paused = true)]
async fn what_waited_for_a_worker_that_left_and_has_no_other_owner_comes_back() {
    let streams = SimulatedStreams::new(TRANSIT);
    let (proxy, its, other) = two_owners(&streams).await;
    its.tcp.leave().await;
    proxy.tcp.pass_on(&asks(7), at(WORKER), Origin::Nobody, None).await.expect("waits");
    drop(its);
    let back = received(&*proxy.tcp).await;
    assert_eq!((&back.raw[..], back.unreached), (&asks(7)[..], true));
    advance_settled(20 * MS).await;
    assert!(lengths(&*proxy.tcp).is_empty() && lengths(&*other.tcp).is_empty());
}

/// Every proxy is asked, one of another outside address than the worker's first too, whose
/// core never sees the request; a proxy that comes later finds nobody.
#[tokio::test(start_paused = true)]
async fn every_proxy_is_asked_and_none_is_taken_after() {
    let streams = SimulatedStreams::new(TRANSIT);
    let its = worker_at(&streams, WORKER, LinkLimits::DEFAULT).await;
    let (_workers, told) = watch::channel(Arc::from([at(WORKER)]));
    let secured = Outside { transport: Transport::Tls, ..over(Transport::Tls) };
    let opts = ProxyLinksOpts {
        local: at(PROXY),
        outsides: vec![secured],
        workers: told,
        limits: LinkLimits::DEFAULT,
        clock: Clock::test_at(0),
    };
    let links = ProxyLinks::open(Arc::new(streams.clone()), opts);
    let tls = links.endpoints().remove(0);
    advance_settled(20 * MS).await;
    let leaving = tokio::spawn({
        let asked = its.links.endpoints().remove(0);
        async move { asked.leave().await }
    });
    let late = proxy_to(&streams, OTHER_PROXY, &[WORKER], LinkLimits::DEFAULT);
    advance_settled(Duration::from_secs(1)).await;
    assert!(leaving.is_finished());
    let counted = links.counters();
    assert_eq!((counted.left, counted.unserved, counted.misread), (1, 0, 0));
    assert_eq!(its.links.counters().misread, 0);
    assert!(lengths(&*tls).is_empty() && lengths(&*its.tls).is_empty());
    assert!(!late.links.serves(at(WORKER)));
}

/// Over sockets of the kernel, whose count of what is unacknowledged includes the end of a
/// half: nothing the worker read is given to the other owner.
#[tokio::test]
async fn over_sockets_nothing_goes_twice() {
    let limits = LinkLimits::DEFAULT;
    let streams: Arc<dyn ByteStreams> = Arc::new(limits.sockets());
    let mut workers = Vec::new();
    for _ in 0..2 {
        let opts = WorkerLinksOpts {
            local: "127.0.0.1:0".parse().unwrap(),
            outsides: vec![over(Transport::Tcp)],
            may_be_proxy: Arc::new(|_| true),
            limits,
            clock: Clock::system(),
            doors: Vec::new(),
        };
        let links = WorkerLinks::listen(streams.clone(), opts).await.expect("listens");
        let endpoint = links.endpoints().remove(0);
        workers.push((links, endpoint));
    }
    let [(its_links, its), (_links, other)] = workers.try_into().ok().expect("two");
    let at = [its.local_addr(), other.local_addr()];
    let (_workers, told) = watch::channel(Arc::from(at));
    let opts = ProxyLinksOpts {
        local: "127.0.0.1:5060".parse().unwrap(),
        outsides: vec![over(Transport::Tcp)],
        workers: told,
        limits,
        clock: Clock::system(),
    };
    let links = ProxyLinks::open(streams, opts);
    let proxy = links.endpoints().remove(0);
    while !at.iter().all(|worker| links.serves(*worker)) {
        tokio::time::sleep(MS).await;
    }
    let gives = |len: usize| {
        let proxy = &proxy;
        async move { proxy.pass_on(&asks(len), at[0], Origin::Nobody, Some(at[1])).await }
    };
    for len in 1..=50 {
        gives(len).await.expect("sends");
    }
    its.leave().await;
    for len in 51..=60 {
        gives(len).await.expect("waits");
    }
    its.send_to(&asks(500), at[1]).await.expect("writes on");
    assert_eq!(received(&*proxy).await.raw[..], asks(500));
    assert_eq!(lengths(&*its), long(&(1..=50).collect::<Vec<_>>()));
    drop((its, its_links));
    for len in 51..=60 {
        assert_eq!(received(&*other).await.raw[..], asks(len));
    }
    tokio::time::sleep(50 * MS).await;
    assert!(lengths(&*other).is_empty());
    assert_eq!(links.counters().to_the_other, 10);
}
