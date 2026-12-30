//! What becomes of a message on a link whose worker is lost: its machine has it, or the
//! other owner of the call is given it, or it comes back; never two of them. The same goes
//! for a message on the link of a proxy that is lost, and the other proxy.

use std::time::Duration;

use sip_clock::testkit::advance_settled;
use sip_net::link::LinkLimits;
use sip_net::{Origin, UdpEndpoint};
use sip_net_testkit::{Dial, SimulatedStreams};

use crate::link::{
    asks, at, proxy_to, received, worker_at, Proxy, Worker, OTHER_PROXY, OTHER_WORKER, PROXY,
    TRANSIT, WORKER,
};

/// Long enough for a connection to be given up and none to follow it.
const GIVEN_UP: Duration = Duration::from_secs(2);

/// A proxy linked to the two owners of a call.
pub(crate) async fn two_owners(streams: &SimulatedStreams) -> (Proxy, Worker, Worker) {
    let limits = LinkLimits::DEFAULT;
    streams.unacknowledged_within(limits.unacknowledged);
    let its = worker_at(streams, WORKER, limits).await;
    let other = worker_at(streams, OTHER_WORKER, limits).await;
    let proxy = proxy_to(streams, PROXY, &[WORKER, OTHER_WORKER], limits);
    advance_settled(limits.resumed_within + Duration::from_millis(20)).await;
    assert!(proxy.links.serves(at(WORKER)) && proxy.links.serves(at(OTHER_WORKER)));
    (proxy, its, other)
}

/// Sends `len` bytes to the worker at [`WORKER`], for the other owner once it is lost.
pub(crate) async fn sends(proxy: &Proxy, len: usize) {
    let other = Some(at(OTHER_WORKER));
    proxy.tcp.pass_on(&asks(len), at(WORKER), Origin::Nobody, other).await.expect("sends");
}

pub(crate) fn lengths(endpoint: &dyn UdpEndpoint) -> Vec<usize> {
    let read = std::iter::from_fn(|| endpoint.try_recv());
    read.map(|packet| packet.raw.len()).collect()
}

/// The machine of the worker is gone: what it never acknowledged goes to the other owner,
/// in order and once, and what it had does not.
#[tokio::test(start_paused = true)]
async fn what_the_worker_s_machine_never_had_goes_to_the_other_owner() {
    let streams = SimulatedStreams::new(TRANSIT);
    let (proxy, its, other) = two_owners(&streams).await;
    sends(&proxy, 1).await;
    advance_settled(Duration::from_millis(20)).await;
    assert_eq!(lengths(&*its.tcp), [asks(1).len()]);

    streams.set_dial(at(WORKER), Dial::Unanswered);
    assert_eq!(streams.stall(at(PROXY), at(WORKER)), 1);
    for len in [2, 3, 4] {
        sends(&proxy, len).await;
    }
    advance_settled(GIVEN_UP).await;
    assert_eq!(lengths(&*other.tcp), [2, 3, 4].map(|len| asks(len).len()));
    assert!(lengths(&*its.tcp).is_empty() && lengths(&*proxy.tcp).is_empty());
    assert_eq!(proxy.links.counters().to_the_other, 3);
}

/// A worker that lives and reads nothing, its queue and the kernel's buffers full, is lost
/// as a silent machine is: what found no room there goes to the other owner, once.
#[tokio::test(start_paused = true)]
async fn a_worker_that_stops_reading_is_lost_as_a_silent_machine_is() {
    let streams = SimulatedStreams::new(TRANSIT);
    let limits = LinkLimits { max_queued: 1, ..LinkLimits::DEFAULT };
    streams.unacknowledged_within(limits.unacknowledged);
    let its = worker_at(&streams, WORKER, limits).await;
    let other = worker_at(&streams, OTHER_WORKER, LinkLimits::DEFAULT).await;
    let proxy = proxy_to(&streams, PROXY, &[WORKER, OTHER_WORKER], LinkLimits::DEFAULT);
    advance_settled(limits.resumed_within + Duration::from_millis(20)).await;
    let sent: Vec<usize> = (0..40).map(|nth| 8_000 + nth).collect();
    for len in &sent {
        sends(&proxy, *len).await;
    }
    advance_settled(GIVEN_UP).await;
    let mut had = Vec::new();
    loop {
        let read = lengths(&*its.tcp);
        if read.is_empty() {
            break;
        }
        had.extend(read);
        advance_settled(Duration::from_millis(5)).await;
    }
    let moved = lengths(&*other.tcp);
    assert!(!had.is_empty() && !moved.is_empty(), "{} there, {} moved", had.len(), moved.len());
    had.extend(moved);
    assert_eq!(had, sent.iter().map(|len| asks(*len).len()).collect::<Vec<_>>());
}

/// With no link to the worker, the other owner is given the message at once.
#[tokio::test(start_paused = true)]
async fn a_message_for_a_worker_with_no_link_goes_to_the_other_owner_at_once() {
    let streams = SimulatedStreams::new(TRANSIT);
    let (proxy, its, other) = two_owners(&streams).await;
    drop(its);
    streams.set_dial(at(WORKER), Dial::Refused);
    streams.reset(at(PROXY), at(WORKER));
    advance_settled(GIVEN_UP).await;
    assert!(!proxy.links.serves(at(WORKER)));
    sends(&proxy, 5).await;
    advance_settled(Duration::from_millis(5)).await;
    assert_eq!(lengths(&*other.tcp), [asks(5).len()]);
}

/// Both owners are lost: the message comes back once, after one of them was tried after
/// the other, and goes round no more.
#[tokio::test(start_paused = true)]
async fn a_message_neither_owner_takes_comes_back_once() {
    let streams = SimulatedStreams::new(TRANSIT);
    let (proxy, _its, _other) = two_owners(&streams).await;
    for worker in [WORKER, OTHER_WORKER] {
        streams.set_dial(at(worker), Dial::Unanswered);
        streams.stall(at(PROXY), at(worker));
    }
    sends(&proxy, 6).await;
    advance_settled(GIVEN_UP + GIVEN_UP).await;
    let back = received(&*proxy.tcp).await;
    assert!(back.unreached);
    assert_eq!(back.raw[..], asks(6));
    advance_settled(GIVEN_UP + GIVEN_UP).await;
    assert!(proxy.tcp.try_recv().is_none(), "once");
}

/// A message for one owner alone never reaches another.
#[tokio::test(start_paused = true)]
async fn a_message_with_no_other_owner_comes_back() {
    let streams = SimulatedStreams::new(TRANSIT);
    let (proxy, _its, other) = two_owners(&streams).await;
    streams.set_dial(at(WORKER), Dial::Unanswered);
    streams.stall(at(PROXY), at(WORKER));
    proxy.tcp.pass_on(&asks(7), at(WORKER), Origin::Nobody, None).await.expect("sends");
    advance_settled(GIVEN_UP).await;
    assert!(received(&*proxy.tcp).await.unreached);
    assert!(lengths(&*other.tcp).is_empty());
}

/// The machine of a proxy is gone: what it never acknowledged goes to the other proxy, in
/// order and once, and what it had does not. The messages of a worker are kept as those of
/// a proxy are, on connections it accepted.
#[tokio::test(start_paused = true)]
async fn what_a_proxy_s_machine_never_had_goes_to_the_other_proxy() {
    let streams = SimulatedStreams::new(TRANSIT);
    let limits = LinkLimits::DEFAULT;
    streams.unacknowledged_within(limits.unacknowledged);
    let worker = worker_at(&streams, WORKER, limits).await;
    let other = proxy_to(&streams, OTHER_PROXY, &[WORKER], limits);
    advance_settled(Duration::from_millis(20)).await;
    let its = proxy_to(&streams, PROXY, &[WORKER], limits);
    advance_settled(Duration::from_millis(20)).await;
    worker.tcp.send_to(&asks(1), at(9)).await.expect("sends");
    advance_settled(Duration::from_millis(20)).await;
    assert_eq!(lengths(&*its.tcp), [asks(1).len()], "the most recent");

    assert_eq!(streams.stall(at(PROXY), at(WORKER)), 1);
    for len in [2, 3, 4] {
        worker.tcp.send_to(&asks(len), at(9)).await.expect("sends");
    }
    advance_settled(GIVEN_UP).await;
    assert_eq!(lengths(&*other.tcp), [2, 3, 4].map(|len| asks(len).len()));
    assert!(lengths(&*its.tcp).is_empty());
    assert_eq!(worker.links.counters().to_the_other, 3);
}

/// A link that breaks between two living ends is resumed: each has every message of the
/// other, in order, and again at most those the break left unacknowledged; the other owner
/// has nothing.
#[tokio::test(start_paused = true)]
async fn a_link_that_breaks_loses_nothing_either_way() {
    let streams = SimulatedStreams::new(TRANSIT);
    let (proxy, its, other) = two_owners(&streams).await;
    sends(&proxy, 1).await;
    its.tcp.send_to(&asks(1), at(9)).await.expect("sends");
    advance_settled(Duration::from_millis(20)).await;
    for len in [2, 3] {
        sends(&proxy, len).await;
        its.tcp.send_to(&asks(len), at(9)).await.expect("sends");
    }
    tokio::task::yield_now().await;
    assert_eq!(streams.reset(at(PROXY), at(WORKER)), 1);
    advance_settled(GIVEN_UP).await;
    let [first, second, third] = [1, 2, 3].map(|len| asks(len).len());
    for end in [&*its.tcp, &*proxy.tcp] {
        let had = lengths(end);
        let resent = had.strip_prefix(&[first]).expect("the first, acknowledged, once");
        assert!(resent.ends_with(&[second, third]), "in order: {had:?}");
        let copies = |len| resent.iter().filter(|r| *r == len).count();
        assert!([second, third].iter().all(|len| copies(len) <= 2));
    }
    assert!(lengths(&*other.tcp).is_empty());
    let resumed = (proxy.links.counters().resumed, its.links.counters().resumed);
    assert_eq!(resumed, (1, 1));
}
