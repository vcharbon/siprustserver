//! The outside media view: a bind whose far party is outside the recording
//! (a relay in another process, here a bind on the bare fabric) records
//! every datagram it sends or takes on the media plane and none as SIP, its
//! sends in flight for good, each arrival a record of its own; the same
//! exchange through the plain media view is SIP.

use std::sync::Arc;
use std::time::Duration;

use layer_harness::{Recorder, RunContext, TransportKind};
use rtp_trace::Fate;
use sip_clock::Clock;
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::{
    with_all_contracts, MediaView, ScopedAuditOptions, SimulatedSignalingNetwork, WrappedNetwork,
};

use crate::media_plane::{rtp, sip_kinds, ALICE, BOB};

/// A recording of a fabric of 1 ms transit, and the fabric itself, where a
/// bind is outside the recording.
fn recording_and_fabric() -> (WrappedNetwork, Arc<SimulatedSignalingNetwork>) {
    let fabric = Arc::new(SimulatedSignalingNetwork::new(1));
    let recorder = Recorder::with_clock(TransportKind::Fake, Clock::test_at(0));
    let wrapped = with_all_contracts(
        fabric.clone(),
        recorder,
        RunContext::TestWithRecorder,
        ScopedAuditOptions::default(),
        true,
    );
    (wrapped, fabric)
}

async fn bind_on(net: &dyn SignalingNetwork, addr: &str) -> Box<dyn UdpEndpoint> {
    net.bind_udp(BindUdpOpts::new(addr.parse().unwrap(), 64)).await.unwrap()
}

/// Alice, bound through `view`, sends three packets to the relay outside
/// the recording, which sends one back.
async fn exchange(
    view: MediaView,
    fabric: &SimulatedSignalingNetwork,
) -> (Box<dyn UdpEndpoint>, Box<dyn UdpEndpoint>) {
    let alice = bind_on(&view, ALICE).await;
    let relay = bind_on(fabric, BOB).await;
    for seq in 0..3 {
        alice.send_to(&rtp(seq), relay.local_addr()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    for _ in 0..3 {
        relay.recv().await.unwrap();
    }
    relay.send_to(&rtp(7), alice.local_addr()).await.unwrap();
    assert_eq!(alice.recv().await.unwrap().raw.as_ref(), rtp(7).as_slice());
    (alice, relay)
}

#[tokio::test(start_paused = true)]
async fn an_outside_bind_records_every_datagram_on_the_media_plane() {
    let (wrapped, fabric) = recording_and_fabric();
    let _binds = exchange(wrapped.recording.media_view_outside(), &fabric).await;

    assert_eq!(sip_kinds(&wrapped), ["BindAcquire"], "no datagram is SIP");
    let trace = wrapped.recording.media();
    let records = trace.records();
    let (alice, relay) = (ALICE.parse().unwrap(), BOB.parse().unwrap());
    let sent: Vec<(u16, Fate)> = records
        .iter()
        .filter(|r| r.from == alice)
        .map(|r| (r.seen.rtp().unwrap().seq.get(), r.fate))
        .collect();
    assert_eq!(sent, [(0, Fate::InFlight), (1, Fate::InFlight), (2, Fate::InFlight)]);
    let [back] = &records.iter().filter(|r| r.from == relay).collect::<Vec<_>>()[..] else {
        panic!("one arrival from the relay: {records:?}")
    };
    assert_eq!((back.to, back.seen.rtp().unwrap().seq.get()), (alice, 7));
    assert!(
        matches!(back.fate, Fate::Delivered { stamp, .. } if stamp == back.stamp),
        "an arrival of no recorded send is its own record: {back:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn the_plain_media_view_records_an_exchange_with_an_outside_party_as_sip() {
    let (wrapped, fabric) = recording_and_fabric();
    let _binds = exchange(wrapped.recording.media_view(), &fabric).await;

    assert!(wrapped.recording.media().records().is_empty());
    let kinds = sip_kinds(&wrapped);
    assert_eq!(kinds.iter().filter(|k| **k == "SendCalled").count(), 3, "{kinds:?}");
    assert!(kinds.contains(&"RecvItem"), "{kinds:?}");
}
