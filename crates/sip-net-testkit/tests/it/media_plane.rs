//! The media plane of a recording: a datagram between two media binds is
//! one media record, stamped on the SIP events' sequence and clock, with its
//! fate, and no SIP event; a recording with no media opens no media channel
//! and records the SIP events it always did.

use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;

use layer_harness::{Recorder, RunContext, TransportKind};
use rtp_trace::{Fate, Packet, PayloadHash};
use rtp_wire::rtcp::write_receiver_report;
use rtp_wire::{PayloadType, RtpHeader, Seq, Ssrc, Timestamp};
use sip_clock::Clock;
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::{
    with_all_contracts, Fate as SendFate, MediaEvent, ParanoidSignalingNetwork, ScopedAuditOptions,
    SignalingNetworkEvent, SimulatedSignalingNetwork, WrappedNetwork, MEDIA_TAG,
};

pub(crate) const ALICE: &str = "192.0.2.10:49170";
pub(crate) const BOB: &str = "198.51.100.20:5004";
const PAYLOAD: [u8; 160] = [0xd5; 160];

/// A PCMU packet of SSRC 0x0a11ce00 at sequence `seq`.
pub(crate) fn rtp(seq: u16) -> Vec<u8> {
    let header = RtpHeader {
        marker: seq == 0,
        payload_type: PayloadType::new(0).unwrap(),
        seq: Seq::new(seq),
        timestamp: Timestamp::new(160 * u32::from(seq)),
        ssrc: Ssrc::new(0x0a11_ce00),
        csrcs: &[],
        extension: None,
        padding: 0,
    };
    let mut buf = [0u8; 256];
    let len = header.write(&PAYLOAD, &mut buf).unwrap();
    buf[..len].to_vec()
}

/// A recording of `fabric`, stamped on a test clock from 0.
fn recorded(fabric: SimulatedSignalingNetwork) -> (Recorder, WrappedNetwork) {
    let recorder = Recorder::with_clock(TransportKind::Fake, Clock::test_at(0));
    let wrapped = with_all_contracts(
        Arc::new(fabric),
        recorder.clone(),
        RunContext::TestWithRecorder,
        ScopedAuditOptions::default(),
        true,
    );
    (recorder, wrapped)
}

/// A recording on a fabric of 1 ms transit whose `lose` fate drops the
/// datagrams it names, stamped on a test clock from 0.
pub(crate) fn recording(
    lose: impl Fn(&[u8]) -> bool + Send + Sync + 'static,
) -> (Recorder, WrappedNetwork) {
    recorded(SimulatedSignalingNetwork::new(1).with_send_fate(Arc::new(move |_, _, raw| {
        if lose(raw) {
            SendFate::Lose
        } else {
            SendFate::Deliver
        }
    })))
}

pub(crate) async fn bind(wrapped: &WrappedNetwork, addr: &str) -> Box<dyn UdpEndpoint> {
    wrapped.network.bind_udp(BindUdpOpts::new(addr.parse().unwrap(), 64)).await.unwrap()
}

/// A media bind at `addr` with an inbox of `queue_max`: through the
/// recording's media view, under the paranoid decorator.
async fn bind_media_queue(
    wrapped: &WrappedNetwork,
    addr: &str,
    queue_max: usize,
) -> Box<dyn UdpEndpoint> {
    let view = ParanoidSignalingNetwork::new(Arc::new(wrapped.recording.media_view()));
    view.bind_udp(BindUdpOpts::new(addr.parse().unwrap(), queue_max)).await.unwrap()
}

/// A media bind at `addr`: through the recording's media view, under the
/// paranoid decorator.
pub(crate) async fn bind_media(wrapped: &WrappedNetwork, addr: &str) -> Box<dyn UdpEndpoint> {
    bind_media_queue(wrapped, addr, 64).await
}

/// The kind of each SIP event the recording holds, in order.
pub(crate) fn sip_kinds(wrapped: &WrappedNetwork) -> Vec<&'static str> {
    let kind = |e: &SignalingNetworkEvent| match e {
        SignalingNetworkEvent::BindAcquire { .. } => "BindAcquire",
        SignalingNetworkEvent::BindRelease { .. } => "BindRelease",
        SignalingNetworkEvent::SendCalled { .. } => "SendCalled",
        SignalingNetworkEvent::SendResult { .. } => "SendResult",
        SignalingNetworkEvent::RecvItem { .. } => "RecvItem",
        SignalingNetworkEvent::RecvConsumed { .. } => "RecvConsumed",
        SignalingNetworkEvent::ReEmit { .. } => "ReEmit",
        SignalingNetworkEvent::SendLost { .. } => "SendLost",
    };
    wrapped.recording.channel().snapshot().iter().map(|s| kind(&s.event)).collect()
}

/// The fate of each media record of `wrapped`, in stamp order.
fn fates(wrapped: &WrappedNetwork) -> Vec<Fate> {
    wrapped.recording.media().records().iter().map(|r| r.fate).collect()
}

#[tokio::test(start_paused = true)]
async fn each_rtp_packet_is_one_record_with_its_fate_and_no_sip_event() {
    let lost = rtp(1);
    let (_, wrapped) = recording(move |raw| raw == lost.as_slice());
    let alice = bind_media(&wrapped, ALICE).await;
    let bob = bind_media(&wrapped, BOB).await;
    for seq in 0..3 {
        alice.send_to(&rtp(seq), bob.local_addr()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    wrapped.network.await_in_flight(Duration::from_secs(1)).await;
    assert_eq!(bob.recv().await.unwrap().raw.as_ref(), rtp(0).as_slice());
    assert_eq!(bob.recv().await.unwrap().raw.as_ref(), rtp(2).as_slice());

    assert_eq!(sip_kinds(&wrapped), ["BindAcquire", "BindAcquire"]);
    let trace = wrapped.recording.media();
    let records = trace.records();
    let seqs: Vec<u16> = records.iter().map(|r| r.seen.rtp().unwrap().seq.get()).collect();
    assert_eq!(seqs, [0, 1, 2]);
    assert_eq!(records.iter().map(|r| r.at_ms).collect::<Vec<_>>(), [0, 20, 40]);
    for r in records {
        assert_eq!((r.from, r.to), (ALICE.parse().unwrap(), BOB.parse().unwrap()));
        assert_eq!(r.seen.hash, PayloadHash::of(&PAYLOAD));
        assert!(r.stamp > 1, "after both binds on the one sequence: {r:?}");
    }
    let Fate::Delivered { stamp, at_ms } = records[0].fate else {
        panic!("the first packet is delivered: {:?}", records[0])
    };
    assert_eq!(at_ms, 1, "one transit after its send");
    assert!(stamp > records[0].stamp && stamp < records[1].stamp, "{stamp}");
    assert_eq!(records[1].fate, Fate::Lost);
    assert!(matches!(records[2].fate, Fate::Delivered { at_ms: 41, .. }), "{:?}", records[2]);
}

#[tokio::test(start_paused = true)]
async fn an_rtcp_compound_is_one_record_with_its_sender() {
    let (_, wrapped) = recording(|_| false);
    let alice = bind_media(&wrapped, ALICE).await;
    let bob = bind_media(&wrapped, BOB).await;
    let mut report = [0u8; 64];
    let len = write_receiver_report(Ssrc::new(7), &[], &mut report).unwrap();
    alice.send_to(&report[..len], bob.local_addr()).await.unwrap();
    wrapped.network.await_in_flight(Duration::from_secs(1)).await;
    bob.recv().await.unwrap();

    let trace = wrapped.recording.media();
    let [rtcp] = trace.records() else { panic!("one record: {trace:?}") };
    assert_eq!(rtcp.seen.ssrc(), Some(Ssrc::new(7)));
    assert!(rtcp.seen.rtp().is_none() && rtcp.delivered());
    assert_eq!(sip_kinds(&wrapped), ["BindAcquire", "BindAcquire"]);
}

#[tokio::test(start_paused = true)]
async fn identical_datagrams_in_flight_settle_in_the_order_they_were_sent() {
    let first_copy = Arc::new(AtomicBool::new(true));
    let (_, wrapped) = recording(move |_| first_copy.swap(false, Ordering::SeqCst));
    let alice = bind_media(&wrapped, ALICE).await;
    let bob = bind_media(&wrapped, BOB).await;
    alice.send_to(&rtp(5), bob.local_addr()).await.unwrap();
    alice.send_to(&rtp(5), bob.local_addr()).await.unwrap();
    alice.send_to(&rtp(5), bob.local_addr()).await.unwrap();
    wrapped.network.await_in_flight(Duration::from_secs(1)).await;
    let fates = fates(&wrapped);
    assert_eq!(fates[0], Fate::Lost);
    let [Fate::Delivered { stamp: second, .. }, Fate::Delivered { stamp: third, .. }] = fates[1..]
    else {
        panic!("the later copies are delivered: {fates:?}")
    };
    assert!(second < third, "first in, first settled: {fates:?}");
    drop(bob.try_recv());
}

#[tokio::test(start_paused = true)]
async fn a_copy_lost_as_it_is_sent_is_the_one_lost_while_an_earlier_copy_is_in_flight() {
    let sends = Arc::new(AtomicU8::new(0));
    let (_, wrapped) = recording(move |_| sends.fetch_add(1, Ordering::SeqCst) == 1);
    let alice = bind_media(&wrapped, ALICE).await;
    let bob = bind_media(&wrapped, BOB).await;
    alice.send_to(&rtp(5), bob.local_addr()).await.unwrap();
    alice.send_to(&rtp(5), bob.local_addr()).await.unwrap();
    wrapped.network.await_in_flight(Duration::from_secs(1)).await;
    let trace = wrapped.recording.media();
    let [first, second] = trace.records() else { panic!("two records: {trace:?}") };
    assert!(matches!(first.fate, Fate::Delivered { at_ms: 1, .. }), "{first:?}");
    assert_eq!(second.fate, Fate::Lost);
    assert!(bob.try_recv().is_some() && bob.try_recv().is_none(), "one copy arrived");
}

#[tokio::test(start_paused = true)]
async fn a_send_the_network_fails_is_a_refused_record_and_no_sip_event() {
    let bob_at = BOB.parse().unwrap();
    let fabric = SimulatedSignalingNetwork::new(1).with_send_fault(Arc::new(move |_, to| {
        (to == bob_at).then(|| "no route to the host".to_string())
    }));
    let (_, wrapped) = recorded(fabric);
    let alice = bind_media(&wrapped, ALICE).await;
    let bob = bind_media(&wrapped, BOB).await;
    assert!(alice.send_to(&rtp(0), bob.local_addr()).await.is_err());

    assert_eq!(fates(&wrapped), [Fate::Refused]);
    assert_eq!(sip_kinds(&wrapped), ["BindAcquire", "BindAcquire"]);
    assert!(bob.try_recv().is_none());
}

#[tokio::test(start_paused = true)]
async fn a_datagram_past_a_full_inbox_is_a_refused_record() {
    let (_, wrapped) = recording(|_| false);
    let alice = bind_media(&wrapped, ALICE).await;
    let bob = bind_media_queue(&wrapped, BOB, 1).await;
    alice.send_to(&rtp(0), bob.local_addr()).await.unwrap();
    alice.send_to(&rtp(1), bob.local_addr()).await.unwrap();
    wrapped.network.await_in_flight(Duration::from_secs(1)).await;

    let [queued, refused] = fates(&wrapped)[..] else { panic!("two records") };
    assert!(matches!(queued, Fate::Delivered { at_ms: 1, .. }), "{queued:?}");
    assert_eq!(refused, Fate::Refused);
    assert_eq!(bob.queue_depth(), 1);
    drop(bob.try_recv());
}

#[tokio::test(start_paused = true)]
async fn a_datagram_rtp_wire_cannot_read_between_media_binds_is_a_media_record() {
    let (_, wrapped) = recording(|_| false);
    let alice = bind_media(&wrapped, ALICE).await;
    let bob = bind_media(&wrapped, BOB).await;
    let truncated = rtp(0)[..8].to_vec();
    alice.send_to(&truncated, bob.local_addr()).await.unwrap();
    wrapped.network.await_in_flight(Duration::from_secs(1)).await;
    assert_eq!(bob.recv().await.unwrap().raw.as_ref(), truncated.as_slice());

    assert_eq!(sip_kinds(&wrapped), ["BindAcquire", "BindAcquire"]);
    let trace = wrapped.recording.media();
    let [record] = trace.records() else { panic!("one record: {trace:?}") };
    assert_eq!((record.seen.rtp(), record.seen.ssrc()), (None, None), "{record:?}");
    assert_eq!(record.seen.packet, Packet::Unreadable { len: 8 });
    assert_eq!(record.seen.hash, PayloadHash::of(&truncated));
    assert!(matches!(record.fate, Fate::Delivered { at_ms: 1, .. }), "{record:?}");
    assert!(trace.flows().next().is_none(), "an unreadable datagram is in no flow");
}

#[tokio::test(start_paused = true)]
async fn a_sip_exchange_opens_no_media_channel_and_records_its_sip_events() {
    let (recorder, wrapped) = recording(|_| false);
    let alice = bind(&wrapped, ALICE).await;
    let bob = bind(&wrapped, BOB).await;
    alice
        .send_to(b"OPTIONS sip:bob@198.51.100.20 SIP/2.0\r\n\r\n", bob.local_addr())
        .await
        .unwrap();
    bob.recv().await.unwrap();

    assert_eq!(
        sip_kinds(&wrapped),
        ["BindAcquire", "BindAcquire", "SendCalled", "SendResult", "RecvItem", "RecvConsumed"]
    );
    assert!(recorder.opened::<MediaEvent>(MEDIA_TAG).is_none(), "no media channel opened");
    assert!(wrapped.recording.media().is_empty());
    assert!(recorder.opened::<MediaEvent>(MEDIA_TAG).is_none(), "reading opens none either");
}
