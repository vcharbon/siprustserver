//! The RabbitMQ CDR sink against a scripted broker: a record counts written
//! only on the broker's ack, every other end counts dropped, each record ends
//! in exactly one of the two, and no broker fault holds the writer past its
//! bounds.

use crate::support;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::cdr::{
    BrokerConnect, BrokerSessionEnd, BufferedCdrWriter, CdrDelivery, CdrDeliveryObserver, CdrDrop,
    CdrEncodeError, CdrEncoder, CdrWriter,
};
use b2bua::config::B2buaConfig;
use b2bua::initial_invite::build_initial_call;
use b2bua::metrics::B2buaMetrics;
use b2bua_runner_kit::{
    CdrDeliveryBounds, CdrQueueDeclare, RabbitMqCdrSettings, RabbitMqCdrWriter,
};
use call::Call;
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser};
use std::sync::atomic::AtomicUsize;
use support::fake_broker::{
    Admit, Counters, FakeBroker, Refusing, Reply, CONNECTION_FORCED, REPLY_SUCCESS, ROOMY,
    SETTLE_WITHIN,
};
use tokio::time::Instant;

const MS: Duration = Duration::from_millis(1);
/// The most a loaded box delays the writer's return past the bound that
/// ends its wait.
const LATE: Duration = Duration::from_secs(5);
/// A bound or backoff a slow-lane test waits out, its margins past any delay
/// a loaded box adds.
const SECONDS: Duration = Duration::from_secs(3);

pub(crate) fn a_call() -> Call {
    let raw = "INVITE sip:bob@example.com SIP/2.0\r\n\
        Via: SIP/2.0/UDP 10.0.0.9:5060;branch=z9hG4bK-sink\r\n\
        Max-Forwards: 70\r\n\
        From: <sip:alice@example.com>;tag=alicetag\r\n\
        To: <sip:bob@example.com>\r\n\
        Call-ID: sink-delivery@10.0.0.9\r\n\
        CSeq: 1 INVITE\r\n\
        Contact: <sip:alice@10.0.0.9:5060>\r\n\
        Content-Length: 0\r\n\r\n";
    let req = match CustomParser::new().parse(raw.as_bytes()).expect("parse") {
        SipMessage::Request(r) => r,
        _ => panic!("expected a request"),
    };
    let cfg = B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
    build_initial_call(
        &req,
        SocketAddr::from(([10, 0, 0, 9], 5060)),
        &cfg,
        &mut sip_ids::TurnIds::fixed(1),
        1_000,
    )
}

/// Encodes every call as `size` bytes.
struct Sized(usize);

impl CdrEncoder for Sized {
    fn encode(&self, _call: &Call, _terminated_at: i64) -> Result<Vec<u8>, CdrEncodeError> {
        Ok(vec![b'x'; self.0])
    }
}

/// Connect, publish and confirm bounds a loopback broker meets on a loaded
/// box, and a backoff short enough for a test to wait past.
pub(crate) fn bounds() -> CdrDeliveryBounds {
    CdrDeliveryBounds {
        window: 64,
        connect_timeout: ROOMY,
        publish_timeout: ROOMY,
        confirm_timeout: ROOMY,
        backoff_min: 300 * MS,
        backoff_max: 1_200 * MS,
    }
}

/// [`bounds`] with a backoff no test waits out: every record after a failed
/// connection drops without a connect.
fn no_retry(bounds: CdrDeliveryBounds) -> CdrDeliveryBounds {
    CdrDeliveryBounds { backoff_min: ROOMY, backoff_max: ROOMY, ..bounds }
}

pub(crate) fn writer_to(
    url: String,
    bounds: CdrDeliveryBounds,
    size: usize,
) -> (RabbitMqCdrWriter, B2buaMetrics) {
    let metrics = B2buaMetrics::new();
    let settings = RabbitMqCdrSettings {
        brokers: vec![url.parse().unwrap()],
        queue: "cdr".into(),
        declare: CdrQueueDeclare::Own { max_len: 100_000 },
        bounds,
        tls: amqp_connect::BrokerTls::PLAIN,
    };
    (RabbitMqCdrWriter::new(settings, Arc::new(Sized(size)), metrics.clone()), metrics)
}

/// Remembers every end it is told, with its time.
#[derive(Default)]
struct Ends(std::sync::Mutex<Vec<(CdrDelivery, Duration)>>);

impl Ends {
    fn told(&self) -> Vec<(CdrDelivery, Duration)> {
        self.0.lock().unwrap().clone()
    }
}

impl CdrDeliveryObserver for Ends {
    fn ended(&self, delivery: CdrDelivery, took: Duration) {
        self.0.lock().unwrap().push((delivery, took));
    }
}

pub(crate) fn counts(m: &B2buaMetrics) -> (u64, u64) {
    (m.cdr_written_total(), m.cdr_dropped_total())
}

/// Waits (up to [`SETTLE_WITHIN`]) until `(written, dropped)` equals `want`.
pub(crate) async fn settle(m: &B2buaMetrics, want: (u64, u64)) {
    let give_up = Instant::now() + SETTLE_WITHIN;
    while counts(m) != want && Instant::now() < give_up {
        tokio::time::sleep(5 * MS).await;
    }
    assert_eq!(counts(m), want, "(written, dropped)");
}

/// Waits (up to [`SETTLE_WITHIN`]) until the broker received `n` publishes,
/// so a reply switched next applies to the following one only.
async fn published(broker: &FakeBroker, n: usize) {
    counted(broker, |c| &c.published, n).await;
}

/// Writes one record, asserting the writer returned once `bound` passed, at
/// the latest, give or take [`LATE`]: a bound that did not end the wait holds
/// the writer for ever.
async fn write_within(w: &RabbitMqCdrWriter, call: &Call, bound: Duration) {
    let t0 = Instant::now();
    w.write(call, 2_000).await;
    let took = t0.elapsed();
    assert!(took <= bound + LATE, "the write held the drainer {took:?}, past {bound:?}");
}

#[tokio::test]
async fn an_acked_publish_counts_one_written_record() {
    let broker = FakeBroker::start(Reply::Ack).await;
    let (w, m) = writer_to(broker.url(), bounds(), 64);
    let call = a_call();
    for _ in 0..20 {
        w.write(&call, 2_000).await;
    }
    settle(&m, (20, 0)).await;
    assert_eq!(broker.count(|c| &c.accepted), 1, "one connection carries every record");
    assert_eq!(broker.count(|c| &c.published), 20);
}

/// The broker acks 150 ms after it read the publish: the observer is told one
/// written record whose time runs to that ack, not to the write's return.
#[tokio::test]
async fn the_observer_is_told_an_acked_record_with_the_time_to_its_ack() {
    let broker = FakeBroker::start(Reply::AckAfter(150 * MS)).await;
    let (w, m) = writer_to(broker.url(), bounds(), 64);
    let ends = Arc::new(Ends::default());
    let w = w.observed_by(ends.clone());
    w.write(&a_call(), 2_000).await;
    assert_eq!(ends.told(), vec![], "handed to the connection is no end");
    settle(&m, (1, 0)).await;
    let told = ends.told();
    let [(delivery, took)] = told[..] else { panic!("one end expected, told {told:?}") };
    assert_eq!(delivery, CdrDelivery::Written);
    assert!(took >= 150 * MS, "told {took:?}, before the broker's ack");
}

/// The broker never confirms: the observer is told one dropped record, at the
/// confirm bound.
#[tokio::test]
async fn the_observer_is_told_an_unconfirmed_record_dropped_at_the_confirm_bound() {
    let broker = FakeBroker::start(Reply::Silent).await;
    let quick = CdrDeliveryBounds { confirm_timeout: 200 * MS, ..bounds() };
    let (w, m) = writer_to(broker.url(), quick, 64);
    let ends = Arc::new(Ends::default());
    let w = w.observed_by(ends.clone());
    w.write(&a_call(), 2_000).await;
    settle(&m, (0, 1)).await;
    let told = ends.told();
    let [(delivery, took)] = told[..] else { panic!("one end expected, told {told:?}") };
    assert_eq!(delivery, CdrDelivery::Dropped);
    assert!(took >= 200 * MS, "told {took:?}, before the confirm bound");
    assert_eq!(m.cdr_drops(), [(CdrDrop::Unconfirmed, 1)]);
    assert_eq!(m.cdr_broker_session_ends_of(BrokerSessionEnd::ConfirmBound), 1);
}

#[tokio::test]
#[ignore = "slow lane: real clock >= 1 s"]
async fn a_publish_the_broker_never_confirms_is_not_written_and_drops_at_the_confirm_bound() {
    let broker = FakeBroker::start(Reply::Silent).await;
    let b = CdrDeliveryBounds {
        confirm_timeout: SECONDS,
        backoff_min: SECONDS,
        backoff_max: 2 * SECONDS,
        ..bounds()
    };
    let (w, m) = writer_to(broker.url(), b, 64);
    let call = a_call();
    write_within(&w, &call, Duration::ZERO).await;
    tokio::time::sleep(300 * MS).await;
    assert_eq!(counts(&m), (0, 0), "handed to the connection is not written");
    settle(&m, (0, 1)).await;
    // The connection that lost a confirm is shut down: the broker sees it end.
    counted(&broker, |c| &c.ended_by_client, 1).await;
    // It had delivered nothing: the next record waits out the backoff.
    broker.reply(Reply::Ack);
    w.write(&call, 2_000).await;
    settle(&m, (0, 2)).await;
    assert_eq!(broker.count(|c| &c.accepted), 1, "no connect inside the backoff");
    assert_eq!(m.cdr_drops(), [(CdrDrop::NoBroker, 1), (CdrDrop::Unconfirmed, 1)]);
    tokio::time::sleep(b.backoff_min + 50 * MS).await;
    w.write(&call, 2_000).await;
    settle(&m, (1, 2)).await;
    assert_eq!(broker.count(|c| &c.accepted), 2);
}

#[tokio::test]
async fn a_nacked_publish_counts_dropped_and_the_connection_carries_on() {
    let broker = FakeBroker::start(Reply::Nack).await;
    let (w, m) = writer_to(broker.url(), bounds(), 64);
    let call = a_call();
    w.write(&call, 2_000).await;
    settle(&m, (0, 1)).await;
    broker.reply(Reply::Ack);
    w.write(&call, 2_000).await;
    settle(&m, (1, 1)).await;
    assert_eq!(broker.count(|c| &c.accepted), 1, "a nack does not end the connection");
    assert_eq!(m.cdr_drops(), [(CdrDrop::Nacked, 1)]);
}

#[tokio::test]
async fn a_returned_publish_counts_dropped_and_the_next_record_declares_the_queue_again() {
    let broker = FakeBroker::start(Reply::Return).await;
    let (w, m) = writer_to(broker.url(), bounds(), 64);
    let call = a_call();
    w.write(&call, 2_000).await;
    settle(&m, (0, 1)).await;
    assert_eq!(broker.count(|c| &c.declared), 1);
    broker.reply(Reply::Ack);
    // The returning connection delivered nothing: past the backoff it reconnects.
    tokio::time::sleep(350 * MS).await;
    w.write(&call, 2_000).await;
    settle(&m, (1, 1)).await;
    assert_eq!(broker.count(|c| &c.accepted), 2, "a returned publish ends the connection");
    assert_eq!(broker.count(|c| &c.declared), 2, "the reconnect declares the queue again");
    assert_eq!(m.cdr_drops(), [(CdrDrop::Returned, 1)]);
    assert_eq!(m.cdr_broker_session_ends_of(BrokerSessionEnd::Returned), 1);
}

#[tokio::test]
async fn a_connection_lost_with_confirms_outstanding_drops_each_of_them_without_waiting() {
    let broker = FakeBroker::start(Reply::Silent).await;
    let slow_confirm = CdrDeliveryBounds { confirm_timeout: Duration::from_secs(30), ..bounds() };
    let (w, m) = writer_to(broker.url(), slow_confirm, 64);
    let call = a_call();
    for _ in 0..3 {
        w.write(&call, 2_000).await;
    }
    broker.reply(Reply::Hangup);
    w.write(&call, 2_000).await;
    // Far inside the 30 s confirm bound: the lost connection fails them all.
    settle(&m, (0, 4)).await;
    assert_eq!(m.cdr_drops(), [(CdrDrop::Unconfirmed, 4)]);
}

#[tokio::test]
async fn a_connection_that_delivered_reconnects_at_once_when_it_ends() {
    let broker = FakeBroker::start(Reply::Ack).await;
    let (w, m) = writer_to(broker.url(), bounds(), 64);
    let call = a_call();
    w.write(&call, 2_000).await;
    settle(&m, (1, 0)).await;
    broker.reply(Reply::Hangup);
    w.write(&call, 2_000).await;
    settle(&m, (1, 1)).await;
    broker.reply(Reply::Ack);
    w.write(&call, 2_000).await;
    settle(&m, (2, 1)).await;
    assert_eq!(broker.count(|c| &c.accepted), 2);
}

/// Waits (up to [`SETTLE_WITHIN`]) until the broker counted `n` on `pick`.
async fn counted(broker: &FakeBroker, pick: impl Fn(&Counters) -> &AtomicUsize, n: usize) {
    let give_up = Instant::now() + SETTLE_WITHIN;
    while broker.count(&pick) < n && Instant::now() < give_up {
        tokio::time::sleep(MS).await;
    }
    assert_eq!(broker.count(pick), n);
}

/// The broker closes the idle connection, as at a restart (CONNECTION_FORCED)
/// or cleanly, which the client reports as no error; once the broker closed
/// the socket, the next record opens a new connection at once and is written.
/// The client acts on the close within the broker's 100 ms close timeout.
#[tokio::test]
async fn the_record_after_the_broker_closed_the_idle_connection_is_written() {
    for reply_code in [CONNECTION_FORCED, REPLY_SUCCESS] {
        let broker = FakeBroker::start(Reply::Ack).await;
        let (w, m) = writer_to(broker.url(), bounds(), 64);
        let call = a_call();
        w.write(&call, 2_000).await;
        settle(&m, (1, 0)).await;
        broker.close_idle(reply_code);
        counted(&broker, |c| &c.closed_by_broker, 1).await;
        w.write(&call, 2_000).await;
        settle(&m, (2, 0)).await;
        assert_eq!(broker.count(|c| &c.accepted), 2, "reply code {reply_code}");
        let lost = m.cdr_broker_session_ends_of(BrokerSessionEnd::ConnectionLost);
        assert_eq!(lost, 1, "reply code {reply_code}");
    }
}

/// The broker closes the idle channel cleanly, keeping the connection: the
/// client reports no error, and the record after its `close-ok` finds the
/// channel closed before it is published, opens a new connection at once and
/// is written.
#[tokio::test]
async fn the_record_after_the_broker_closed_the_idle_channel_is_written() {
    let broker = FakeBroker::start(Reply::Ack).await;
    let (w, m) = writer_to(broker.url(), bounds(), 64);
    let call = a_call();
    w.write(&call, 2_000).await;
    settle(&m, (1, 0)).await;
    broker.close_idle_channel(REPLY_SUCCESS);
    counted(&broker, |c| &c.channels_closed_by_broker, 1).await;
    w.write(&call, 2_000).await;
    settle(&m, (2, 0)).await;
    assert_eq!(broker.count(|c| &c.accepted), 2);
    assert_eq!(m.cdr_broker_session_ends_of(BrokerSessionEnd::ConnectionLost), 1);
}

/// The broker's side of the idle socket ends (a FIN): the session ends as the
/// client reports it, its socket shut down before any record, and the next
/// record opens a new connection at once and is written.
#[tokio::test]
async fn the_record_after_the_idle_socket_ended_is_written() {
    let broker = FakeBroker::start(Reply::Ack).await;
    let (w, m) = writer_to(broker.url(), bounds(), 64);
    let call = a_call();
    w.write(&call, 2_000).await;
    settle(&m, (1, 0)).await;
    broker.hang_up_idle();
    counted(&broker, |c| &c.ended_by_client, 1).await;
    w.write(&call, 2_000).await;
    settle(&m, (2, 0)).await;
    assert_eq!(broker.count(|c| &c.accepted), 2);
}

#[tokio::test]
async fn a_stalled_handshake_holds_the_writer_no_longer_than_the_connect_bound_and_is_shut_down() {
    let broker = FakeBroker::start(Reply::Ack).await;
    broker.admit(Admit::StallHandshake);
    let quick = CdrDeliveryBounds { connect_timeout: 400 * MS, ..no_retry(bounds()) };
    let (w, m) = writer_to(broker.url(), quick, 64);
    let call = a_call();
    write_within(&w, &call, quick.connect_timeout).await;
    assert_eq!(counts(&m), (0, 1));
    // The abandoned connection's socket is shut down, not left to its IO loop.
    counted(&broker, |c| &c.ended_by_client, 1).await;
    // Inside the backoff every record drops at once, with no connect attempt.
    for _ in 0..50 {
        w.write(&call, 2_000).await;
    }
    assert_eq!(counts(&m), (0, 51));
    assert_eq!(m.cdr_drops(), [(CdrDrop::NoBroker, 51)]);
    assert_eq!(broker.count(|c| &c.accepted), 1);
    assert_eq!(m.cdr_broker_connects_of(BrokerConnect::TimedOut), 1, "the one attempt");
    assert_eq!(m.cdr_broker_connects_of(BrokerConnect::Failed), 0);
}

/// A connect its stalled handshake timed out, then the broker serving again:
/// past the backoff, the next record is delivered.
#[tokio::test]
#[ignore = "slow lane: real clock >= 1 s"]
async fn the_record_past_the_backoff_of_a_stalled_handshake_is_delivered() {
    let broker = FakeBroker::start(Reply::Ack).await;
    broker.admit(Admit::StallHandshake);
    let b = CdrDeliveryBounds { connect_timeout: Duration::from_secs(3), ..bounds() };
    let (w, m) = writer_to(broker.url(), b, 64);
    let call = a_call();
    w.write(&call, 2_000).await;
    assert_eq!(m.cdr_drops(), [(CdrDrop::NoBroker, 1)]);
    broker.admit(Admit::Serve);
    tokio::time::sleep(b.backoff_min + 50 * MS).await;
    w.write(&call, 2_000).await;
    settle(&m, (1, 1)).await;
    assert_eq!(m.cdr_broker_connects_of(BrokerConnect::TimedOut), 1);
}

#[tokio::test]
async fn a_refused_connect_drops_the_record_and_backs_off() {
    let refusing = Refusing::bind();
    let url = format!("amqp://guest:guest@{}/%2f", refusing.addr);
    let (w, m) = writer_to(url, no_retry(bounds()), 64);
    let call = a_call();
    for _ in 0..10 {
        w.write(&call, 2_000).await;
    }
    assert_eq!(counts(&m), (0, 10));
    assert_eq!(m.cdr_drops(), [(CdrDrop::NoBroker, 10)]);
    assert_eq!(m.cdr_broker_connects_of(BrokerConnect::Failed), 1, "one attempt per backoff");
    assert_eq!(m.cdr_broker_connected(), 0);
}

/// Connects that each time out after 50 ms under waits of 1, 2 and 4 s, each
/// drawn between its half and its whole: the third by about 3.1 s, the fourth not
/// before 0.5 + 1 + 2 s and three timeouts, 3.65 s. Waits kept at 1 s make the
/// fourth by about 3.2 s. Counted at 3.4 s, or at the third where a loaded host
/// makes it later.
#[tokio::test]
#[ignore = "slow lane: real clock >= 1 s"]
async fn consecutive_failed_connects_double_the_backoff() {
    let broker = FakeBroker::start(Reply::Ack).await;
    broker.admit(Admit::StallHandshake);
    let b = CdrDeliveryBounds {
        connect_timeout: 50 * MS,
        backoff_min: Duration::from_secs(1),
        backoff_max: Duration::from_secs(8),
        ..bounds()
    };
    let (w, _m) = writer_to(broker.url(), b, 64);
    let call = a_call();
    let t0 = Instant::now();
    while t0.elapsed() < 3_400 * MS || broker.count(|c| &c.accepted) < 3 {
        w.write(&call, 2_000).await;
        tokio::time::sleep(10 * MS).await;
    }
    assert_eq!(broker.count(|c| &c.accepted), 3);
}

/// A broker under a resource alarm blocks the connection: each record drops
/// at once, counted `blocked`, the connection kept; once the broker unblocks
/// it, the records are published on that same connection and written.
#[tokio::test]
async fn a_blocked_connection_drops_each_record_at_once_and_resumes_once_unblocked() {
    let broker = FakeBroker::start(Reply::Ack).await;
    broker.admit(Admit::ServeBlocked);
    let (w, m) = writer_to(broker.url(), no_retry(bounds()), 64);
    let call = a_call();
    for _ in 0..3 {
        write_within(&w, &call, 100 * MS).await;
    }
    let by_label = |m: &B2buaMetrics| -> Vec<(&str, u64)> {
        m.cdr_drops().into_iter().map(|(why, n)| (why.label(), n)).collect()
    };
    assert_eq!(by_label(&m), [("blocked", 3)], "each record dropped at once");
    assert_eq!(broker.count(|c| &c.published), 0, "a blocked connection sends no publish");
    assert_eq!(m.cdr_broker_connected(), 1, "the connection is kept");

    broker.unblock();
    let give_up = Instant::now() + SETTLE_WITHIN;
    while m.cdr_written_total() == 0 && Instant::now() < give_up {
        write_within(&w, &call, 100 * MS).await;
        tokio::time::sleep(5 * MS).await;
    }
    assert!(m.cdr_written_total() > 0, "the unblocked connection delivers");
    let blocked = by_label(&m);
    assert!(blocked.iter().all(|(why, _)| *why == "blocked"), "no other drop: {blocked:?}");
    assert_eq!(broker.count(|c| &c.accepted), 1, "on the connection the block kept");
}

#[tokio::test]
async fn a_broker_that_stops_reading_holds_the_writer_no_longer_than_the_publish_bound() {
    let broker = FakeBroker::start(Reply::StopReading).await;
    let quick = CdrDeliveryBounds { publish_timeout: 200 * MS, ..bounds() };
    let (w, m) = writer_to(broker.url(), quick, 1 << 20);
    let call = a_call();
    // 1 MiB records: the socket buffers fill within a few, then the hand-off
    // stalls and the publish bound ends the connection.
    for _ in 0..40 {
        write_within(&w, &call, quick.publish_timeout).await;
    }
    let (written, dropped) = counts(&m);
    assert_eq!(written, 0);
    assert!(dropped > 0, "records past the stall must drop");
    settle(&m, (0, 40)).await;
    let cut = m.cdr_broker_session_ends_of(BrokerSessionEnd::PublishBound);
    assert!(cut > 0, "the publish bound ended the stalled connection");
}

#[tokio::test]
#[ignore = "slow lane: real clock >= 1 s"]
async fn a_full_window_drops_the_record_at_the_publish_bound_and_keeps_the_connection() {
    let broker = FakeBroker::start(Reply::Silent).await;
    let tiny = CdrDeliveryBounds {
        window: 2,
        publish_timeout: 200 * MS,
        confirm_timeout: SECONDS,
        ..bounds()
    };
    let (w, m) = writer_to(broker.url(), tiny, 64);
    let call = a_call();
    w.write(&call, 2_000).await;
    w.write(&call, 2_000).await;
    let t0 = Instant::now();
    w.write(&call, 2_000).await;
    let took = t0.elapsed();
    let slot_wait = took >= tiny.publish_timeout - 10 * MS && took < tiny.confirm_timeout;
    assert!(slot_wait, "waited {took:?} for a slot: the publish bound, before any confirm bound");
    assert_eq!(counts(&m), (0, 1), "the third record found the window full");
    assert_eq!(m.cdr_drops(), [(CdrDrop::WindowFull, 1)]);
    assert_eq!(broker.count(|c| &c.published), 2, "no publish beyond the window");
    // The two unconfirmed publishes end at the confirm bound.
    settle(&m, (0, 3)).await;
    assert_eq!(broker.count(|c| &c.accepted), 1);
}

/// With the broker answering each publish after 5 ms, serial confirms would
/// cap the writer at 200 records/s; the window pipelines them.
#[tokio::test]
async fn the_window_pipelines_confirms_past_one_per_round_trip() {
    let broker = FakeBroker::start(Reply::AckAfter(5 * MS)).await;
    let (w, m) = writer_to(broker.url(), CdrDeliveryBounds { window: 256, ..bounds() }, 256);
    let call = a_call();
    let t0 = Instant::now();
    for _ in 0..1_000 {
        w.write(&call, 2_000).await;
    }
    settle(&m, (1_000, 0)).await;
    let took = t0.elapsed();
    assert!(took < Duration::from_secs(2), "1000 records took {took:?}: >= 500/s expected");
}

/// Every record ends in exactly one of written or dropped, whatever the broker
/// answers and however the connection ends, and the observer is told each of
/// those ends once. Each publish the broker reads takes the next scripted
/// reply.
#[tokio::test]
async fn every_record_ends_written_or_dropped_exactly_once() {
    let broker = FakeBroker::start(Reply::Ack).await;
    let quick = CdrDeliveryBounds {
        confirm_timeout: 200 * MS,
        backoff_min: 20 * MS,
        backoff_max: 40 * MS,
        ..bounds()
    };
    let (w, m) = writer_to(broker.url(), quick, 64);
    let ends = Arc::new(Ends::default());
    let w = w.observed_by(ends.clone());
    let call = a_call();
    let script = [
        Reply::Ack,
        Reply::Nack,
        Reply::Ack,
        Reply::Return,
        Reply::Ack,
        Reply::Silent,
        Reply::Hangup,
        Reply::Ack,
    ];
    let mut n = 0u64;
    for round in 0..5 {
        broker.script(script);
        for _ in script {
            w.write(&call, 2_000).await;
            n += 1;
        }
        tokio::time::sleep(if round % 2 == 0 { 50 * MS } else { Duration::ZERO }).await;
    }
    let give_up = Instant::now() + SETTLE_WITHIN;
    while m.cdr_written_total() + m.cdr_dropped_total() < n && Instant::now() < give_up {
        tokio::time::sleep(5 * MS).await;
    }
    tokio::time::sleep(250 * MS).await;
    let (written, dropped) = counts(&m);
    assert_eq!(written + dropped, n, "written {written} + dropped {dropped} != {n} records");
    let read = broker.count(|c| &c.published);
    assert!(read >= 2, "the broker read {read} publishes: the script's Ack and Nack need two");
    assert!(written > 0 && dropped > 0, "written {written}, dropped {dropped}");
    let told = ends.told();
    let told_written = told.iter().filter(|(d, _)| *d == CdrDelivery::Written).count();
    assert_eq!(
        (told_written as u64, told.len() as u64),
        (written, n),
        "the observer is told each end once"
    );
}

#[tokio::test]
async fn a_multiple_ack_counts_every_publish_it_covers_once() {
    let broker = FakeBroker::start(Reply::AckMultipleEvery(10)).await;
    let (w, m) = writer_to(broker.url(), bounds(), 64);
    let call = a_call();
    for _ in 0..100 {
        w.write(&call, 2_000).await;
    }
    settle(&m, (100, 0)).await;
    tokio::time::sleep(100 * MS).await;
    assert_eq!(counts(&m), (100, 0), "no record counted twice");
}

/// Publish 1 is never confirmed; publish 2 is acked at once. Publish 1's
/// confirm bound ends the session with publish 2 still queued behind it in
/// the tracker: its ack, already received, still counts it written.
#[tokio::test]
#[ignore = "slow lane: real clock >= 1 s"]
async fn a_publish_acked_before_its_session_ends_is_counted_written() {
    let broker = FakeBroker::start(Reply::Silent).await;
    let b = CdrDeliveryBounds { confirm_timeout: SECONDS, ..bounds() };
    let (w, m) = writer_to(broker.url(), b, 64);
    let call = a_call();
    w.write(&call, 2_000).await;
    published(&broker, 1).await;
    broker.reply(Reply::Ack);
    w.write(&call, 2_000).await;
    settle(&m, (1, 1)).await;
}

/// With one window slot taken by a publish the broker never confirms, the
/// next record waits for a slot; the session ending at the (shorter) confirm
/// bound releases it at once, before the publish bound.
#[tokio::test]
async fn a_record_waiting_for_a_slot_returns_when_the_session_ends() {
    let broker = FakeBroker::start(Reply::Silent).await;
    let b = CdrDeliveryBounds { window: 1, confirm_timeout: 300 * MS, ..bounds() };
    let (w, m) = writer_to(broker.url(), b, 64);
    let call = a_call();
    w.write(&call, 2_000).await;
    let t0 = Instant::now();
    w.write(&call, 2_000).await;
    let took = t0.elapsed();
    let bound = b.publish_timeout;
    assert!(took < bound, "the waiter took {took:?}: the session end must release it");
    settle(&m, (0, 2)).await;
    assert_eq!(m.cdr_drops(), [(CdrDrop::PublishFailed, 1), (CdrDrop::Unconfirmed, 1)]);
    assert_eq!(broker.count(|c| &c.published), 1, "nothing is published on an ended session");
}

#[tokio::test]
async fn close_returns_once_the_outstanding_confirms_are_counted() {
    let broker = FakeBroker::start(Reply::AckAfter(150 * MS)).await;
    let (w, m) = writer_to(broker.url(), bounds(), 64);
    let call = a_call();
    for _ in 0..5 {
        w.write(&call, 2_000).await;
    }
    let deadline = Instant::now() + SETTLE_WITHIN;
    w.close(deadline).await;
    assert_eq!(counts(&m), (5, 0), "every confirm is counted when close returns");
    assert!(Instant::now() < deadline, "no wait past the last confirm");
}

#[tokio::test]
async fn close_drops_every_confirm_still_outstanding_at_its_deadline() {
    let broker = FakeBroker::start(Reply::Silent).await;
    let (w, m) = writer_to(broker.url(), bounds(), 64);
    let call = a_call();
    for _ in 0..3 {
        w.write(&call, 2_000).await;
    }
    let t0 = Instant::now();
    w.close(t0 + 100 * MS).await;
    assert_eq!(counts(&m), (0, 3), "the close counted each unconfirmed publish dropped");
    assert_eq!(m.cdr_drops(), [(CdrDrop::CloseDeadline, 3)]);
    assert!(t0.elapsed() < bounds().confirm_timeout, "the close deadline, not the confirm bound");
}

#[tokio::test]
async fn a_write_after_close_is_dropped_without_a_connection() {
    let broker = FakeBroker::start(Reply::Ack).await;
    let (w, m) = writer_to(broker.url(), bounds(), 64);
    let call = a_call();
    w.write(&call, 2_000).await;
    w.close(Instant::now() + SETTLE_WITHIN).await;
    w.write(&call, 2_000).await;
    assert_eq!(counts(&m), (1, 1));
    assert_eq!(m.cdr_drops(), [(CdrDrop::Closed, 1)]);
    assert_eq!(broker.count(|c| &c.accepted), 1, "no connection after the close");
    assert_eq!(broker.count(|c| &c.published), 1);
}

/// The production composition: a close whose deadline cuts a write waiting for
/// a window slot still counts every record handed to the buffer exactly once.
#[tokio::test]
async fn a_buffered_close_cutting_a_write_counts_every_record_once() {
    let broker = FakeBroker::start(Reply::Silent).await;
    let (w, m) = writer_to(broker.url(), CdrDeliveryBounds { window: 1, ..bounds() }, 64);
    let buf = BufferedCdrWriter::spawn(Arc::new(w), 16, m.clone());
    let call = a_call();
    for _ in 0..4 {
        buf.write(&call, 2_000).await;
    }
    // The first publish holds the only slot; the second write waits for it.
    published(&broker, 1).await;
    let t0 = Instant::now();
    buf.close(t0 + 100 * MS).await;
    assert_eq!(counts(&m), (0, 4), "(written, dropped) once each");
    let cut = [(CdrDrop::CloseDeadline, 4)];
    assert_eq!(m.cdr_drops(), cut, "the unconfirmed, the cut write and the two queued");
    assert!(t0.elapsed() < bounds().publish_timeout, "cut at the close deadline");
}
