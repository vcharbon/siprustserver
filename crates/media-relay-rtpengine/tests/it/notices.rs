//! The listener of the relay's callbacks, a callback scripted as the relay
//! writes it and the relay's answer to each `query` scripted, on the
//! paused clock: every request is answered `200` with an empty body at
//! once, a callback is taken only from a listed source, by `POST` to the
//! callback path, its body the frame; each one taken is confirmed by a
//! `query`, and delivered only when the relay holds the session no more.
//!
//! The transport states the peer's address only on real sockets: these
//! tests hand it to [`NoticeListener::hear`] as the transport does, and
//! `notices_served` holds the transport's own path.

use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::time::Duration;

use b2bua::anchor::{notice_channel, NoticeInbox, NoticeSender};
use http_net::{HttpRequest, HttpResponse, HttpTransport};
use http_net_testkit::SimulatedHttpNetwork;
use media_relay_rtpengine::{NoticeCounters, NoticeListener, NoticeSettings, StartError, MAX_NAME};

use crate::relay::{at, Bench, Received, UNKNOWN};

/// Where the listener binds.
pub const LISTEN: &str = "198.51.100.1:8090";
/// The callback path.
pub const PATH: &str = "/RPC2";
/// The relay host's address on its route to the listener.
pub const SOURCE: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 7));

const SESSION: &str = "w1|7f3c91@host.example.net|9921#q2w8e5r1";

/// The body the relay writes for `session`.
pub fn teardown(session: &str) -> Vec<u8> {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><methodCall><methodName>teardown</methodName>\
         <params><param><value><string>{session}</string></value></param></params></methodCall>"
    )
    .into_bytes()
}

/// The relay's callback for `session`, as the transport hands it over.
pub fn callback(session: &str) -> HttpRequest {
    HttpRequest::post(PATH, teardown(session)).header("content-type", "text/xml")
}

/// The relay host's address, at a port of its own.
fn from_relay() -> Option<SocketAddr> {
    Some(SocketAddr::new(SOURCE, 40_321))
}

/// The bound of the worker's inbox in these tests.
const INBOX: usize = 16;

/// The port toward a scripted relay, its listener on a simulated fabric,
/// the worker's inbox, kept so a notice confirmed enters it, and a sender
/// of the test's own into that inbox, that reads how full it is.
struct Heard {
    bench: Bench,
    listener: NoticeListener,
    _inbox: NoticeInbox,
    probe: NoticeSender,
}

impl Heard {
    async fn new() -> Heard {
        Heard::with(NoticeSettings::new(at(LISTEN), PATH, SOURCE)).await
    }

    async fn with(settings: NoticeSettings) -> Heard {
        let bench = Bench::new().await;
        let http = SimulatedHttpNetwork::new();
        let (sender, inbox) = notice_channel(NonZeroUsize::new(INBOX).unwrap());
        let probe = sender.clone();
        let listener = NoticeListener::start(bench.port.clone(), settings, &http, sender);
        let listener = listener.await.unwrap();
        Heard { bench, listener, _inbox: inbox, probe }
    }

    /// The notices the listener delivered into the inbox, read by filling
    /// what room it has left with the test's own; the last read of a test.
    fn delivered(&self) -> usize {
        let room = (0..=INBOX).take_while(|_| self.probe.gone("probe#filler").is_ok()).count();
        INBOX - room
    }

    /// `request` from `peer` heard, its answer asserted the empty `200`,
    /// given at once.
    fn hear(&self, peer: Option<SocketAddr>, request: &HttpRequest) {
        let before = tokio::time::Instant::now();
        let answer = self.listener.hear(peer, request);
        assert_eq!(answer, HttpResponse::status(200));
        assert!(answer.body.is_empty() && answer.headers.is_empty());
        assert_eq!(before.elapsed(), Duration::ZERO, "answered at once");
    }

    /// The next request the port sends, asserted the `query` of `session`.
    async fn query_of(&self, session: &str) -> Received {
        let query = self.bench.next().await;
        assert_eq!(query.command(), "query");
        assert_eq!(query.text("call-id").as_deref(), Some(session));
        query
    }

    /// Time enough for every reply to land and be counted.
    async fn settled(&self) -> NoticeCounters {
        tokio::time::sleep(Duration::from_millis(10)).await;
        self.listener.counters()
    }
}

#[tokio::test(start_paused = true)]
async fn a_callback_whose_session_the_relay_holds_no_more_is_confirmed_and_delivered() {
    let heard = Heard::new().await;
    heard.hear(from_relay(), &callback(SESSION));
    let query = heard.query_of(SESSION).await;
    heard.bench.reply(&query, UNKNOWN).await;
    let counters = heard.settled().await;
    let expected = NoticeCounters { queued: 1, confirmed: 1, ..NoticeCounters::default() };
    assert_eq!(counters, expected);
    assert_eq!(heard.delivered(), 1, "the notice is in the inbox");
}

/// The longest session name the port states: an ordinal of the cookie's
/// longest tag, a Call-ID and a From-tag each as long as a header line of
/// the first-ingress bound (8,192 bytes) leaves it, and a mark.
pub fn longest_session() -> String {
    let ordinal = "o".repeat(rtpengine_ng::cookie::MAX_TAG);
    let call_id = "c".repeat(8_192 - "i: ".len());
    let from_tag = "t".repeat(8_192 - "f: ;tag=".len());
    let mark = "m".repeat(16);
    format!("{ordinal}|{call_id}|{from_tag}#{mark}")
}

#[tokio::test(start_paused = true)]
async fn a_callback_naming_the_longest_session_the_port_states_is_confirmed_and_delivered() {
    let heard = Heard::new().await;
    let session = longest_session();
    assert_eq!(session.len(), MAX_NAME);
    heard.hear(from_relay(), &callback(&session));
    let query = heard.query_of(&session).await;
    heard.bench.reply(&query, UNKNOWN).await;
    let counters = heard.settled().await;
    let expected = NoticeCounters { queued: 1, confirmed: 1, ..NoticeCounters::default() };
    assert_eq!(counters, expected);
    assert!(NoticeSettings::LIMITS.max_body_bytes >= callback(&session).body.len());
}

#[tokio::test(start_paused = true)]
async fn a_callback_whose_session_the_relay_still_holds_is_dropped() {
    let heard = Heard::new().await;
    heard.hear(from_relay(), &callback(SESSION));
    let query = heard.query_of(SESSION).await;
    heard.bench.reply(&query, "d6:result2:ok4:tagsdee").await;
    let counters = heard.settled().await;
    assert_eq!(counters, NoticeCounters { queued: 1, held: 1, ..NoticeCounters::default() });
    assert_eq!(heard.delivered(), 0, "nothing in the inbox");
}

#[tokio::test(start_paused = true)]
async fn a_callback_whose_query_is_refused_or_unanswered_is_dropped() {
    let heard = Heard::new().await;
    heard.hear(from_relay(), &callback(SESSION));
    let query = heard.query_of(SESSION).await;
    heard.bench.reply(&query, "d6:result5:error12:error-reason7:Overloade").await;
    heard.hear(from_relay(), &callback(SESSION));
    heard.query_of(SESSION).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let counters = heard.settled().await;
    assert_eq!(counters, NoticeCounters { queued: 2, unanswered: 2, ..NoticeCounters::default() });
    assert_eq!(heard.delivered(), 0, "nothing in the inbox");
}

#[tokio::test(start_paused = true)]
async fn each_callback_of_one_session_is_confirmed_and_delivered() {
    let heard = Heard::new().await;
    for _ in 0..3 {
        heard.hear(from_relay(), &callback(SESSION));
    }
    for _ in 0..3 {
        let query = heard.query_of(SESSION).await;
        heard.bench.reply(&query, UNKNOWN).await;
    }
    let counters = heard.settled().await;
    let expected = NoticeCounters { queued: 3, confirmed: 3, ..NoticeCounters::default() };
    assert_eq!(counters, expected);
    assert_eq!(heard.delivered(), 3, "each one in the inbox");
}

#[tokio::test(start_paused = true)]
async fn a_callback_from_an_address_not_listed_or_not_stated_is_dropped_unasked() {
    let heard = Heard::new().await;
    heard.hear(Some(at("192.0.2.66:40321")), &callback(SESSION));
    heard.hear(None, &callback(SESSION));
    let counters = heard.settled().await;
    assert_eq!(counters, NoticeCounters { foreign: 2, ..NoticeCounters::default() });
    assert!(heard.bench.drained().is_empty(), "no query sent");
}

#[tokio::test(start_paused = true)]
async fn a_source_listed_is_known_in_its_ipv4_mapped_form_and_a_second_source_too() {
    let settings =
        NoticeSettings::new(at(LISTEN), PATH, SOURCE).with_source([203, 0, 113, 5].into());
    let heard = Heard::with(settings).await;
    let mapped: IpAddr = "::ffff:198.51.100.7".parse().unwrap();
    heard.hear(Some(SocketAddr::new(mapped, 40_000)), &callback(SESSION));
    heard.hear(Some(at("203.0.113.5:40001")), &callback(SESSION));
    for _ in 0..2 {
        let query = heard.query_of(SESSION).await;
        heard.bench.reply(&query, UNKNOWN).await;
    }
    let counters = heard.settled().await;
    assert_eq!((counters.foreign, counters.confirmed), (0, 2));
}

#[tokio::test(start_paused = true)]
async fn a_request_of_another_method_or_to_another_path_is_dropped_unasked() {
    let heard = Heard::new().await;
    let get = HttpRequest { method: "GET".into(), ..callback(SESSION) };
    heard.hear(from_relay(), &get);
    heard.hear(from_relay(), &HttpRequest { path: "/RPC2?x=1".into(), ..callback(SESSION) });
    heard.hear(from_relay(), &HttpRequest { path: "/".into(), ..callback(SESSION) });
    let counters = heard.settled().await;
    assert_eq!(counters, NoticeCounters { misrouted: 3, ..NoticeCounters::default() });
    assert!(heard.bench.drained().is_empty(), "no query sent");
}

#[tokio::test(start_paused = true)]
async fn a_body_that_is_not_the_frame_or_names_too_long_a_session_is_dropped_unasked() {
    let heard = Heard::new().await;
    let unframed = HttpRequest::post(PATH, b"<methodCall/>".to_vec());
    heard.hear(from_relay(), &unframed);
    heard.hear(from_relay(), &callback(&"n".repeat(MAX_NAME + 1)));
    heard.hear(from_relay(), &callback(""));
    let counters = heard.settled().await;
    assert_eq!(counters, NoticeCounters { unreadable: 3, ..NoticeCounters::default() });
    assert!(heard.bench.drained().is_empty(), "no query sent");
}

/// The relay leaves the first query unanswered. Its callback's query is in
/// flight, the second waits in the queue of one, the third finds it full:
/// dropped and counted, and answered at once all the same. Once the first
/// query gives up, the second name is asked. The verdict depends on the
/// paused current-thread runtime, where reading the first query lets the
/// confirmation task take the first name before the second is heard.
#[tokio::test(start_paused = true)]
async fn a_callback_past_the_confirmation_queue_is_dropped_and_counted() {
    let settings = NoticeSettings { queue_max: 1, ..NoticeSettings::new(at(LISTEN), PATH, SOURCE) };
    let heard = Heard::with(settings).await;
    heard.hear(from_relay(), &callback("w1|a@h|t#k1"));
    heard.query_of("w1|a@h|t#k1").await;
    heard.hear(from_relay(), &callback("w1|b@h|t#k2"));
    heard.hear(from_relay(), &callback("w1|c@h|t#k3"));
    let counters = heard.listener.counters();
    assert_eq!((counters.queued, counters.unqueued), (2, 1));
    tokio::time::sleep(Duration::from_millis(950)).await;
    let named = |request: &Received| request.text("call-id").as_deref() == Some("w1|b@h|t#k2");
    let sent = heard.bench.drained();
    let second = sent.iter().find(|request| named(request)).expect("the second name's query");
    heard.bench.reply(second, UNKNOWN).await;
    let counters = heard.settled().await;
    assert_eq!((counters.unanswered, counters.confirmed), (1, 1));
}

#[tokio::test(start_paused = true)]
async fn the_listener_is_served_at_its_address_and_answers_a_request_the_fabric_carries() {
    let bench = Bench::new().await;
    let http = SimulatedHttpNetwork::new();
    let (sender, _inbox) = notice_channel(NonZeroUsize::new(16).unwrap());
    let settings = NoticeSettings::new(at(LISTEN), PATH, SOURCE);
    let listener =
        NoticeListener::start(bench.port.clone(), settings, &http, sender).await.unwrap();
    assert_eq!(listener.local_addr(), at(LISTEN));
    let answer = http.request(at(LISTEN), callback(SESSION)).await.unwrap();
    assert_eq!(answer, HttpResponse::status(200));
    let counters = listener.counters();
    assert_eq!(counters, NoticeCounters { foreign: 1, ..NoticeCounters::default() });
}

#[tokio::test(start_paused = true)]
async fn settings_that_cannot_listen_and_an_address_taken_refuse_the_start() {
    let bench = Bench::new().await;
    let http = SimulatedHttpNetwork::new();
    let start = |settings: NoticeSettings| {
        let (sender, _inbox) = notice_channel(NonZeroUsize::new(16).unwrap());
        NoticeListener::start(bench.port.clone(), settings, &http, sender)
    };
    let base = NoticeSettings::new(at(LISTEN), PATH, SOURCE);
    let refused = start(NoticeSettings { path: "RPC2".into(), ..base.clone() }).await.err();
    let expected = "the callback path \"RPC2\" is not '/' and visible ASCII after it";
    assert!(matches!(&refused, Some(StartError::Settings(why)) if why == expected), "{refused:?}");
    let unlisted = NoticeSettings { sources: Default::default(), queue_max: 0, ..base.clone() };
    let refused = start(unlisted).await.err();
    let expected = "no callback source is listed; the confirmation queue's bound is zero";
    assert!(matches!(&refused, Some(StartError::Settings(why)) if why == expected), "{refused:?}");
    let unspecified = base.clone().with_source(IpAddr::from([0, 0, 0, 0]));
    assert_eq!(unspecified.refusal().as_deref(), Some("a callback source is unspecified"));
    let _first = start(base.clone()).await.unwrap();
    let taken = start(base).await.err();
    assert!(matches!(&taken, Some(StartError::Listen(why)) if why.contains(LISTEN)), "{taken:?}");
}
