//! The port's commands against the scripted relay: the opening pair, its
//! offer listing every static audio type and every dynamic number, a far
//! address of each side, a session not held, a release and its report, the
//! relay's silence at an opening and at a command, the cookie of a retry,
//! and a list.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::time::Duration;

use b2bua::anchor::{
    AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, AnchorSideId, Answer, Direction, Far,
    Open, Release, SessionReport, SideReport, Tally, Unreachable,
};
use media_relay_rtpengine::{Count, Queried, Settings, Statistics, TagStatistics};

use crate::relay::{at, described, s, Bench, Received, BIND, CONTROL, MEDIA, OK, UNKNOWN};
use crate::statistics::{reply, stream, tag};

const SESSION: &str = "example-1";

fn far(side: AnchorSideId, rtp: &str) -> AnchorCommand {
    AnchorCommand::Far(Far::new(SESSION, side, at(rtp), None, Direction::SendRecv))
}

/// The opening of [`SESSION`], answered ports 41234 facing the callee and
/// 43210 facing the caller; the two requests read.
async fn opened(bench: &Bench) -> (AnchorGrant, Received, Received) {
    let port = bench.port.clone();
    let open = tokio::spawn(async move { port.open(&Open::new(SESSION, "pair-1")).await });
    let offer = bench.next().await;
    bench.reply(&offer, &described(41234)).await;
    let answer = bench.next().await;
    bench.reply(&answer, &described(43210)).await;
    (open.await.unwrap().unwrap(), offer, answer)
}

/// `command` sent and answered `reply`: the port's answer and the request.
async fn answered(bench: &Bench, command: AnchorCommand, reply: &str) -> (Answer, Received) {
    let port = bench.port.clone();
    let sent = tokio::spawn(async move { port.send(&command).await });
    let request = bench.next().await;
    bench.reply(&request, reply).await;
    (sent.await.unwrap().unwrap(), request)
}

/// `command` sent and never answered: the port's answer and every request
/// it sent.
async fn unanswered(
    bench: &Bench,
    command: AnchorCommand,
) -> (Result<Answer, Unreachable>, Vec<Received>) {
    let answer = bench.port.send(&command).await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    (answer, bench.drained())
}

#[tokio::test(start_paused = true)]
async fn an_opening_offers_every_audio_type_then_answers_the_placeholder_its_grant_their_ports_at_the_media_address(
) {
    let bench = Bench::new().await;
    let (grant, offer, answer) = opened(&bench).await;
    assert_eq!(
        grant,
        AnchorGrant {
            caller: SocketAddr::new(MEDIA, 43210),
            callee: SocketAddr::new(MEDIA, 41234)
        }
    );
    assert_eq!(offer.command(), "offer");
    assert_eq!(offer.text("call-id").as_deref(), Some(SESSION));
    assert_eq!(offer.text("from-tag").as_deref(), Some("caller"));
    assert_eq!(offer.texts("replace"), Some(vec!["zero address".to_owned()]));
    assert_eq!(offer.texts("direction"), None);
    let offered = offer.text("sdp").unwrap();
    assert!(
        offered.ends_with(
            "c=IN IP4 0.0.0.0\r\nt=0 0\r\nm=audio 9 RTP/AVP 0 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 \
             96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113 114 115 116 117 \
             118 119 120 121 122 123 124 125 126 127\r\n"
        ),
        "{offered}"
    );
    assert!(!offered.contains("a=rtpmap"), "{offered}");
    let answered = answer.text("sdp").unwrap();
    assert!(
        answered.ends_with(
            "c=IN IP4 0.0.0.0\r\nt=0 0\r\nm=audio 9 RTP/AVP 0 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18\r\n"
        ),
        "{answered}"
    );
    assert_eq!(answer.command(), "answer");
    assert_eq!(
        (answer.text("from-tag"), answer.text("to-tag")),
        (Some("caller".into()), Some("callee".into()))
    );
    for request in [&offer, &answer] {
        assert_eq!(request.src, at(BIND));
        assert_eq!(
            request.texts("flags"),
            Some(vec!["port latching".into(), "strict source".into()])
        );
        assert_eq!(request.text("endpoint-learning").as_deref(), Some("off"));
    }
    assert_ne!(offer.cookie(), answer.cookie());
    assert_eq!(bench.port.counters().granted, 1);
}

#[tokio::test(start_paused = true)]
async fn an_opening_reads_its_port_from_a_reply_that_maps_each_offered_dynamic_type_with_no_name() {
    let bench = Bench::new().await;
    let port = bench.port.clone();
    let open = tokio::spawn(async move { port.open(&Open::new(SESSION, "pair-1")).await });
    let offer = bench.next().await;
    let sdp =
        "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\nm=audio 41234 RTP/AVP 0 18 96 127\r\n\
               c=IN IP4 192.0.2.10\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:18 G729/8000\r\n\
               a=rtpmap:96 /0\r\na=rtpmap:127 /0\r\na=sendonly\r\na=rtcp:41235\r\n";
    bench.reply(&offer, &format!("d{}{}{}{}e", s("sdp"), s(sdp), s("result"), s("ok"))).await;
    let answer = bench.next().await;
    bench.reply(&answer, &described(43210)).await;
    let grant = open.await.unwrap().unwrap();
    assert_eq!(grant.callee, SocketAddr::new(MEDIA, 41234));
    assert_eq!(bench.port.counters().granted, 1);
}

#[tokio::test(start_paused = true)]
async fn an_opening_naming_interfaces_states_both_and_grants_each_sides_address() {
    let settings = Settings::new("pair-1", at(CONTROL), at(BIND), "node-a", "main", MEDIA)
        .with_interface("outer", "192.0.2.77".parse().unwrap());
    let bench = Bench::with(settings).await;
    let port = bench.port.clone();
    let open = tokio::spawn(async move {
        let mut open = Open::new(SESSION, "pair-1");
        open.callee.interface = Some("outer".into());
        port.open(&open).await
    });
    let offer = bench.next().await;
    assert_eq!(offer.texts("direction"), Some(vec!["main".into(), "outer".into()]));
    bench.reply(&offer, &described(41234)).await;
    let answer = bench.next().await;
    bench.reply(&answer, &described(43210)).await;
    let grant = open.await.unwrap().unwrap();
    assert_eq!(grant.callee, at("192.0.2.77:41234"));
    assert_eq!(grant.caller, at("198.51.100.7:43210"));
}

#[tokio::test(start_paused = true)]
async fn an_opening_naming_an_interface_on_each_side_states_each_on_its_side_and_grants_each_sides_address(
) {
    let settings = Settings::new("pair-1", at(CONTROL), at(BIND), "node-a", "main", MEDIA)
        .with_interface("inner", "192.0.2.66".parse().unwrap())
        .with_interface("outer", "192.0.2.77".parse().unwrap());
    let bench = Bench::with(settings).await;
    let port = bench.port.clone();
    let open = tokio::spawn(async move {
        let mut open = Open::new(SESSION, "pair-1");
        open.caller.interface = Some("inner".into());
        open.callee.interface = Some("outer".into());
        port.open(&open).await
    });
    let offer = bench.next().await;
    assert_eq!(offer.texts("direction"), Some(vec!["inner".into(), "outer".into()]));
    bench.reply(&offer, &described(41234)).await;
    let answer = bench.next().await;
    assert_eq!(answer.texts("direction"), None, "the answer states no interface");
    bench.reply(&answer, &described(43210)).await;
    let grant = open.await.unwrap().unwrap();
    assert_eq!(grant.caller, at("192.0.2.66:43210"));
    assert_eq!(grant.callee, at("192.0.2.77:41234"));
}

#[tokio::test(start_paused = true)]
async fn an_opening_naming_an_interface_with_no_media_address_is_refused_unsent() {
    let bench = Bench::new().await;
    let mut open = Open::new(SESSION, "pair-1");
    open.caller.interface = Some("nowhere".into());
    let refused = bench.port.open(&open).await;
    assert_eq!(refused, Err(AnchorRefused("interface \"nowhere\" has no media address".into())));
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(bench.drained().is_empty());
}

#[tokio::test(start_paused = true)]
async fn an_opening_the_relay_refuses_is_refused_with_its_reason() {
    let bench = Bench::new().await;
    let port = bench.port.clone();
    let open = tokio::spawn(async move { port.open(&Open::new(SESSION, "pair-1")).await });
    let offer = bench.next().await;
    bench.reply(&offer, "d6:result5:error12:error-reason16:Ran out of portse").await;
    let refused = open.await.unwrap();
    assert_eq!(refused.map_err(|e| e.0), Err("Ran out of ports".to_owned()));
}

#[tokio::test(start_paused = true)]
async fn a_silent_relay_leaves_an_opening_pending_after_its_retransmissions_and_a_late_reply_ends_it(
) {
    let bench = Bench::new().await;
    let port = bench.port.clone();
    let mut open = tokio::spawn(async move { port.open(&Open::new(SESSION, "pair-1")).await });
    let first = bench.next().await;
    let pending = tokio::time::timeout(Duration::from_secs(60), &mut open).await;
    assert!(pending.is_err(), "the opening ended on silence: {pending:?}");
    let sends = bench.drained();
    assert_eq!(sends.len(), 3, "the retransmissions after 100, 200 and 400 ms");
    assert!(sends.iter().all(|sent| sent.raw == first.raw));
    bench.reply(&first, &described(41234)).await;
    let answer = bench.next().await;
    bench.reply(&answer, &described(43210)).await;
    let grant = open.await.unwrap().unwrap();
    assert_eq!(grant.callee.port(), 41234);
    assert_eq!(bench.port.pending(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_far_address_of_the_callee_is_an_answer_from_the_caller_tag_and_the_callers_with_the_tags_swapped(
) {
    let bench = Bench::new().await;
    opened(&bench).await;
    let (taken, callee) =
        answered(&bench, far(AnchorSideId::Callee, "203.0.113.62:17000"), OK).await;
    assert_eq!(taken, Answer::Taken);
    assert_eq!(callee.command(), "answer");
    assert_eq!(
        (callee.text("from-tag"), callee.text("to-tag")),
        (Some("caller".into()), Some("callee".into()))
    );
    let sdp = callee.text("sdp").unwrap();
    assert!(
        sdp.contains("c=IN IP4 203.0.113.62\r\nt=0 0\r\nm=audio 17000 RTP/AVP 0 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18\r\na=sendrecv"),
        "{sdp}"
    );
    assert!(!sdp.contains("a=rtcp"), "{sdp}");
    assert_eq!(callee.texts("replace"), None);
    let (taken, caller) =
        answered(&bench, far(AnchorSideId::Caller, "203.0.113.61:16000"), OK).await;
    assert_eq!(taken, Answer::Taken);
    assert_eq!(
        (caller.text("from-tag"), caller.text("to-tag")),
        (Some("callee".into()), Some("caller".into()))
    );
    assert!(caller
        .text("sdp")
        .unwrap()
        .contains("m=audio 16000 RTP/AVP 0 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18\r\n"));
    for request in [&callee, &caller] {
        assert_eq!(
            request.texts("flags"),
            Some(vec!["port latching".into(), "strict source".into()])
        );
        assert_eq!(request.text("endpoint-learning").as_deref(), Some("off"));
    }
}

#[tokio::test(start_paused = true)]
async fn a_far_address_of_a_session_the_relay_does_not_hold_is_not_held() {
    let bench = Bench::new().await;
    let (answer, _) =
        answered(&bench, far(AnchorSideId::Caller, "203.0.113.61:16000"), UNKNOWN).await;
    assert_eq!(answer, Answer::NotHeld);
    let other = "d6:result5:error12:error-reason28:Invalid dialogue associatione";
    let (answer, _) =
        answered(&bench, far(AnchorSideId::Callee, "203.0.113.62:17000"), other).await;
    assert_eq!(answer, Answer::Refused("Invalid dialogue association".to_owned()));
}

#[tokio::test(start_paused = true)]
async fn a_release_is_a_delete_at_once_answered_with_each_sides_report_from_its_own_tag() {
    let bench = Bench::new().await;
    let tags = [
        tag("caller", &[stream((19, 1919), (29, 2929)), stream((37, 3737), (47, 4747))]),
        tag("callee", &[stream((53, 5353), (83, 8383))]),
    ];
    let release = AnchorCommand::Release(Release::new(SESSION));
    let (answer, delete) = answered(&bench, release, &reply(&tags, &[])).await;
    assert_eq!(delete.command(), "delete");
    assert_eq!(delete.text("from-tag").as_deref(), Some("caller"));
    assert_eq!(delete.int("delete delay"), Some(0));
    let side = |received: (u64, u64), sent: (u64, u64)| SideReport {
        received: Tally { packets: received.0, bytes: received.1 },
        sent: Tally { packets: sent.0, bytes: sent.1 },
    };
    assert_eq!(
        answer,
        Answer::Released(SessionReport {
            caller: Some(side((56, 5656), (76, 7676))),
            callee: Some(side((53, 5353), (83, 8383))),
        })
    );
    assert_eq!(bench.port.counters().released, 1);
}

#[tokio::test(start_paused = true)]
async fn a_release_answered_ok_with_no_statistics_and_no_warning_is_released_with_no_report() {
    let bench = Bench::new().await;
    let (answer, _) = answered(&bench, AnchorCommand::Release(Release::new(SESSION)), OK).await;
    assert_eq!(answer, Answer::Released(SessionReport::default()));
    let counters = bench.port.counters();
    assert_eq!((counters.released, counters.refused, counters.reports_unread), (1, 0, 0));
}

#[tokio::test(start_paused = true)]
async fn a_release_of_a_session_not_held_is_not_held() {
    let bench = Bench::new().await;
    let reply = "d7:warning38:Call-ID not found or tags didn't match6:result2:oke";
    let (answer, _) = answered(&bench, AnchorCommand::Release(Release::new(SESSION)), reply).await;
    assert_eq!(answer, Answer::NotHeld);
}

#[tokio::test(start_paused = true)]
async fn a_silent_relay_makes_a_command_unreachable_after_its_retransmissions_under_one_cookie() {
    let bench = Bench::new().await;
    let started = tokio::time::Instant::now();
    let (answer, sends) = unanswered(&bench, far(AnchorSideId::Callee, "203.0.113.62:17000")).await;
    assert!(answer.is_err(), "{answer:?}");
    assert_eq!(started.elapsed().as_millis(), 910);
    assert_eq!(sends.len(), 4);
    assert_eq!(sends.iter().map(Received::cookie).collect::<BTreeSet<_>>().len(), 1);
    assert_eq!(bench.port.pending(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_retry_of_an_equal_command_reuses_its_cookie_and_a_b_a_mints_three() {
    let bench = Bench::new().await;
    let a = || far(AnchorSideId::Caller, "203.0.113.61:16000");
    let b = || far(AnchorSideId::Caller, "203.0.113.64:16100");
    let (_, first) = unanswered(&bench, a()).await;
    let (taken, retry) = answered(&bench, a(), OK).await;
    assert_eq!(taken, Answer::Taken);
    assert_eq!(retry.cookie(), first[0].cookie());
    let mut cookies = BTreeSet::new();
    for command in [a(), b(), a()] {
        let (_, sends) = unanswered(&bench, command).await;
        cookies.insert(sends[0].cookie());
    }
    assert_eq!(cookies.len(), 3);
    assert!(!cookies.contains(&first[0].cookie()), "a settled command's cookie is not reused");
}

#[tokio::test(start_paused = true)]
async fn after_an_opening_a_far_address_equal_to_one_unsettled_is_sent_under_a_new_cookie() {
    let bench = Bench::new().await;
    let (_, before) = unanswered(&bench, far(AnchorSideId::Callee, "203.0.113.62:17000")).await;
    opened(&bench).await;
    let (_, after) = answered(&bench, far(AnchorSideId::Callee, "203.0.113.62:17000"), OK).await;
    assert_ne!(after.cookie(), before[0].cookie());
}

#[tokio::test(start_paused = true)]
async fn a_reply_from_another_address_or_another_port_of_the_relays_address_is_dropped_and_counted()
{
    let bench = Bench::new().await;
    let port = bench.port.clone();
    let sent =
        tokio::spawn(
            async move { port.send(&far(AnchorSideId::Callee, "203.0.113.62:17000")).await },
        );
    let request = bench.next().await;
    let forged = rtpengine_ng::frame::write(&request.cookie(), OK.as_bytes());
    for source in ["198.51.100.66:12000", "198.51.100.7:12001"] {
        let stranger = bench.net.bind_udp(sip_net::BindUdpOpts::new(at(source), 8)).await.unwrap();
        stranger.send_to(&forged, request.src).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(bench.port.counters().foreign, 2);
    bench.reply(&request, UNKNOWN).await;
    assert_eq!(sent.await.unwrap(), Ok(Answer::NotHeld));
}

#[tokio::test(start_paused = true)]
async fn a_list_is_its_names_and_a_list_as_long_as_its_limit_is_unreachable() {
    let mut settings = Settings::new("pair-1", at(CONTROL), at(BIND), "node-a", "main", MEDIA);
    settings.list_limit = 3;
    let bench = Bench::with(settings).await;
    let port = bench.port.clone();
    let listed = tokio::spawn(async move { port.list().await });
    let list = bench.next().await;
    assert_eq!((list.command(), list.int("limit")), ("list".to_owned(), Some(3)));
    bench.reply(&list, "d5:callsl9:example-19:example-2e6:result2:oke").await;
    let names = listed.await.unwrap().unwrap();
    assert_eq!(names, BTreeSet::from(["example-1".to_owned(), "example-2".to_owned()]));
    let port = bench.port.clone();
    let listed = tokio::spawn(async move { port.list().await });
    let list = bench.next().await;
    bench.reply(&list, "d5:callsl9:example-19:example-29:example-3e6:result2:oke").await;
    assert!(listed.await.unwrap().is_err());
    assert_eq!(bench.port.counters().lists_cut, 1);
}

#[tokio::test(start_paused = true)]
async fn a_query_finds_a_session_held_or_gone() {
    let bench = Bench::new().await;
    let port = bench.port.clone();
    let queried = tokio::spawn(async move { port.query(SESSION).await });
    let query = bench.next().await;
    assert_eq!(query.command(), "query");
    bench.reply(&query, UNKNOWN).await;
    assert_eq!(queried.await.unwrap(), Ok(Queried::Gone));
    let port = bench.port.clone();
    let queried = tokio::spawn(async move { port.query(SESSION).await });
    let query = bench.next().await;
    let tags = [tag("caller", &[stream((19, 1919), (29, 2929))])];
    bench.reply(&query, &reply(&tags, &[])).await;
    let caller = TagStatistics {
        received: Count { packets: 19, bytes: 1919 },
        sent: Count { packets: 29, bytes: 2929 },
        errors: 0,
        last_packet: Some(1_600_000_123),
    };
    let held = Statistics { caller: Some(caller), callee: None };
    assert_eq!(queried.await.unwrap(), Ok(Queried::Held(held)));
}
