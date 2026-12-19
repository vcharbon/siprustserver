//! The cookie a command is sent under across openings, releases and time:
//! a command sent before an opening, or before a release, is sent after it
//! under a new cookie, so the relay applies it rather than answer it from
//! its cache; a repeated opening is followed by both far addresses sent
//! anew, as is a far address sent while an opening awaited its answer; an
//! unsettled command past the retry table's lifetime is a new one, and the
//! table holds no more than its bound. The default lifetime spans the
//! engine's default give-up horizon, within the relay's reply cache.

use std::time::Duration;

use b2bua::anchor::{
    AnchorCommand, AnchorPort, AnchorSideId, Answer, Direction, Far, Open, RelayBounds, Release,
};
use media_relay_rtpengine::{Settings, REPLY_CACHE};

use crate::relay::{at, described, Bench, Received, BIND, CONTROL, MEDIA, OK, UNKNOWN};

const SESSION: &str = "example-1";

fn far(side: AnchorSideId, rtp: &str) -> AnchorCommand {
    AnchorCommand::Far(Far::new(SESSION, side, at(rtp), None, Direction::SendRecv))
}

fn callee() -> AnchorCommand {
    far(AnchorSideId::Callee, "203.0.113.62:17000")
}

fn caller() -> AnchorCommand {
    far(AnchorSideId::Caller, "203.0.113.61:16000")
}

/// `command` sent and never answered: the first request it sent.
async fn unanswered(bench: &Bench, command: AnchorCommand) -> Received {
    let answer = bench.port.send(&command).await;
    assert!(answer.is_err(), "{answer:?}");
    bench.drained().remove(0)
}

/// `command` sent and answered `reply`: the port's answer and the request.
async fn answered(bench: &Bench, command: AnchorCommand, reply: &str) -> (Answer, Received) {
    let port = bench.port.clone();
    let sent = tokio::spawn(async move { port.send(&command).await });
    let request = bench.next().await;
    bench.reply(&request, reply).await;
    (sent.await.unwrap().unwrap(), request)
}

async fn opened(bench: &Bench) {
    let port = bench.port.clone();
    let open = tokio::spawn(async move { port.open(&Open::new(SESSION, "pair-1")).await });
    let offer = bench.next().await;
    bench.reply(&offer, &described(41234)).await;
    let answer = bench.next().await;
    bench.reply(&answer, &described(43210)).await;
    open.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn an_opening_pending_after_its_offer_leaves_a_far_sent_before_it_no_cookie_to_reuse() {
    let bench = Bench::new().await;
    let before = unanswered(&bench, callee()).await;
    let port = bench.port.clone();
    let mut open = tokio::spawn(async move { port.open(&Open::new(SESSION, "pair-1")).await });
    let offer = bench.next().await;
    bench.reply(&offer, &described(41234)).await;
    bench.next().await;
    let pending = tokio::time::timeout(Duration::from_secs(2), &mut open).await;
    assert!(pending.is_err(), "{pending:?}");
    bench.drained();
    let (taken, after) = answered(&bench, callee(), OK).await;
    assert_eq!(taken, Answer::Taken);
    assert_ne!(after.cookie(), before.cookie(), "the relay would answer it from its cache");
    open.abort();
}

#[tokio::test(start_paused = true)]
async fn after_a_release_a_far_equal_to_one_unsettled_is_sent_anew_and_found_not_held() {
    let bench = Bench::new().await;
    let before = unanswered(&bench, callee()).await;
    let released = "d4:tagsde6:result2:oke";
    let (answer, _) =
        answered(&bench, AnchorCommand::Release(Release::new(SESSION)), released).await;
    assert!(matches!(answer, Answer::Released(_)), "{answer:?}");
    let (answer, after) = answered(&bench, callee(), UNKNOWN).await;
    assert_ne!(after.cookie(), before.cookie(), "a cached Taken would hide the session gone");
    assert_eq!(answer, Answer::NotHeld);
}

#[tokio::test(start_paused = true)]
async fn a_repeated_opening_is_followed_by_both_far_addresses_sent_anew_and_taken() {
    let bench = Bench::new().await;
    opened(&bench).await;
    let (_, first_callee) = answered(&bench, callee(), OK).await;
    let (_, first_caller) = answered(&bench, caller(), OK).await;
    opened(&bench).await;
    let (taken_callee, callee_again) = answered(&bench, callee(), OK).await;
    let (taken_caller, caller_again) = answered(&bench, caller(), OK).await;
    assert_eq!((taken_callee, taken_caller), (Answer::Taken, Answer::Taken));
    assert_eq!(callee_again.text("sdp"), first_callee.text("sdp"));
    assert_eq!(caller_again.text("sdp"), first_caller.text("sdp"));
    assert_ne!(callee_again.cookie(), first_callee.cookie());
    assert_ne!(caller_again.cookie(), first_caller.cookie());
    assert_eq!(bench.port.retries(), 0);
}

#[tokio::test(start_paused = true)]
async fn an_unsettled_command_past_the_tables_lifetime_is_sent_under_a_new_cookie() {
    let bench = Bench::new().await;
    let first = unanswered(&bench, callee()).await;
    tokio::time::sleep(Duration::from_secs(35)).await;
    let retry = unanswered(&bench, callee()).await;
    assert_eq!(retry.cookie(), first.cookie(), "the queue's last retry, 36 s on at most");
    tokio::time::sleep(Duration::from_secs(4)).await;
    let late = unanswered(&bench, callee()).await;
    assert_ne!(late.cookie(), first.cookie());
    assert_eq!(bench.port.retries(), 1);
}

#[tokio::test(start_paused = true)]
async fn the_retry_table_holds_no_more_than_its_bound_and_lets_expired_entries_go() {
    let mut settings = Settings::new("pair-1", at(CONTROL), at(BIND), "node-a", "main", MEDIA);
    settings.retry_max = 3;
    let bench = Bench::with(settings).await;
    for n in 0..5 {
        let session = format!("example-{n}");
        let release = AnchorCommand::Release(Release::new(session));
        unanswered(&bench, release).await;
    }
    assert_eq!(bench.port.retries(), 3);
    tokio::time::sleep(Duration::from_secs(45)).await;
    unanswered(&bench, callee()).await;
    assert_eq!(bench.port.retries(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_far_sent_while_an_opening_awaits_its_answer_is_sent_after_the_grant_under_a_new_cookie()
{
    let bench = Bench::new().await;
    let port = bench.port.clone();
    let open = tokio::spawn(async move { port.open(&Open::new(SESSION, "pair-1")).await });
    let offer = bench.next().await;
    bench.reply(&offer, &described(41234)).await;
    let answer = bench.next().await;
    assert_eq!(answer.command(), "answer");
    let port = bench.port.clone();
    let during = tokio::spawn(async move { port.send(&callee()).await });
    let mut far = bench.next().await;
    for _ in 0..8 {
        if far.command() == "answer" && far.raw != answer.raw {
            break;
        }
        far = bench.next().await;
    }
    let unanswered = Err(b2bua::anchor::Unreachable("rtpengine did not answer".into()));
    assert_eq!(during.await.unwrap(), unanswered);
    bench.reply(&answer, &described(43210)).await;
    open.await.unwrap().unwrap();
    bench.drained();
    let (taken, after) = answered(&bench, callee(), OK).await;
    assert_eq!(taken, Answer::Taken);
    assert_ne!(after.cookie(), far.cookie(), "the grant set the sides back: a new cookie");
}

#[test]
fn the_default_cookie_lifetime_spans_the_engines_default_give_up_horizon_within_the_reply_cache() {
    let lifetime = Settings::new("pair-1", at(CONTROL), at(BIND), "node-a", "main", MEDIA);
    let lifetime = lifetime.retry_lifetime;
    assert!(lifetime >= RelayBounds::default().give_up_horizon(), "{lifetime:?}");
    assert!(lifetime <= REPLY_CACHE, "{lifetime:?}");
}
