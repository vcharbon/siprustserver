//! What an opening counts and what it answers a reply that does not read:
//! a session granted once is one grant however often it is opened again
//! while held; an opening whose reply frames but is no reply of it stays
//! pending and is counted, as the relay's silence does, so the engine's
//! breaker sees a relay that does not answer.

use std::time::Duration;

use b2bua::anchor::{AnchorCommand, AnchorPort, Open, Release};
use media_relay_rtpengine::Settings;

use crate::relay::{at, described, Bench, BIND, CONTROL, MEDIA};

const SESSION: &str = "example-1";

async fn open(bench: &Bench, session: &'static str) {
    let port = bench.port.clone();
    let open = tokio::spawn(async move { port.open(&Open::new(session, "pair-1")).await });
    let offer = bench.next().await;
    bench.reply(&offer, &described(41234)).await;
    let answer = bench.next().await;
    bench.reply(&answer, &described(43210)).await;
    open.await.unwrap().unwrap();
}

async fn release(bench: &Bench, session: &'static str) {
    let port = bench.port.clone();
    let release = AnchorCommand::Release(Release::new(session));
    let sent = tokio::spawn(async move { port.send(&release).await });
    let delete = bench.next().await;
    bench.reply(&delete, "d4:tagsde6:result2:oke").await;
    sent.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_session_opened_again_while_held_is_one_grant_and_one_opened_after_its_release_another() {
    let bench = Bench::new().await;
    open(&bench, SESSION).await;
    open(&bench, SESSION).await;
    open(&bench, "example-2").await;
    assert_eq!(bench.port.counters().granted, 2);
    release(&bench, SESSION).await;
    open(&bench, SESSION).await;
    let probe = {
        let port = bench.port.clone();
        let probe = tokio::spawn(async move { port.probe().await });
        let list = bench.next().await;
        bench.reply(&list, "d5:callsl9:example-19:example-2e6:result2:oke").await;
        probe.await.unwrap().unwrap()
    };
    assert_eq!((probe.granted, probe.released), (3, 1));
}

#[tokio::test(start_paused = true)]
async fn the_sessions_remembered_granted_are_bounded_and_the_oldest_forgotten_counts_again() {
    let mut settings = Settings::new("pair-1", at(CONTROL), at(BIND), "node-a", "main", MEDIA);
    settings.granted_max = 2;
    let bench = Bench::with(settings).await;
    for session in ["example-1", "example-2", "example-3", "example-2", "example-1"] {
        open(&bench, session).await;
    }
    assert_eq!(bench.port.counters().granted, 4);
}

#[tokio::test(start_paused = true)]
async fn an_opening_whose_reply_frames_but_is_no_reply_of_it_stays_pending_and_is_counted() {
    let bench = Bench::new().await;
    let unreadable = ["d6:resulti1ee", "d6:result2:oke", "d6:result4:ponge", "d6:result5:maybee"];
    for (n, reply) in unreadable.iter().enumerate() {
        let port = bench.port.clone();
        let mut opening =
            tokio::spawn(async move { port.open(&Open::new(SESSION, "pair-1")).await });
        let offer = bench.next().await;
        bench.reply(&offer, reply).await;
        let pending = tokio::time::timeout(Duration::from_secs(60), &mut opening).await;
        assert!(pending.is_err(), "{reply}: the opening ended: {pending:?}");
        assert_eq!(bench.port.counters().unreadable, n as u64 + 1, "{reply}");
        opening.abort();
        bench.drained();
    }
    let port = bench.port.clone();
    let mut opening = tokio::spawn(async move { port.open(&Open::new(SESSION, "pair-1")).await });
    let offer = bench.next().await;
    bench.reply(&offer, &described(41234)).await;
    let answer = bench.next().await;
    bench.reply(&answer, "d6:result2:oke").await;
    let pending = tokio::time::timeout(Duration::from_secs(60), &mut opening).await;
    assert!(pending.is_err(), "an answer step that does not read ended it: {pending:?}");
    let counters = bench.port.counters();
    assert_eq!((counters.unreadable, counters.granted), (5, 0));
    opening.abort();
    tokio::task::yield_now().await;
    assert_eq!(bench.port.pending(), 0);
}
