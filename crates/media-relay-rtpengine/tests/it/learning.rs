//! A side's source, as the port states it to the relay: every `offer` and
//! `answer` carries the flags `port latching` and `strict source` and the
//! key `endpoint-learning`; the key is `heuristic` on each statement of a
//! learned side and `off` on every other message, the opening pair's
//! included. The relay keeps the key a side was last stated with and drops
//! the flags a message leaves out, so each message states all three.

use b2bua::anchor::{
    AnchorCommand, AnchorPort, AnchorSideId, Answer, Direction, Far, MediaSource, Open,
};

use crate::relay::{at, described, Bench, Received, OK};

const SESSION: &str = "example-1";

fn far(side: AnchorSideId, rtp: &str, source: MediaSource) -> AnchorCommand {
    let far = Far::new(SESSION, side, at(rtp), None, Direction::SendRecv).with_source(source);
    AnchorCommand::Far(far)
}

/// The opening of [`SESSION`]: its two requests.
async fn opened(bench: &Bench) -> [Received; 2] {
    let port = bench.port.clone();
    let open = tokio::spawn(async move { port.open(&Open::new(SESSION, "pair-1")).await });
    let offer = bench.next().await;
    bench.reply(&offer, &described(41234)).await;
    let answer = bench.next().await;
    bench.reply(&answer, &described(43210)).await;
    open.await.unwrap().unwrap();
    [offer, answer]
}

/// `command` sent and answered as taken: the request.
async fn stated(bench: &Bench, command: AnchorCommand) -> Received {
    let port = bench.port.clone();
    let sent = tokio::spawn(async move { port.send(&command).await });
    let request = bench.next().await;
    bench.reply(&request, OK).await;
    assert_eq!(sent.await.unwrap().unwrap(), Answer::Taken);
    request
}

/// The flags and the learning key `request` carries, and the side it states.
fn carried(request: &Received) -> (Option<Vec<String>>, Option<String>, Option<String>) {
    (request.texts("flags"), request.text("endpoint-learning"), request.text("to-tag"))
}

fn flags() -> Option<Vec<String>> {
    Some(vec!["port latching".into(), "strict source".into()])
}

#[tokio::test(start_paused = true)]
async fn the_rtpengine_port_says_it_learns() {
    let bench = Bench::new().await;
    assert!(bench.port.learns_sources());
}

#[tokio::test(start_paused = true)]
async fn a_learned_side_is_stated_heuristic_on_each_statement_and_every_other_message_off() {
    let bench = Bench::new().await;
    for opening in opened(&bench).await {
        assert_eq!(opening.text("endpoint-learning").as_deref(), Some("off"));
        assert_eq!(opening.texts("flags"), flags());
    }
    let callee = "203.0.113.62:17000";
    let learned = stated(&bench, far(AnchorSideId::Callee, callee, MediaSource::Learned)).await;
    let caller = "203.0.113.61:16000";
    let pinned = stated(&bench, far(AnchorSideId::Caller, caller, MediaSource::Stated)).await;
    let moved = "203.0.113.63:18000";
    let again = stated(&bench, far(AnchorSideId::Callee, moved, MediaSource::Learned)).await;
    let heuristic = (flags(), Some("heuristic".to_owned()), Some("callee".to_owned()));
    assert_eq!(carried(&learned), heuristic);
    assert_eq!(carried(&pinned), (flags(), Some("off".to_owned()), Some("caller".to_owned())));
    assert_eq!(carried(&again), heuristic, "the key on every statement of the side");
}

#[tokio::test(start_paused = true)]
async fn a_side_stated_back_from_learned_is_stated_off() {
    let bench = Bench::new().await;
    opened(&bench).await;
    let at = "203.0.113.62:17000";
    stated(&bench, far(AnchorSideId::Callee, at, MediaSource::Learned)).await;
    let back = stated(&bench, far(AnchorSideId::Callee, at, MediaSource::Stated)).await;
    assert_eq!(carried(&back), (flags(), Some("off".to_owned()), Some("callee".to_owned())));
}
