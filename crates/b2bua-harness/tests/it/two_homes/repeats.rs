//! Copies of a 2xx that reach the node after the client transaction of its
//! INVITE left (RFC 6026 §7.2, 64·T1 past the 2xx): the copy on its leg's
//! home draws the ACK the leg retains, from that home (RFC 3261 §13.2.2.4);
//! a copy on another home, which no client transaction of that home owns,
//! acts on nothing of the call.

use std::time::Duration;

use scenario_harness::{Agent, WaiverScope};
use sip_message::parser::custom::CustomParser;
use sip_message::{Method, SipMessage, SipParser};

use super::wrong_home::{answered, hang_up, routes};
use super::{TwoHomes, NORTH, SOUTH};

/// Past Timer M (64·T1) after the 2xx: the client transaction of the INVITE
/// it answered has left the transaction layer.
pub(super) const PAST_TIMER_M: Duration = Duration::from_secs(33);

/// A node of two homes, its keepalive out of the way.
async fn start(name: &str) -> TwoHomes {
    TwoHomes::start_with(name, routes, |sut| sut.tune(|c| c.keepalive_interval_sec = 3_600)).await
}

/// bob's 2xx to the dialled leg's INVITE, as it left him.
pub(super) fn bobs_2xx(run: &TwoHomes) -> Vec<u8> {
    let entries = run.h.snapshot_report().entries();
    entries
        .into_iter()
        .find(|e| {
            e.from == run.bob.addr()
                && matches!(
                    CustomParser::built().parse(&e.raw),
                    Ok(SipMessage::Response(r)) if r.status() == 200 && *r.cseq().method() == Method::Invite
                )
        })
        .map(|e| e.raw)
        .expect("bob sent his 2xx")
}

/// The methods of the requests queued at `agent`; a response queued there
/// fails the test.
pub(super) async fn requests(agent: &Agent) -> Vec<String> {
    let mut methods = Vec::new();
    while let Some(message) = agent.take_queued().await {
        match message {
            SipMessage::Request(req) => methods.push(req.method().to_string()),
            SipMessage::Response(resp) => panic!("{} got a {}", agent.name(), resp.status()),
        }
    }
    methods
}

/// bob repeats his 2xx to the south home once the dialled leg's INVITE
/// transaction left: the node sends the ACK it retains for it again, from the
/// south home.
#[tokio::test(start_paused = true)]
async fn a_2xx_repeated_after_its_transaction_left_is_acked_from_its_legs_home() {
    let run = start("two-homes-2xx-repeat").await;
    let (_, mut dialog) = answered(&run).await;
    let copy = bobs_2xx(&run);
    run.h.advance(PAST_TIMER_M).await;
    run.bob.try_send_datagram(&copy, run.sut.home_addr(SOUTH)).await.expect("bob's copy leaves");
    run.h.advance(Duration::from_millis(500)).await;
    assert_eq!(requests(&run.bob).await, vec!["ACK"], "the copy draws the retained ACK");
    hang_up(&run, &mut dialog).await;
    run.finish().await;
}

/// dave sends the north home a copy of bob's 2xx once the dialled leg's
/// INVITE transaction left: it bears the Via and the call mark of bob's leg,
/// which lives on the south home, so it acts on nothing and draws nothing;
/// bob's own copy to the south home is then ACKed as ever.
#[tokio::test(start_paused = true)]
async fn a_2xx_copy_on_the_other_home_acts_on_nothing() {
    let run = start("two-homes-2xx-copy-other-home").await;
    let why = "dave sends the north home a copy of bob's 2xx: the deviation under test";
    run.h.waive(WaiverScope::rule("unacked-2xx-not-cleared", why).on_party("dave"));
    let (_, mut dialog) = answered(&run).await;
    let copy = bobs_2xx(&run);
    run.h.advance(PAST_TIMER_M).await;
    run.dave.try_send_datagram(&copy, run.sut.home_addr(NORTH)).await.expect("dave's copy leaves");
    run.h.advance(Duration::from_millis(500)).await;
    assert!(requests(&run.bob).await.is_empty(), "no ACK reaches bob for dave's copy");
    assert!(run.dave.take_queued().await.is_none(), "nothing answers dave");
    assert!(run.alice.take_queued().await.is_none(), "nothing reaches alice");
    assert_eq!(run.sut.metrics().wrong_home_responses_total(), 1, "counted");

    run.bob.try_send_datagram(&copy, run.sut.home_addr(SOUTH)).await.expect("bob's copy leaves");
    run.h.advance(Duration::from_millis(500)).await;
    assert_eq!(requests(&run.bob).await, vec!["ACK"], "bob's own copy draws the retained ACK");
    hang_up(&run, &mut dialog).await;
    run.finish().await;
}
