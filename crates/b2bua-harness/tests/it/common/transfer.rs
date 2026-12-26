//! The close of a realign of A onto C (RFC 3725 §4.1, flow I): an offerless
//! INVITE drew C's offer in its 2xx, the a-realign re-INVITE carried it to A,
//! and the ACK of C's 2xx waits for A's answer. C is a blind transfer's target
//! re-INVITEd, or the replacement a release reroute dialled.

use scenario_harness::agent::ServerTxn;
use scenario_harness::Agent;

use super::sdp::apart_from_origin;

/// A answers the a-realign re-INVITE `a_realign` with `answer` and the stack
/// ACKs her 2xx; the ACK of C's 2xx then reaches C carrying her answer
/// (RFC 3261 §13.2.2.4).
pub async fn transferee_answers(
    a_realign: &mut ServerTxn,
    alice: &Agent,
    charlie: &Agent,
    answer: &str,
) {
    a_realign.respond(200, "OK").with_sdp(answer).await;
    alice.receive("ACK").await;
    let ack = charlie.receive("ACK").await;
    assert_eq!(
        apart_from_origin(&String::from_utf8_lossy(ack.request().body())),
        apart_from_origin(answer),
        "the ACK of C's offering 2xx carries A's answer"
    );
}

/// C is released after A's answer can never come: the ACK of its 2xx answers
/// its offer rejecting every stream (RFC 3264 §6), then the teardown's BYE,
/// which C answers.
pub async fn target_released(charlie: &Agent) {
    let ack = charlie.receive("ACK").await;
    let body = String::from_utf8_lossy(ack.request().body()).into_owned();
    let ports: Vec<&str> = body
        .lines()
        .filter_map(|l| l.strip_prefix("m="))
        .map(|m| m.split(' ').nth(1).unwrap_or_default())
        .collect();
    assert!(
        !ports.is_empty() && ports.iter().all(|p| *p == "0"),
        "C's ACK answers its offer rejecting every stream: {body:?}"
    );
    charlie.receive("BYE").await.respond(200, "OK").await;
}
