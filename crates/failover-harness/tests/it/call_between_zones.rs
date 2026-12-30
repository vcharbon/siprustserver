//! **Peers over plain TCP, each address in a trust zone of its own.** The proxy tells the
//! worker the zone of whoever wrote, and the record of the call keeps it: whoever learned
//! the identifiers of a call acts on nothing of it, before its worker is lost and after.
//!
//! ```text
//!   alice   ══TCP══ proxy ══link══ b1, then b2 ══link══ proxy ══TCP══ bob
//!   mallory ══TCP══ ╝
//! ```

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use failover_harness::cluster::{Cluster, ClusterRecipe, OUTSIDE};
use failover_harness::worker_ordinals;
use scenario_harness::Agent;
use sip_message::generators::InDialogMethod;
use sip_message::Transport;
use sip_net::stream::TrustZone;
use sip_net_testkit::RecordedSipEntry;

use crate::call_over_connections::{at, ends_clean, to};
use crate::call_over_two_doors::cancel_of_the_first_invite;
use crate::call_terminate_on_backup::{ANSWER, OFFER};

const ALICE: &str = "203.0.113.10:5060";
const BOB: &str = "203.0.113.20:5060";
const MALLORY: &str = "203.0.113.30:5060";

fn a_zone_each(address: IpAddr) -> TrustZone {
    TrustZone::new(&format!("zone-{address}")).expect("a name")
}

async fn between_zones(name: &str) -> (Cluster, [Agent; 3]) {
    let recipe = ClusterRecipe { zone_of: Some(Arc::new(a_zone_each)), ..to(BOB, "tcp") };
    let parties = [ALICE, BOB, MALLORY];
    let cluster = Cluster::start_over(Transport::Tcp, name, &recipe, &parties).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let mallory = cluster.fh.agent("mallory", MALLORY).await;
    (cluster, [alice, bob, mallory])
}

/// The first message of the run `from` sent whose first line begins with `start`.
fn sent(cluster: &Cluster, from: &str, start: &str) -> String {
    let entries = cluster.fh.sip_entries();
    let is_it = |raw: &[u8]| raw.starts_with(start.as_bytes());
    let found = entries.iter().find(|entry| entry.from == at(from) && is_it(&entry.raw));
    String::from_utf8_lossy(&found.expect("sent").raw).into_owned()
}

/// Mallory writes `text` to the proxy, which answers it `status`; the call ends for nobody.
async fn is_refused(cluster: &Cluster, mallory: &Agent, text: &str, status: &str) {
    let before = cluster.fh.sip_entries().len();
    mallory.try_send_datagram(text.as_bytes(), at(OUTSIDE)).await.expect("sent");
    cluster.fh.advance(Duration::from_millis(400)).await;
    let entries = cluster.fh.sip_entries().split_off(before);
    let heard_by = |party: &str| -> Vec<String> {
        let theirs = entries.iter().filter(|entry| entry.to == at(party));
        theirs.map(|entry| String::from_utf8_lossy(&entry.raw)[..11].to_string()).collect()
    };
    assert_eq!(heard_by(MALLORY), [format!("SIP/2.0 {status}")]);
    let heard = [heard_by(ALICE), heard_by(BOB)].concat();
    let ends =
        |line: &String| ["BYE ", "CANCEL ", "SIP/2.0 487"].iter().any(|m| line.starts_with(m));
    assert!(!heard.iter().any(ends), "{heard:?}");
    mallory.recv_any().await.expect("that answer, read");
}

/// Alice's request `info`, made a BYE of a later number under a branch of its own.
fn made_a_bye(info: &str, cseq: u32) -> String {
    let line = |line: &str| match line {
        _ if line.starts_with("CSeq:") => format!("CSeq: {cseq} BYE"),
        _ if line.starts_with("Via:") => line.replace("z9hG4bK", &format!("z9hG4bK{cseq}")),
        _ => line.replacen("INFO ", "BYE ", 1),
    };
    info.split("\r\n").map(line).collect::<Vec<_>>().join("\r\n")
}

#[tokio::test(start_paused = true)]
async fn a_bye_of_another_zone_ends_no_call_before_its_worker_is_lost_nor_after() {
    let name = "call-between-zones-taken-over";
    let (mut cluster, [alice, bob, mallory]) = between_zones(name).await;
    for rule in ["cseq-in-dialog-order", "mid-dialog-wire-destination"] {
        cluster.fh.allow_rfc_violation(rule, "mallory writes in a dialog that is none of theirs");
    }
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(at(OUTSIDE)).send().await;
    let mut uas = bob.receive("INVITE").await;
    let (primary, backup) = worker_ordinals(uas.request());
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut hers = call.ack().await;
    bob.receive("ACK").await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
    let mut info = hers.request(InDialogMethod::Info, None).await;
    bob.receive("INFO").await.respond(200, "OK").await;
    info.expect(200).await;
    cluster.fh.advance(Duration::from_millis(200)).await;
    let of_hers = sent(&cluster, ALICE, "INFO ");

    is_refused(&cluster, &mallory, &made_a_bye(&of_hers, 50), "481").await;
    cluster.fh.advance(Duration::from_secs(1)).await;
    cluster.kill(&primary, &backup);
    cluster.fh.advance(Duration::from_secs(1)).await;
    is_refused(&cluster, &mallory, &made_a_bye(&of_hers, 60), "481").await;

    let mut info = uas.dialog().request(InDialogMethod::Info, None).await;
    alice.receive("INFO").await.respond(200, "OK").await;
    info.expect(200).await;
    cluster.fh.advance(Duration::from_millis(200)).await;
    is_refused(&cluster, &mallory, &made_a_bye(&of_hers, 70), "481").await;
    let mut bye = hers.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    ends_clean(cluster, name, &call_ref, &[&alice, &bob, &mallory]).await;
}

/// The setup alice alone may cancel, on the worker that took it over too, which rebuilt her
/// INVITE from the record.
#[tokio::test(start_paused = true)]
async fn a_cancel_of_another_zone_ends_no_setup_before_its_worker_is_lost_nor_after() {
    let name = "setup-between-zones-taken-over";
    let (mut cluster, [alice, bob, mallory]) = between_zones(name).await;
    let why = "mallory cancels in the transaction of alice's own CANCEL";
    cluster.fh.allow_rfc_violation("rung-byte-identical", why);
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(at(OUTSIDE)).send().await;
    let mut uas = bob.receive("INVITE").await;
    let (primary, backup) = worker_ordinals(uas.request());
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
    let cancel = cancel_of_the_first_invite(&cluster);
    is_refused(&cluster, &mallory, &cancel, "481").await;
    cluster.fh.advance(Duration::from_secs(1)).await;
    cluster.kill(&primary, &backup);
    cluster.fh.advance(Duration::from_secs(1)).await;
    is_refused(&cluster, &mallory, &cancel, "481").await;

    let mut cancelled = call.cancel().await;
    cancelled.expect(200).await;
    call.expect(487).await;
    bob.receive("CANCEL").await.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    ends_clean(cluster, name, &call_ref, &[&alice, &bob, &mallory]).await;
}

/// The proxy that finds bob gone answers alice's BYE for him itself, of no zone: the worker
/// takes its word, and the call is over long before a timer of the BYE.
#[tokio::test(start_paused = true)]
async fn the_proxys_own_word_that_nobody_is_there_is_taken_on_a_leg_of_a_zone() {
    let name = "call-between-zones-callee-gone";
    let (cluster, [alice, bob, _mallory]) = between_zones(name).await;
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(at(OUTSIDE)).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut hers = call.ack().await;
    bob.receive("ACK").await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
    cluster.fh.is_lost_to(at(BOB), at(OUTSIDE));
    let mut bye = hers.bye().await;
    bye.expect(200).await;
    cluster.fh.advance(Duration::from_secs(5)).await;
    assert!(cluster.is_clear_of(&call_ref).await, "the call waits for a timer");
    ends_clean(cluster, name, &call_ref, &[&alice]).await;
}

/// Bob sent a 100 alone when his worker is lost: his leg is of no zone on the record. The
/// worker that takes over answers mallory nothing, and takes his own answer.
#[tokio::test(start_paused = true)]
async fn the_leg_of_a_callee_that_has_not_answered_is_nobody_elses_after_a_takeover() {
    let name = "callee-not-heard-between-zones-taken-over";
    let (mut cluster, [alice, bob, mallory]) = between_zones(name).await;
    for rule in ["response-echoes-request-via", "unacked-2xx-not-cleared"] {
        cluster.fh.allow_rfc_violation(rule, "mallory answers an INVITE that is none of theirs");
    }
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(at(OUTSIDE)).send().await;
    let mut uas = bob.receive("INVITE").await;
    let (primary, backup) = worker_ordinals(uas.request());
    uas.respond(100, "Trying").await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
    cluster.fh.advance(Duration::from_secs(1)).await;
    cluster.kill(&primary, &backup);
    cluster.fh.advance(Duration::from_secs(1)).await;

    let before = cluster.fh.sip_entries().len();
    let answer = answer_on_another_branch(&sent_to(&cluster, BOB, "INVITE "));
    mallory.try_send_datagram(answer.as_bytes(), at(OUTSIDE)).await.expect("sent");
    cluster.fh.advance(Duration::from_millis(400)).await;
    let entries = cluster.fh.sip_entries().split_off(before);
    let is_answered =
        |entry: &&RecordedSipEntry| entry.to == at(MALLORY) || entry.raw.starts_with(b"ACK ");
    assert_eq!(entries.iter().filter(is_answered).count(), 0, "{entries:?}");
    assert!(!entries.iter().any(|e| e.to == at(ALICE) && e.raw.starts_with(b"SIP/2.0 2")));

    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut hers = call.ack().await;
    bob.receive("ACK").await;
    let mut bye = hers.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    ends_clean(cluster, name, &call_ref, &[&alice, &bob, &mallory]).await;
}

/// The first message of the run sent to `party` whose first line begins with `start`.
fn sent_to(cluster: &Cluster, party: &str, start: &str) -> String {
    let entries = cluster.fh.sip_entries();
    let is_it = |raw: &[u8]| raw.starts_with(start.as_bytes());
    let found = entries.iter().find(|entry| entry.to == at(party) && is_it(&entry.raw));
    String::from_utf8_lossy(&found.expect("sent").raw).into_owned()
}

/// A 200 to `invite`, the branch of its last Via one the worker never drew.
fn answer_on_another_branch(invite: &str) -> String {
    let kept = |line: &&str| {
        ["Via:", "From:", "To:", "Call-ID:", "CSeq:"].iter().any(|name| line.starts_with(name))
    };
    let mut lines: Vec<String> = invite.lines().filter(kept).map(str::to_string).collect();
    let last = lines.iter().rposition(|line| line.starts_with("Via:")).expect("the worker's");
    lines[last] = lines[last].replace("branch=z9hG4bK", "branch=z9hG4bKinvented");
    let to = lines.iter().position(|line| line.starts_with("To:")).expect("one");
    lines[to].push_str(";tag=mallory");
    format!(
        "SIP/2.0 200 OK\r\n{}\r\nContact: <sip:m@203.0.113.30>\r\n\
         Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{ANSWER}",
        lines.join("\r\n"),
        ANSWER.len()
    )
}
