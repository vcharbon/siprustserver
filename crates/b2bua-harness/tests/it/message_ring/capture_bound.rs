//! The byte bounds on what a ring entry keeps of its message's headers
//! (`CdrConfig::capture_limits`): every entry of a leg holds them, those of its
//! opening too, and a line that was cut says so.

use super::*;
use b2bua::config::CaptureLimits;

const VALUE_BYTES: usize = 64;
const ENTRY_BYTES: usize = 256;

/// Past the value bound by itself.
const LONG: &str = "INVITE, ACK, BYE, CANCEL, OPTIONS, PRACK, UPDATE, INFO, REFER, NOTIFY, MESSAGE";

/// What the value bound keeps of [`LONG`]: its whole members.
const LONG_KEPT: &str = "INVITE, ACK, BYE, CANCEL, OPTIONS, PRACK, UPDATE, INFO, REFER";

fn bounded() -> CdrConfig {
    CdrConfig {
        capture_limits: CaptureLimits { value_bytes: VALUE_BYTES, entry_bytes: ENTRY_BYTES },
        ..ring_on()
    }
}

/// Every entry of `ring` that keeps a line of `method`, checked against the
/// bounds: its lines, the first cut at the value bound and marked.
fn assert_bounded(leg: &call::Leg, method: &str) {
    let kept: Vec<&MessageEntry> = leg
        .messages
        .entries
        .iter()
        .filter(|e| e.method == method && !e.headers.is_empty())
        .collect();
    assert!(!kept.is_empty(), "{}: an entry of {method} keeps headers", leg.leg_id);
    for e in kept {
        let text: usize = e.headers.iter().map(|h| h.name.len() + h.value.len()).sum();
        assert!(text <= ENTRY_BYTES, "{}: {} {:?} keeps {text} B", leg.leg_id, e.method, e.code);
        assert_eq!(
            e.headers[0],
            EntryHeader { truncated: true, ..whole("Allow", LONG_KEPT) },
            "{}: {} {:?}",
            leg.leg_id,
            e.method,
            e.code
        );
    }
}

/// bob rings ten times and answers, and alice sends an INFO, each message
/// carrying long `Allow` lines: the entries of the opening and those after it
/// hold the bounds on the leg that received them.
#[tokio::test(start_paused = true)]
async fn the_openings_entries_and_the_later_ones_hold_the_bounds() {
    let h = Harness::new("message-ring-capture-bound");
    let alice = h.agent("alice", ALICE).await;
    let bob = h.agent("bob", BOB).await;
    let sut = Sut::spawn(&h, bounded()).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(sut.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    for _ in 0..10 {
        let mut ring = uas.respond(180, "Ringing");
        for _ in 0..8 {
            ring = ring.with_header("Allow", LONG);
        }
        ring.await;
        call.expect(180).await;
    }
    uas.respond(200, "OK").with_sdp(ANSWER).with_header("Allow", LONG).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut info =
        dialog.send_request(InDialogMethod::Info).with_header("Allow", LONG).send().await;
    bob.receive("INFO").await.respond(200, "OK").await;
    info.expect(200).await;
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;

    let done = sut.assert_reaped().await;
    assert_bounded(b_leg(&done), "INVITE");
    assert_bounded(&done.a_leg, "INFO");

    let _report = h.finish().await;
}

/// alice hangs up stating why (RFC 3326) behind long lines of the other
/// captured names: `Reason`, last in the list and served first, is whole on
/// the entry of her BYE, and `Privacy` is whole beside the lines cut.
#[tokio::test(start_paused = true)]
async fn a_name_served_first_is_whole_beside_long_lines_of_the_others() {
    const REASON: &str = "Q.850;cause=16;text=\"Normal call clearing\"";
    let cdr = CdrConfig {
        captured_headers: ["Allow", "Accept", "Privacy", "Reason"].map(String::from).to_vec(),
        served_first_headers: vec!["Reason".into()],
        ..bounded()
    };
    let h = Harness::new("message-ring-served-first");
    let alice = h.agent("alice", ALICE).await;
    let bob = h.agent("bob", BOB).await;
    let sut = Sut::spawn(&h, cdr).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(sut.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bye = dialog.send_request(InDialogMethod::Bye);
    for _ in 0..8 {
        bye = bye.with_header("Allow", LONG);
    }
    let bye = bye.with_header("Privacy", "id").with_header("Reason", REASON);
    let mut bye = bye.send().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;

    let done = sut.assert_reaped().await;
    let entry = done.a_leg.messages.entries.iter().find(|e| e.method == "BYE").expect("her BYE");
    assert!(entry.headers.contains(&whole("Reason", REASON)), "{:?}", entry.headers);
    assert!(entry.headers.contains(&whole("Privacy", "id")), "{:?}", entry.headers);
    assert!(entry.headers.iter().any(|h| h.truncated), "a line is cut: {:?}", entry.headers);

    let _report = h.finish().await;
}
