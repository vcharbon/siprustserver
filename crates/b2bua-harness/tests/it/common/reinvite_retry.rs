//! A re-INVITE of this stack's refused for now (RFC 3261 §14.1): its target
//! answers 491 Request Pending, or 500 with a `Retry-After` (RFC 3261 §20.33,
//! RFC 6337), and the stack sends it again after a wait, as a new transaction
//! one CSeq up offering what the refused one offered.

use std::net::SocketAddr;
use std::ops::RangeInclusive;

use scenario_harness::{Agent, Harness, ServerTxn};
use sip_net_testkit::RecordedSipEntry;

/// The wait, in ms, of a UAC that owns the Call-ID of the dialog: it sent the
/// dialog's first INVITE (RFC 3261 §14.1).
pub const OWNER_WAIT_MS: RangeInclusive<u64> = 2100..=4000;

/// The wait, in ms, of a UAC that does not own that Call-ID (§14.1).
pub const NON_OWNER_WAIT_MS: RangeInclusive<u64> = 0..=2000;

/// The retries one re-INVITE gets: a 491 to the last is its answer.
pub const RETRIES: usize = 3;

/// `target` refuses the re-INVITE `txn` 491 Request Pending, and the stack's
/// client transaction ACKs it (RFC 3261 §17.1.1.3).
pub async fn request_pending(txn: &mut ServerTxn, target: &Agent) {
    txn.respond(491, "Request Pending").await;
    target.receive("ACK").await;
}

/// `target` refuses the re-INVITE `txn` 500 with a `Retry-After` of `secs`
/// (RFC 6337 §3.3), and the stack's client transaction ACKs it.
pub async fn retry_after(txn: &mut ServerTxn, target: &Agent, secs: u32) {
    txn.respond(500, "Server Internal Error").with_header("Retry-After", &secs.to_string()).await;
    target.receive("ACK").await;
}

/// The retry of `refused` that `target` receives: a new transaction (another
/// Via branch) one CSeq up, offering what `refused` offered.
pub async fn retry_of(refused: &ServerTxn, target: &Agent) -> ServerTxn {
    let retry = target.receive("INVITE").await;
    let (was, now) = (refused.request(), retry.request());
    assert_eq!(now.cseq().seq(), was.cseq().seq() + 1, "the retry leaves one CSeq up");
    assert_ne!(now.top_via().branch(), was.top_via().branch(), "the retry is a new transaction");
    assert_eq!(
        String::from_utf8_lossy(now.body()),
        String::from_utf8_lossy(was.body()),
        "the retry offers what the refused re-INVITE offered"
    );
    retry
}

/// The wait the stack took before its last re-INVITE to `target`: from the
/// stack's receipt of the refusal `target` sent just before, to that
/// re-INVITE's send.
pub fn waited_ms(h: &Harness, b2bua: SocketAddr, target: SocketAddr) -> u64 {
    let wire = h.wire_entries();
    let first_sends = |from: SocketAddr, to: SocketAddr, start: &str| {
        wire.iter()
            .enumerate()
            .filter(|(_, e)| e.from == from && e.to == to && e.reemit.is_none())
            .filter(|(_, e)| e.raw.starts_with(start.as_bytes()))
            .map(|(at, e)| (at, e.clone()))
            .collect::<Vec<(usize, RecordedSipEntry)>>()
    };
    let (retry_at, retry) =
        first_sends(b2bua, target, "INVITE ").pop().expect("a re-INVITE to the target");
    let refusals =
        [first_sends(target, b2bua, "SIP/2.0 491"), first_sends(target, b2bua, "SIP/2.0 500")];
    let (_, refusal) = refusals
        .into_iter()
        .flatten()
        .filter(|(at, _)| *at < retry_at)
        .max_by_key(|(at, _)| *at)
        .expect("a refusal before the retry");
    retry.sent_ms - refusal.received_ms.expect("the refusal reached the stack")
}
