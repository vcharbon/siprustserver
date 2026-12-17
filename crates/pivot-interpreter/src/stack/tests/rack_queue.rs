//! The reliable provisionals a leg owes a PRACK: one entry per provisional,
//! however many copies of it arrive (RFC 3262 §3: a retransmission repeats
//! the response, it is not a new one).

use super::*;

/// A callee ringing reliably under one early dialog.
fn rings(uas: &mut LegStack, status: u16, reason: &str, tag: &str, rseq: &str) -> SipResponse {
    uas.respond(
        &Answer { status, reason, cseq_method: Some("INVITE"), early_tag: Some(tag) },
        &reliable(rseq),
        Vec::new(),
        None,
    )
    .expect("the callee rings reliably")
}

fn rack(prack: &SipRequest) -> String {
    header(prack, sip_message::HeaderName::RAck)
}

/// A copy of a provisional that arrives before its PRACK went out is owed
/// no PRACK of its own: the next PRACK names the next provisional.
#[test]
fn a_copy_arriving_before_the_prack_queues_nothing() {
    let mut uac = calling();
    let (mut uas, _) = ringing("B");
    let first = rings(&mut uas, 183, "Session Progress", "B-early-f1", "1");
    uac.learn_response(&first);
    uac.learn_response(&first);
    let prack = uac.prack(None, &[], Vec::new(), None, None).expect("the first PRACK");
    assert_eq!(rack(&prack), "1 1 INVITE");
    let second = rings(&mut uas, 180, "Ringing", "B-early-f1", "2");
    uac.learn_response(&second);
    let prack = uac.prack(None, &[], Vec::new(), None, None).expect("the second PRACK");
    assert_eq!(rack(&prack), "2 1 INVITE", "the copy left no stale RSeq ahead of the 180");
    assert!(uac.unacknowledged().is_empty(), "{:?}", uac.unacknowledged());
}

/// A copy that arrives after its PRACK went out repeats a provisional
/// already acknowledged: it is not owed a second PRACK.
#[test]
fn a_copy_arriving_after_the_prack_queues_nothing() {
    let mut uac = calling();
    let (mut uas, _) = ringing("B");
    let first = rings(&mut uas, 183, "Session Progress", "B-early-f1", "1");
    uac.learn_response(&first);
    uac.prack(None, &[], Vec::new(), None, None).expect("the first PRACK");
    uac.learn_response(&first);
    assert!(uac.unacknowledged().is_empty(), "{:?}", uac.unacknowledged());
}

/// The key is the early dialog, the RSeq and the INVITE: a new RSeq on the
/// same dialog, and the same RSeq under another fork's tag, are provisionals
/// of their own and each is owed its PRACK.
#[test]
fn another_rseq_or_another_fork_is_still_queued() {
    let mut uac = calling();
    let (mut uas, _) = ringing("B");
    let first = rings(&mut uas, 183, "Session Progress", "B-early-f1", "1");
    uac.learn_response(&first);
    uac.learn_response(&rings(&mut uas, 180, "Ringing", "B-early-f1", "2"));
    uac.learn_response(&rings(&mut uas, 180, "Ringing", "B-early-f2", "1"));
    let queued: Vec<(u32, Option<&str>)> =
        uac.unacknowledged().iter().map(|p| (p.rseq, p.to_tag.as_deref())).collect();
    assert_eq!(queued, [(1, Some("B-early-f1")), (2, Some("B-early-f1")), (1, Some("B-early-f2"))]);
}
