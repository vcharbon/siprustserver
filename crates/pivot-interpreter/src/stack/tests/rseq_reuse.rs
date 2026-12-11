//! A reliable provisional that reuses an RSeq on changed content is another
//! response, not a copy: it is owed its own PRACK (RFC 3262 §3 leaves the
//! sequence check to the RSeq audit, never to the PRACK queue).

use super::*;

fn rings(uas: &mut LegStack, status: u16, reason: &str) -> SipResponse {
    uas.respond(
        &Answer { status, reason, cseq_method: Some("INVITE"), early_tag: Some("B-early-f1") },
        &reliable("1"),
        Vec::new(),
        None,
    )
    .expect("the callee rings reliably")
}

/// A 180 that reuses the PRACKed 183's RSeq on the same early dialog.
#[test]
fn probe_item2_rseq_reused_on_changed_content_is_queued() {
    let mut uac = calling();
    let (mut uas, _) = ringing("B");
    let first = rings(&mut uas, 183, "Session Progress");
    uac.learn_response(&first);
    uac.prack(None, &[], Vec::new(), None, None).expect("the first PRACK");
    let reused = rings(&mut uas, 180, "Ringing");
    uac.learn_response(&reused);
    assert_eq!(uac.unacknowledged().len(), 1, "the 180 reusing RSeq 1 was dropped");
}

/// The same reuse before any PRACK: both provisionals are queued.
#[test]
fn an_rseq_reused_before_the_prack_is_queued_beside_the_first() {
    let mut uac = calling();
    let (mut uas, _) = ringing("B");
    uac.learn_response(&rings(&mut uas, 183, "Session Progress"));
    uac.learn_response(&rings(&mut uas, 180, "Ringing"));
    assert_eq!(uac.unacknowledged().len(), 2, "{:?}", uac.unacknowledged());
}
