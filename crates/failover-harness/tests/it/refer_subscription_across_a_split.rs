//! **A REFER subscription one copy holds, across a split that heals.** The
//! proxy misroutes the callee's REFER to the backup while the primary lives
//! (ADR-0014): the copy relays it to the caller, who accepts it, so the copy
//! holds the implicit subscription on her dialog (RFC 3515 §2.4.4). The
//! primary, read alive again, relays her first NOTIFY; each node's write
//! lacks the other's, so the copies diverged (ADR-0055 §7). Once the
//! replication heals, the call ends cleanly over the union of both copies:
//! her terminating NOTIFY crossing the clean end's BYE reports a subscription
//! the union holds, and is answered 200 in her dialog (RFC 6665 §4.1.3),
//! never 481.
//!
//! Beyond the failover sweep: a subscription one copy opened, to a clean end.

use std::time::Duration;

use failover_harness::WorkerHealth;
use scenario_harness::{Dialog, InDialogTxn};
use sip_message::generators::InDialogMethod;

use crate::call_terminate_on_backup::{establish, Established};
use crate::diverged_end::{accept_the_clean_end, answer_the_clean_end};

/// How long the two nodes have to meet each other's copy once the cut heals.
const MEET_WITHIN: Duration = Duration::from_secs(10);

/// The clock step between two looks at the nodes.
const STEP: Duration = Duration::from_millis(100);

/// A refer NOTIFY stating `state` with the sipfrag `frag`, sent on `dialog`.
async fn refer_notify(dialog: &mut Dialog, state: &str, frag: &str) -> InDialogTxn {
    dialog
        .send_request(InDialogMethod::Notify)
        .with_header("Event", "refer")
        .with_header("Subscription-State", state)
        .with_body("message/sipfrag;version=2.0", frag.as_bytes().to_vec())
        .send()
        .await
}

/// The callee REFERs the caller to a third party; the caller accepts.
async fn callee_refers(est: &mut Established) {
    let refer_to = format!("<sip:carol@{}>", est.bob.addr());
    let mut refer = est
        .bob_dialog
        .send_request(InDialogMethod::Refer)
        .with_header("Refer-To", &refer_to)
        .send()
        .await;
    est.alice.receive("REFER").await.respond(202, "Accepted").await;
    refer.expect(202).await;
}

/// The caller's first NOTIFY on the REFER reaches the callee, who answers it.
async fn caller_notifies_trying(est: &mut Established) {
    let mut notify =
        refer_notify(&mut est.dialog, "active;expires=60", "SIP/2.0 100 Trying\r\n").await;
    est.bob.receive("NOTIFY").await.respond(200, "OK").await;
    notify.expect(200).await;
}

/// The primary met the backup's copy and ended the call over the union, then
/// one more step: its BYEs are on the wire, unanswered. The primary is the
/// node the proxy sends the caller's next NOTIFY to (ADR-0055 §8), so the
/// scene's verdict reads the union only when the primary is the node that
/// made it; the backup meets that ending, which contains its copy, and stands
/// down.
async fn the_primary_ends_the_union(est: &Established) {
    let primary = [&est.w_b1, &est.w_b2]
        .into_iter()
        .find(|n| n.ordinal() == est.primary_ord)
        .expect("the primary");
    let mut waited = Duration::ZERO;
    while primary.metrics().repl_copies_diverged_total() == 0 {
        assert!(waited < MEET_WITHIN, "the primary meets the backup's copy");
        est.fh.advance(STEP).await;
        waited += STEP;
    }
    est.fh.advance(STEP).await;
}

/// The copy relays the callee's REFER while the proxy reads the primary dead;
/// the primary, read alive again, relays the caller's first NOTIFY; the cut
/// heals. The caller's terminating NOTIFY crossing the clean end's BYE takes
/// 200 in her dialog.
#[tokio::test(start_paused = true)]
async fn the_callers_notify_crossing_the_clean_end_reports_the_copys_refer() {
    let mut est = establish("split-refer-subscription").await;
    est.fh.partition(&est.primary_ord, &est.bak_ord);
    est.proxy.set_health(&est.primary_ord, WorkerHealth::Dead);
    est.fh.advance(Duration::from_millis(200)).await;
    callee_refers(&mut est).await;
    est.proxy.set_health(&est.primary_ord, WorkerHealth::Alive);
    caller_notifies_trying(&mut est).await;
    accept_the_clean_end(&mut est);
    est.fh.heal(&est.primary_ord, &est.bak_ord);
    the_primary_ends_the_union(&est).await;
    let mut bye = est.alice.receive("BYE").await;

    let state = "terminated;reason=noresource";
    let mut notify = refer_notify(&mut est.dialog, state, "SIP/2.0 200 OK\r\n").await;
    let ok = notify.expect(200).await;
    assert_eq!(ok.to().tag(), Some(est.dialog.remote_tag()), "in her dialog");

    bye.respond(200, "OK").await;
    answer_the_clean_end(&mut est).await;
    est.fh.tear_down().await;
}
