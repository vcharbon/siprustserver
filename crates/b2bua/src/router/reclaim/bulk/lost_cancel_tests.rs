//! The caller CANCELs an undecided call whose park was deferred, and the
//! router's intake of the CANCEL's report panics (ADR-0051 §5): the report
//! still reaches its turn, behind the park and the arming, and ends the setup.

use std::sync::atomic::Ordering;

use b2bua_sdk::event::CallEvent;

use super::deferred_copy_tests::Scene;
use crate::router::lost_event;

#[tokio::test(start_paused = true)]
async fn a_lost_cancel_of_a_deferred_call_ends_its_setup_unasked() {
    let mut s = Scene::deferred(false).await;
    let cancelled = CallEvent::Cancelled {
        home: 0,
        call_id: s.call.a_leg.call_id.clone(),
        from_tag: "alicetag".into(),
        invite_cseq: Some(1),
        in_dialog: false,
        headers: Vec::new(),
        to_tag: Some("t".into()),
        at_ms: 0,
        peer: None,
        zone: None,
    };
    let ctx = s.n.core.router_ctx().clone();
    lost_event::settle(&ctx, cancelled, &Default::default(), None).await;
    s.let_go().await;
    assert_eq!(s.asked.load(Ordering::SeqCst), 0, "no decision is asked");
    let cdrs = s.n.cdr.snapshot();
    let causes: Vec<_> = cdrs.iter().map(|c| c.termination.as_ref().map(|t| t.cause)).collect();
    assert_eq!(causes, [Some(call::TerminationCause::RemoteCancel)], "ended by the CANCEL");
    s.no_new_call(1).await;
}
