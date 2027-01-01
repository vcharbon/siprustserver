//! The survivor's pass over a wired core: of every backup partition it marks
//! the counted Active calls of a departed primary, and nothing of an ended
//! call, an uncounted one, one whose copy is resident here (it refreshes on
//! its own turns) or a primary still a member.

use std::sync::Arc;
use std::time::Duration;

use call::{Call, CallLimiterState, CallModelState, LimiterEntry};

use super::pass;
use crate::config::B2buaConfig;
use crate::initial_invite::build_initial_call;
use crate::router::test_support::{invite, node, src};
use crate::store::{CallStore, PartitionRole, PutOpts};

/// A call `primary` owns and `w1` backs up, in `state`, counted on one id
/// when `counted`.
pub(super) fn call_of(primary: &str, cid: &str, state: CallModelState, counted: bool) -> Call {
    let config = B2buaConfig { self_ordinal: primary.into(), ..Default::default() };
    let mut call = build_initial_call(
        &invite(primary, "w1", cid),
        src(),
        &config,
        &mut sip_ids::TurnIds::fixed(1),
        0,
    );
    call.state = state;
    let key = format!("{cid}#k");
    call.limiter = if counted {
        CallLimiterState::admitted(key, 1, vec![LimiterEntry { id: "x".into(), limit: 10 }])
    } else {
        CallLimiterState::uncounted(key)
    };
    call
}

#[tokio::test(start_paused = true)]
async fn only_the_counted_active_calls_of_a_departed_primary_are_marked() {
    let n = node("w1").await;
    let ctx = n.core.router_ctx().clone();
    n.membership.add(topology::Peer::new("w0", "w0"));
    tokio::time::sleep(Duration::from_millis(500)).await;
    n.membership.remove("w0");
    tokio::time::sleep(Duration::from_millis(500)).await;

    let resident = call_of("w0", "resident", CallModelState::Active, true);
    let bodies = [
        ("w0", call_of("w0", "quiet", CallModelState::Active, true)),
        ("w0", resident.clone()),
        ("w0", call_of("w0", "ended", CallModelState::Terminated, true)),
        ("w0", call_of("w0", "uncounted", CallModelState::Active, false)),
        ("w2", call_of("w2", "member", CallModelState::Active, true)),
    ];
    for (primary, call) in &bodies {
        let body = crate::store::envelope::placed_body(call).unwrap();
        n.store
            .put_call(
                PartitionRole::Backup,
                primary,
                &call.call_ref,
                body,
                &[],
                60_000,
                1,
                0,
                &PutOpts::default(),
            )
            .await
            .unwrap();
    }
    ctx.state.create(resident, None);

    pass(Arc::clone(&ctx), Duration::ZERO).await;
    assert_eq!(ctx.limiter.refreshes_due(), 1, "the departed primary's quiet call alone");
}
