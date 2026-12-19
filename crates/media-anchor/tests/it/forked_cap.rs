//! The cap of early dialogs the anchor tracks a leg: one early dialog more
//! than the cap drops the leg's oldest one that is not attached, and the
//! node counts it.

use b2bua::anchor::EARLY_DIALOGS_TRACKED;

use crate::forked::{answer, Forked, FORK_A, FORK_B};

#[tokio::test(start_paused = true)]
async fn an_early_dialog_past_the_cap_drops_the_oldest_not_attached_and_is_counted() {
    let mut forked = Forked::ringing("anchored-forked-cap").await;
    let claims = [("P-Early-Media", "sendrecv")];
    forked.says(183, "fork-0", 1, Some(&answer("fork-0", FORK_A)), &claims).await;
    for n in 1..=EARLY_DIALOGS_TRACKED {
        let tag = format!("fork-{n}");
        forked.says(183, &tag, 1, Some(&answer(&tag, FORK_B)), &[]).await;
    }
    let untracked = forked.anchored.scene.b2bua.metrics().early_dialogs_untracked_total();
    assert_eq!(untracked, 1, "one past the cap");
    assert_eq!(forked.callee_side().await, Some(FORK_A.parse().unwrap()), "the claim stays");
    let mut dialog = forked.answers("fork-0", None).await;
    forked.anchored.scene.hangup(&mut dialog).await;
    forked.anchored.finish().await;
}
