//! What the log holds of a run whose peers open more connections than it writes down.

use super::*;

fn at(port: u16) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, 1], port))
}

/// The system connects to a party that does not listen more often than events are kept:
/// the party's own connection that ends after it is still a loss.
#[test]
fn a_loss_is_told_whatever_the_system_opened_before_it() {
    let (party, system) = (at(6000), at(5060));
    let log = ConnectionLog::new(Clock::test_at(1_000));
    let own = Whose { party, to: system, is_own: true };
    log.note(own, Happened::Opened);
    for _ in 0..KEPT {
        log.note(Whose { party, to: at(40_000), is_own: false }, Happened::Refused);
    }
    log.note(own, Happened::Broken);
    log.note(own, Happened::Opened);

    let losses = log.losses();
    assert_eq!(losses.len(), 1, "{losses:?}");
    assert_eq!((losses[0].party, losses[0].again_after_ms), (party, Some(0)));
    assert_eq!((log.opened_so_far(), log.refused()), (2, KEPT as u64));
}
