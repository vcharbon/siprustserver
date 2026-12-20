//! What losing one worker may do to the B2BUA's own keepalive OPTIONS of a
//! dialog, read alike by the sweep's uncut comparison and the transparency
//! oracle: the keepalive may shift when the call changes serving node. After a
//! takeover it goes out only with the call's messages until the reclaim; the
//! reclaim restores the schedule, its first probe possibly brought earlier
//! (ADR-0014 smoothing). Each comparison reads a dialog's keepalives apart:
//! their number bounded by [`count_difference`], their timing free, and the
//! CSeq each takes not counted in the requests after it ([`net_cseq`]).

use std::collections::BTreeSet;

/// How the incident moved the call between serving nodes, as the keepalive
/// reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shift {
    /// No change of serving node: the keepalives are the uncut run's, to
    /// the count.
    Unmoved,
    /// A takeover with no reclaim after it: the survivor's keepalive goes out
    /// only with the call's messages, so any number up to the uncut run's.
    TakenOver,
    /// A takeover, then the reclaim: one fewer for the takeover, or one more
    /// for the reclaim's first probe brought earlier.
    Reclaimed,
}

/// How `cut` keepalives of one dialog depart from the `uncut` run's beyond
/// what `shift` allows; `None` when they do not.
pub fn count_difference(uncut: usize, cut: usize, shift: Shift) -> Option<String> {
    let (least, most) = match shift {
        Shift::Unmoved => (uncut, uncut),
        Shift::TakenOver => (0, uncut),
        Shift::Reclaimed => (uncut.saturating_sub(1), uncut + 1),
    };
    (cut < least || cut > most).then(|| {
        format!("{cut} keepalives sent, {uncut} in the uncut run, {least} to {most} allowed")
    })
}

/// `cseq` of a request, net of the `keepalives` its sender sent on the same
/// stream above `start`, its stream's lowest: a keepalive's CSeq leaves a gap
/// the uncut run need not have.
pub fn net_cseq(cseq: u32, start: u32, keepalives: &BTreeSet<u32>) -> u32 {
    let between = if cseq > start { keepalives.range(start + 1..cseq).count() } else { 0 };
    cseq.wrapping_sub(start).wrapping_sub(between as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_takeover_may_send_none_and_never_more() {
        assert_eq!(count_difference(3, 0, Shift::TakenOver), None);
        assert!(count_difference(3, 4, Shift::TakenOver).is_some());
    }

    #[test]
    fn a_reclaim_may_bring_one_probe_earlier() {
        assert_eq!(count_difference(0, 1, Shift::Reclaimed), None);
        assert_eq!(count_difference(2, 1, Shift::Reclaimed), None);
        assert!(count_difference(0, 2, Shift::Reclaimed).is_some());
        assert!(count_difference(2, 0, Shift::Reclaimed).is_some());
    }

    #[test]
    fn an_unmoved_call_keeps_its_count() {
        assert_eq!(count_difference(2, 2, Shift::Unmoved), None);
        assert!(count_difference(2, 1, Shift::Unmoved).is_some());
        assert!(count_difference(2, 3, Shift::Unmoved).is_some());
        assert!(count_difference(2, 0, Shift::Unmoved).is_some());
    }

    #[test]
    fn a_keepalive_cseq_is_not_counted_in_the_requests_after_it() {
        let keepalives = BTreeSet::from([2]);
        assert_eq!(net_cseq(3, 0, &keepalives), 2);
        assert_eq!(net_cseq(3, 1, &keepalives), 1);
        assert_eq!(net_cseq(2, 1, &BTreeSet::new()), 1);
    }
}
