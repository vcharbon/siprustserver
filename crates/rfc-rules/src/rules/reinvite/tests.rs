//! The family's OWN semantics under a CLOSED observation — what the live
//! adapter's lane policy cannot state: which INVITEs are in flight
//! together, which tag orientation a race is read on, and what the wire
//! alone settles about an unanswered one.

use std::collections::BTreeMap;

use crate::verdict::{Decision, Evidence, Finding, RuleId};
use crate::wire::{Kind, Msg, Observation, WireView};

use super::super::Obligation;
use super::{
    ConcurrentReInvite500Or491, FailedReinviteTearsDownDialog, NoReInviteWhileInviteInProgress,
    REINVITE_FINAL_WINDOW_US,
};

const ALICE: &str = "10.0.0.1:5060";
const BOB: &str = "10.0.0.2:5060";

/// A request on the wire, with caller-controlled tags and top-Via branch.
#[allow(clippy::too_many_arguments)]
fn req(
    at_us: u64,
    src: &str,
    dst: &str,
    method: &str,
    branch: &str,
    cseq: u32,
    from_tag: &str,
    to_tag: &str,
) -> Msg {
    Msg {
        refused: false,
        at_us,
        src: src.to_string(),
        dst: dst.to_string(),
        hop: 0,
        repeat: false,
        kind: Kind::Request { method: method.to_string() },
        call_id: "c1".to_string(),
        cseq,
        cseq_method: method.to_string(),
        via_branch: Some(branch.to_string()),
        from_tag: Some(from_tag.to_string()),
        to_tag: (!to_tag.is_empty()).then(|| to_tag.to_string()),
        head: Some(b"Content-Length: 0\r\n\r\n".to_vec()),
        body: None,
    }
}

/// A response on the wire, answering an INVITE transaction on `branch`.
#[allow(clippy::too_many_arguments)]
fn rsp(
    at_us: u64,
    src: &str,
    dst: &str,
    status: u16,
    branch: &str,
    cseq: u32,
    from_tag: &str,
    to_tag: &str,
    head: &str,
) -> Msg {
    Msg {
        refused: false,
        at_us,
        src: src.to_string(),
        dst: dst.to_string(),
        hop: 0,
        repeat: false,
        kind: Kind::Response { status },
        call_id: "c1".to_string(),
        cseq,
        cseq_method: "INVITE".to_string(),
        via_branch: Some(branch.to_string()),
        from_tag: Some(from_tag.to_string()),
        to_tag: (!to_tag.is_empty()).then(|| to_tag.to_string()),
        head: Some(format!("{head}Content-Length: 0\r\n\r\n").into_bytes()),
        body: None,
    }
}

fn obs(msgs: &[Msg]) -> Observation {
    let mut endpoint_last_us: BTreeMap<String, u64> = BTreeMap::new();
    let mut last_us = 0;
    for m in msgs {
        last_us = last_us.max(m.at_us);
        for ep in [&m.src, &m.dst] {
            let at = endpoint_last_us.entry(ep.clone()).or_default();
            *at = (*at).max(m.at_us);
        }
    }
    Observation { last_us, endpoint_last_us, closed: true, own_socket: None }
}

/// The same view with the observation left OPEN at `last_us`, so a window
/// gate is exercised rather than collapsed.
fn eval_open(rule: &dyn Obligation, msgs: &[Msg]) -> Vec<Finding> {
    let mut o = obs(msgs);
    o.closed = false;
    rule.eval(&WireView { msgs, obs: &o })
}

fn eval(rule: &dyn Obligation, msgs: &[Msg]) -> Vec<Finding> {
    rule.eval(&WireView { msgs, obs: &obs(msgs) })
}

fn hits(rule: &dyn Obligation, msgs: &[Msg]) -> Vec<Finding> {
    eval(rule, msgs).into_iter().filter(Finding::violated).collect()
}

mod backoff;
mod concurrent;
mod pendingless;

// ---- no-re-invite-while-invite-in-progress ---------------------------

/// The clean shape: the prior INVITE reached Confirmed — 2xx AND the UAC's
/// ACK — before the next one went out.
#[test]
fn a_re_invite_after_the_ack_is_compliant() {
    let f = eval(
        &NoReInviteWhileInviteInProgress,
        &[
            req(1_000, ALICE, BOB, "INVITE", "z9hG4bK-1", 1, "at", ""),
            rsp(2_000, BOB, ALICE, 200, "z9hG4bK-1", 1, "at", "bt", ""),
            req(3_000, ALICE, BOB, "ACK", "z9hG4bK-k", 1, "at", "bt"),
            req(4_000, ALICE, BOB, "INVITE", "z9hG4bK-2", 2, "at", "bt"),
        ],
    );
    assert_eq!(f.len(), 1, "one occasion, the re-INVITE: {f:?}");
    assert!(matches!(f[0].decision, Decision::Compliant), "{:?}", f[0].decision);
    assert_eq!(f[0].emitter, ALICE, "the UAC that sent it is charged");
}

/// A UAC that sends from another socket than its sent-by took the 491 that
/// ended its re-INVITE at that sent-by: the next re-INVITE overlaps nothing.
#[test]
fn a_two_socket_uac_s_re_invite_after_a_491_is_compliant() {
    let from_second = |at_us, branch: &str, cseq| {
        let mut m = req(at_us, ALICE_SENDS, BOB, "INVITE", branch, cseq, "at", "bt");
        m.head = Some(format!("Via: SIP/2.0/UDP {ALICE};branch={branch}\r\n\r\n").into_bytes());
        m
    };
    let f = eval(
        &NoReInviteWhileInviteInProgress,
        &[
            from_second(1_000, "z9hG4bK-1", 2),
            rsp(2_000, BOB, ALICE, 491, "z9hG4bK-1", 2, "at", "bt", ""),
            from_second(3_000, "z9hG4bK-2", 3),
        ],
    );
    assert_eq!(f.len(), 2, "two occasions, the two re-INVITEs: {f:?}");
    assert!(f.iter().all(|f| matches!(f.decision, Decision::Compliant)), "{f:?}");
}

/// alice's sending socket; her agent is named by `ALICE`, which sorts first.
const ALICE_SENDS: &str = "10.0.0.1:60000";

/// A request alice sends from her sending socket, its top Via naming `ALICE`.
fn from_sending(at_us: u64, method: &str, branch: &str, cseq: u32, to_tag: &str) -> Msg {
    let mut m = req(at_us, ALICE_SENDS, BOB, method, branch, cseq, "at", to_tag);
    m.head = Some(format!("Via: SIP/2.0/UDP {ALICE};branch={branch}\r\n\r\n").into_bytes());
    m
}

/// §14.1: a re-INVITE alice sends from her sent-by while the one she sent
/// from her other socket drew only a provisional overlaps it.
#[test]
fn a_two_socket_uac_s_re_invite_over_its_other_socket_s_is_violated() {
    let f = hits(
        &NoReInviteWhileInviteInProgress,
        &[
            from_sending(1_000, "INVITE", "z9hG4bK-1", 2, "bt"),
            rsp(1_500, BOB, ALICE, 180, "z9hG4bK-1", 2, "at", "bt", ""),
            req(2_000, ALICE, BOB, "INVITE", "z9hG4bK-2", 3, "at", "bt"),
        ],
    );
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].emitter, ALICE, "the socket that sent the overlapping re-INVITE");
}

/// §14.1 rule 2: the ACK alice sends from her sending socket confirms the
/// re-INVITE whose 2xx her sent-by took, so the next one overlaps nothing.
#[test]
fn a_two_socket_uac_s_ack_confirms_the_re_invite_its_sent_by_took() {
    let f = eval(
        &NoReInviteWhileInviteInProgress,
        &[
            from_sending(1_000, "INVITE", "z9hG4bK-1", 2, "bt"),
            rsp(2_000, BOB, ALICE, 200, "z9hG4bK-1", 2, "at", "bt", ""),
            from_sending(3_000, "ACK", "z9hG4bK-k1", 2, "bt"),
            from_sending(4_000, "INVITE", "z9hG4bK-2", 3, "bt"),
        ],
    );
    assert_eq!(f.len(), 2, "two occasions, the two re-INVITEs: {f:?}");
    assert!(f.iter().all(|f| matches!(f.decision, Decision::Compliant)), "{f:?}");
}

/// The dialog-creating INVITE alice sent from her other socket is
/// outstanding on the early dialog the 180 her sent-by took names: an INVITE
/// on that early dialog overlaps it.
#[test]
fn an_invite_on_an_early_dialog_a_two_socket_uac_s_sent_by_took_is_violated() {
    let f = hits(
        &NoReInviteWhileInviteInProgress,
        &[
            from_sending(1_000, "INVITE", "z9hG4bK-1", 1, ""),
            rsp(1_500, BOB, ALICE, 180, "z9hG4bK-1", 1, "at", "bt", ""),
            from_sending(2_000, "INVITE", "z9hG4bK-2", 2, "bt"),
        ],
    );
    assert_eq!(f.len(), 1, "{f:?}");
}

/// RFC 6026's *Accepted* interval: the 2xx has landed but the ACK has not
/// gone out, so the prior transaction is still outstanding and the
/// overtaking re-INVITE collides with it — on the INITIAL INVITE too, which
/// re-keys onto the dialog its own 2xx names.
#[test]
fn a_re_invite_overtaking_the_ack_is_violated() {
    for (label, first) in [
        ("re-INVITE", req(1_000, ALICE, BOB, "INVITE", "z9hG4bK-1", 2, "at", "bt")),
        ("initial INVITE", req(1_000, ALICE, BOB, "INVITE", "z9hG4bK-1", 1, "at", "")),
    ] {
        let cseq = first.cseq;
        let f = hits(
            &NoReInviteWhileInviteInProgress,
            &[
                first,
                rsp(2_000, BOB, ALICE, 200, "z9hG4bK-1", cseq, "at", "bt", ""),
                req(3_000, ALICE, BOB, "INVITE", "z9hG4bK-2", cseq + 1, "at", "bt"),
            ],
        );
        assert_eq!(f.len(), 1, "{label}: {f:?}");
        let Decision::Violated(Evidence::OverlappingReInvite {
            prior_accepted, prior_branch, ..
        }) = &f[0].decision
        else {
            panic!("{label}: {:?}", f[0].decision)
        };
        assert!(prior_accepted, "{label}: the prior 2xx is unACKed — Accepted");
        assert_eq!(prior_branch.as_str(), "z9hG4bK-1");
    }
}

/// A non-2xx final ends the transaction at the final itself: its ACK is the
/// transaction layer's and may never surface as a TU send, so the retry
/// that follows is clean.
#[test]
fn a_re_invite_after_a_non_2xx_final_is_compliant() {
    assert!(hits(
        &NoReInviteWhileInviteInProgress,
        &[
            req(1_000, ALICE, BOB, "INVITE", "z9hG4bK-1", 2, "at", "bt"),
            rsp(2_000, BOB, ALICE, 491, "z9hG4bK-1", 2, "at", "bt", ""),
            req(3_000, ALICE, BOB, "INVITE", "z9hG4bK-2", 3, "at", "bt"),
        ],
    )
    .is_empty());
}

/// The dialog-creating INVITE drew a To-tagged 1xx, so an early dialog
/// exists; an INVITE on that early dialog overtakes the first, still in
/// progress. Once the first takes its final, an INVITE on the dialog is clean.
#[test]
fn an_invite_on_the_early_dialog_of_an_open_initial_invite_is_violated() {
    let f = hits(
        &NoReInviteWhileInviteInProgress,
        &[
            req(1_000, ALICE, BOB, "INVITE", "z9hG4bK-1", 1, "at", ""),
            rsp(2_000, BOB, ALICE, 180, "z9hG4bK-1", 1, "at", "bt", ""),
            req(3_000, ALICE, BOB, "INVITE", "z9hG4bK-2", 2, "at", "bt"),
        ],
    );
    assert_eq!(f.len(), 1, "{f:?}");
    let Decision::Violated(Evidence::OverlappingReInvite { prior_branch, prior_accepted, .. }) =
        &f[0].decision
    else {
        panic!("{:?}", f[0].decision)
    };
    assert_eq!(prior_branch.as_str(), "z9hG4bK-1", "the initial INVITE is the prior");
    assert!(!prior_accepted, "no final arrived — in progress, not Accepted");

    // A fork's early dialog ends with the first INVITE's final, whichever
    // dialog the 2xx confirms.
    assert!(hits(
        &NoReInviteWhileInviteInProgress,
        &[
            req(1_000, ALICE, BOB, "INVITE", "z9hG4bK-1", 1, "at", ""),
            rsp(2_000, BOB, ALICE, 180, "z9hG4bK-1", 1, "at", "fork1", ""),
            rsp(3_000, BOB, ALICE, 200, "z9hG4bK-1", 1, "at", "bt", ""),
            req(4_000, ALICE, BOB, "ACK", "z9hG4bK-k", 1, "at", "bt"),
            req(5_000, ALICE, BOB, "INVITE", "z9hG4bK-2", 2, "at", "fork1"),
        ],
    )
    .is_empty());
}

/// The capture lost this hop's 200 to the first INVITE and the next INVITE
/// itself; the next INVITE's 2xx on the dialog shows the dialog went on, so the
/// first INVITE charges no later re-INVITE. Where the next INVITE IS on the
/// wire, it is judged when sent and the first INVITE stays open.
#[test]
fn a_2xx_to_an_unseen_later_invite_closes_the_early_dialog_filing() {
    assert!(hits(
        &NoReInviteWhileInviteInProgress,
        &[
            req(1_000, ALICE, BOB, "INVITE", "z9hG4bK-1", 1, "at", ""),
            rsp(2_000, BOB, ALICE, 180, "z9hG4bK-1", 1, "at", "bt", ""),
            rsp(3_000, BOB, ALICE, 200, "z9hG4bK-2", 2, "at", "bt", ""),
            req(4_000, ALICE, BOB, "ACK", "z9hG4bK-k2", 2, "at", "bt"),
            req(5_000, ALICE, BOB, "INVITE", "z9hG4bK-3", 3, "at", "bt"),
        ],
    )
    .is_empty());

    let seen = hits(
        &NoReInviteWhileInviteInProgress,
        &[
            req(1_000, ALICE, BOB, "INVITE", "z9hG4bK-1", 1, "at", ""),
            rsp(2_000, BOB, ALICE, 180, "z9hG4bK-1", 1, "at", "bt", ""),
            req(3_000, ALICE, BOB, "INVITE", "z9hG4bK-2", 2, "at", "bt"),
            rsp(4_000, BOB, ALICE, 200, "z9hG4bK-2", 2, "at", "bt", ""),
            req(5_000, ALICE, BOB, "ACK", "z9hG4bK-k2", 2, "at", "bt"),
            req(6_000, ALICE, BOB, "INVITE", "z9hG4bK-3", 3, "at", "bt"),
        ],
    );
    let cseqs: Vec<u32> = seen.iter().map(|f| f.cseq).collect();
    assert_eq!(cseqs, [2, 3], "both overtake the first INVITE, still open: {seen:?}");
}

/// Nothing answered the first at all: the second overtakes a transaction
/// still in progress.
#[test]
fn a_re_invite_over_an_unanswered_one_is_violated() {
    let f = hits(
        &NoReInviteWhileInviteInProgress,
        &[
            req(1_000, ALICE, BOB, "INVITE", "z9hG4bK-1", 2, "at", "bt"),
            req(2_000, ALICE, BOB, "INVITE", "z9hG4bK-2", 3, "at", "bt"),
        ],
    );
    assert_eq!(f.len(), 1, "{f:?}");
    let Decision::Violated(Evidence::OverlappingReInvite { prior_accepted, .. }) = &f[0].decision
    else {
        panic!("{:?}", f[0].decision)
    };
    assert!(!prior_accepted, "no final arrived — in progress, not Accepted");
}

/// The first drew no response through its Timer B (64·T1, RFC 3261
/// §17.1.1.2): its transaction is terminated, and the second overtakes
/// nothing. One instant earlier it is still in progress.
#[test]
fn a_re_invite_past_the_timer_b_of_an_unanswered_one_is_compliant() {
    let after = |at_us| {
        hits(
            &NoReInviteWhileInviteInProgress,
            &[
                req(1_000, ALICE, BOB, "INVITE", "z9hG4bK-1", 2, "at", "bt"),
                req(500_000, ALICE, BOB, "INVITE", "z9hG4bK-1", 2, "at", "bt"),
                req(at_us, ALICE, BOB, "INVITE", "z9hG4bK-2", 3, "at", "bt"),
            ],
        )
    };
    assert!(after(32_001_000).is_empty(), "{:?}", after(32_001_000));
    assert_eq!(after(32_000_999).len(), 1, "Timer B counts from the first copy");
}

/// A 100 Trying moves the first out of Calling (§17.1.1.2): Timer B no
/// longer ends it, and a second INVITE overtakes it however late.
#[test]
fn a_re_invite_over_one_that_drew_a_100_stays_violated_past_timer_b() {
    let f = hits(
        &NoReInviteWhileInviteInProgress,
        &[
            req(1_000, ALICE, BOB, "INVITE", "z9hG4bK-1", 2, "at", "bt"),
            rsp(2_000, BOB, ALICE, 100, "z9hG4bK-1", 2, "at", "bt", ""),
            req(40_000_000, ALICE, BOB, "INVITE", "z9hG4bK-2", 3, "at", "bt"),
        ],
    );
    assert_eq!(f.len(), 1, "{f:?}");
}

/// Crossing re-INVITEs relayed by ONE forwarding face are two requesters
/// with one INVITE each — legal glare, not one UAC overlapping. The
/// ORDERED key is what keeps them apart.
#[test]
fn relayed_crossing_glare_is_not_one_uac_overlapping() {
    const LB: &str = "10.0.0.9:5060";
    let f = hits(
        &NoReInviteWhileInviteInProgress,
        &[
            req(1_000, LB, BOB, "INVITE", "z9hG4bK-a1", 2, "at", "bt"),
            req(2_000, LB, ALICE, "INVITE", "z9hG4bK-b1", 2, "bt", "at"),
            rsp(3_000, BOB, LB, 491, "z9hG4bK-a1", 2, "at", "bt", ""),
            rsp(4_000, ALICE, LB, 491, "z9hG4bK-b1", 2, "bt", "at", ""),
        ],
    );
    assert!(f.is_empty(), "{f:?}");
}

/// Ordered keying must not blind the rule: a genuinely same-direction
/// overlap still fires exactly once with the peer's reversed re-INVITE
/// interleaved.
#[test]
fn a_same_direction_overlap_fires_amid_reversed_traffic() {
    const LB: &str = "10.0.0.9:5060";
    let f = hits(
        &NoReInviteWhileInviteInProgress,
        &[
            req(1_000, LB, ALICE, "INVITE", "z9hG4bK-b1", 2, "bt", "at"),
            req(2_000, LB, BOB, "INVITE", "z9hG4bK-a1", 2, "at", "bt"),
            req(3_000, LB, BOB, "INVITE", "z9hG4bK-a2", 3, "at", "bt"),
        ],
    );
    assert_eq!(f.len(), 1, "{f:?}");
    let Decision::Violated(Evidence::OverlappingReInvite { branch, prior_branch, .. }) =
        &f[0].decision
    else {
        panic!("{:?}", f[0].decision)
    };
    assert_eq!((branch.as_str(), prior_branch.as_str()), ("z9hG4bK-a2", "z9hG4bK-a1"));
}

/// A retransmission reuses its own branch: the same request again, never a
/// second one to overlap with.
#[test]
fn a_retransmitted_re_invite_does_not_overlap_itself() {
    assert!(hits(
        &NoReInviteWhileInviteInProgress,
        &[
            req(1_000, ALICE, BOB, "INVITE", "z9hG4bK-1", 2, "at", "bt"),
            req(2_000, ALICE, BOB, "INVITE", "z9hG4bK-1", 2, "at", "bt"),
        ],
    )
    .is_empty());
}

// ---- spiral copies ---------------------------------------------------

/// A proxy that a Record-Routed route set crosses twice (§16.3).
const P: &str = "10.0.0.9:5060";
/// The element the proxy routes the re-INVITE through before it comes back.
const X: &str = "10.0.0.7:5060";

/// `req` carrying `vias`, topmost first, as `branch@host` pairs: the top
/// one names the request's own branch.
fn via_req(at_us: u64, src: &str, dst: &str, cseq: u32, vias: &[(&str, &str)]) -> Msg {
    let mut m = req(at_us, src, dst, "INVITE", vias[0].0, cseq, "at", "bt");
    let rows: String = vias
        .iter()
        .map(|(branch, host)| format!("Via: SIP/2.0/UDP {host};branch={branch}\r\n"))
        .collect();
    m.head = Some(format!("{rows}Content-Length: 0\r\n\r\n").into_bytes());
    m
}

/// alice's re-INVITE crosses P, X and P again on its way to bob: P takes it
/// twice and sends it twice, each copy under alice's bottom Via.
fn spiral(bottom_of_the_copy: &str) -> Vec<Msg> {
    let alice = ("z9hG4bK-a", "10.0.0.1:5060");
    let first = ("z9hG4bK-p1", P);
    let at_x = ("z9hG4bK-x", X);
    let second = ("z9hG4bK-p2", P);
    let back = (bottom_of_the_copy, "10.0.0.1:5060");
    vec![
        via_req(1_000, ALICE, P, 2, &[alice]),
        via_req(2_000, P, X, 2, &[first, alice]),
        via_req(3_000, X, P, 2, &[at_x, first, back]),
        via_req(4_000, P, BOB, 2, &[second, at_x, first, back]),
        rsp(5_000, BOB, P, 200, "z9hG4bK-p2", 2, "at", "bt", ""),
        rsp(6_000, P, X, 200, "z9hG4bK-x", 2, "at", "bt", ""),
        rsp(7_000, X, P, 200, "z9hG4bK-p1", 2, "at", "bt", ""),
        rsp(8_000, P, ALICE, 200, "z9hG4bK-a", 2, "at", "bt", ""),
    ]
}

/// The copy P takes back from X keeps alice's bottom Via: the re-INVITE in
/// flight at P again, not one racing it.
#[test]
fn a_spiral_copy_taken_again_is_no_race() {
    let f = eval(&ConcurrentReInvite500Or491, &spiral("z9hG4bK-a"));
    assert!(f.is_empty(), "no occasion: {f:?}");
}

/// The copy P sends on to bob is the re-INVITE it already sent to X.
#[test]
fn a_spiral_copy_sent_again_is_no_overlap() {
    let f = hits(&NoReInviteWhileInviteInProgress, &spiral("z9hG4bK-a"));
    assert!(f.is_empty(), "{f:?}");
}

/// Under another bottom branch the INVITE P takes is another request,
/// whatever its path: the race and the overlap stand.
#[test]
fn another_bottom_branch_is_another_invite() {
    let msgs = spiral("z9hG4bK-a2");
    assert_eq!(hits(&ConcurrentReInvite500Or491, &msgs).len(), 1);
    assert_eq!(hits(&NoReInviteWhileInviteInProgress, &msgs).len(), 1);
}

/// A UA that reuses its bottom branch for a second re-INVITE, a higher
/// CSeq, routed to P by another path, sends another request: the race and
/// the overlap stand.
#[test]
fn a_reused_bottom_branch_under_a_higher_cseq_is_another_invite() {
    let alice = ("z9hG4bK-a", "10.0.0.1:5060");
    let msgs = vec![
        via_req(1_000, ALICE, P, 2, &[alice]),
        via_req(2_000, P, X, 2, &[("z9hG4bK-p1", P), alice]),
        via_req(3_000, X, P, 3, &[("z9hG4bK-x", X), alice]),
        via_req(4_000, P, BOB, 3, &[("z9hG4bK-p2", P), ("z9hG4bK-x", X), alice]),
    ];
    assert_eq!(hits(&ConcurrentReInvite500Or491, &msgs).len(), 1);
    assert_eq!(hits(&NoReInviteWhileInviteInProgress, &msgs).len(), 1);
}

// ---- failed-reinvite-tears-down-dialog -------------------------------

/// The final arrived: whatever it said, §14.1's prior state was reported
/// on rather than silently dropped.
#[test]
fn a_re_invite_that_drew_a_final_is_compliant() {
    let f = eval(
        &FailedReinviteTearsDownDialog,
        &[
            req(1_000, ALICE, BOB, "INVITE", "z9hG4bK-re", 2, "at", "bt"),
            rsp(2_000, BOB, ALICE, 183, "z9hG4bK-re", 2, "at", "bt", ""),
            rsp(3_000, BOB, ALICE, 488, "z9hG4bK-re", 2, "at", "bt", ""),
        ],
    );
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(matches!(f[0].decision, Decision::Compliant), "{:?}", f[0].decision);
}

/// The defect: a provisional and then silence on a dialog nothing ended —
/// the prior session was destroyed by a failed re-INVITE.
#[test]
fn a_provisional_then_silence_is_violated() {
    let f = hits(
        &FailedReinviteTearsDownDialog,
        &[
            req(1_000, ALICE, BOB, "INVITE", "z9hG4bK-re", 2, "at", "bt"),
            rsp(2_000, BOB, ALICE, 183, "z9hG4bK-re", 2, "at", "bt", ""),
        ],
    );
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].emitter, ALICE, "the re-INVITE's sender is charged");
    let Decision::Violated(Evidence::AbandonedReInvite { branch, provisional_status, .. }) =
        &f[0].decision
    else {
        panic!("{:?}", f[0].decision)
    };
    assert_eq!((branch.as_str(), *provisional_status), ("z9hG4bK-re", 183));
}

/// The 200 to a CANCEL answers the CANCEL's own transaction (RFC 3261 §9.2):
/// a cancelled re-INVITE that drew a provisional and then no final of its
/// own was still abandoned.
#[test]
fn a_cancel_s_200_is_not_the_re_invite_s_final() {
    let cancel_ok = Msg {
        cseq_method: "CANCEL".to_string(),
        ..rsp(4_000, BOB, ALICE, 200, "z9hG4bK-re", 2, "at", "bt", "")
    };
    let f = hits(
        &FailedReinviteTearsDownDialog,
        &[
            req(1_000, ALICE, BOB, "INVITE", "z9hG4bK-re", 2, "at", "bt"),
            rsp(2_000, BOB, ALICE, 183, "z9hG4bK-re", 2, "at", "bt", ""),
            req(3_000, ALICE, BOB, "CANCEL", "z9hG4bK-re", 2, "at", "bt"),
            cancel_ok,
        ],
    );
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].anchor, 0, "the abandoned re-INVITE is charged");
}

/// "Absent another cause": a BYE on the dialog is an independent teardown
/// that legitimately abandons the in-flight re-INVITE.
#[test]
fn a_byed_dialog_discharges_the_abandoned_re_invite() {
    assert!(hits(
        &FailedReinviteTearsDownDialog,
        &[
            req(1_000, ALICE, BOB, "INVITE", "z9hG4bK-re", 2, "at", "bt"),
            rsp(2_000, BOB, ALICE, 100, "z9hG4bK-re", 2, "at", "bt", ""),
            req(3_000, ALICE, BOB, "BYE", "z9hG4bK-bye", 3, "at", "bt"),
        ],
    )
    .is_empty());
}

/// An INITIAL INVITE abandoned after a 100 is the transaction layer's
/// timeout, not a §14.1 prior-state breach: there is no prior state.
#[test]
fn an_abandoned_initial_invite_is_no_occasion() {
    assert!(eval(
        &FailedReinviteTearsDownDialog,
        &[
            req(1_000, ALICE, BOB, "INVITE", "z9hG4bK-init", 1, "at", ""),
            rsp(2_000, BOB, ALICE, 100, "z9hG4bK-init", 1, "at", "", ""),
        ],
    )
    .is_empty());
}

/// A re-INVITE that drew NOTHING was never demonstrably live: §17.1.1.2's
/// timeout owns it, so it is not an occasion here at all.
#[test]
fn a_re_invite_that_drew_no_provisional_is_no_occasion() {
    assert!(eval(
        &FailedReinviteTearsDownDialog,
        &[req(1_000, ALICE, BOB, "INVITE", "z9hG4bK-re", 2, "at", "bt")],
    )
    .is_empty());
}

/// An observation that stopped inside the final-response window shows
/// truncation, not abandonment.
#[test]
fn silence_inside_the_final_window_is_undecidable() {
    let msgs = [
        req(1_000, ALICE, BOB, "INVITE", "z9hG4bK-re", 2, "at", "bt"),
        rsp(2_000, BOB, ALICE, 183, "z9hG4bK-re", 2, "at", "bt", ""),
    ];
    let open = eval_open(&FailedReinviteTearsDownDialog, &msgs);
    assert_eq!(open.len(), 1, "{open:?}");
    assert!(!open[0].decided(), "{:?}", open[0].decision);

    // An open observation that DID outlive the window decides.
    let mut long = msgs.to_vec();
    long.push(req(
        2_000 + REINVITE_FINAL_WINDOW_US,
        ALICE,
        BOB,
        "OPTIONS",
        "z9hG4bK-o",
        9,
        "at",
        "bt",
    ));
    let decided = eval_open(&FailedReinviteTearsDownDialog, &long);
    assert!(decided.iter().any(Finding::violated), "{decided:?}");
}

/// A BYE alice sends from her sent-by is the other cause that abandons the
/// re-INVITE she sent from her other socket.
#[test]
fn a_two_socket_uac_s_bye_discharges_its_abandoned_re_invite() {
    let f = eval(
        &FailedReinviteTearsDownDialog,
        &[
            from_sending(1_000, "INVITE", "z9hG4bK-i", 1, ""),
            rsp(2_000, BOB, ALICE, 200, "z9hG4bK-i", 1, "at", "bt", ""),
            from_sending(3_000, "ACK", "z9hG4bK-k", 1, "bt"),
            from_sending(4_000, "INVITE", "z9hG4bK-r", 2, "bt"),
            rsp(5_000, BOB, ALICE, 180, "z9hG4bK-r", 2, "at", "bt", ""),
            req(6_000, ALICE, BOB, "BYE", "z9hG4bK-b", 3, "at", "bt"),
        ],
    );
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(matches!(f[0].decision, Decision::Compliant), "{:?}", f[0].decision);
}
