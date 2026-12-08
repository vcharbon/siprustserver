//! Which 401 and 407 owe their challenge: a final to an in-dialog request
//! carries the header its own status names (RFC 3261 §21.4.2, §21.4.8).

use super::*;
use crate::rules::capability::ChallengeCarriesAuthenticate;

const WWW: &str = "WWW-Authenticate: Digest realm=\"bob\", nonce=\"n1\"\r\n";
const PROXY: &str = "Proxy-Authenticate: Digest realm=\"bob\", nonce=\"n1\"\r\n";

/// [`taken`] on the dialog `at`/`bt`.
fn in_dialog(at_us: u64, method: &str, branch: &str, cseq: u32) -> Msg {
    Msg { to_tag: Some("bt".to_string()), ..taken(at_us, method, branch, cseq, "") }
}

/// Bob's final of `status` to alice's in-dialog `method`, carrying `extra`.
fn challenged(method: &str, status: u16, extra: &str) -> [Msg; 2] {
    [
        in_dialog(1_000, method, "z9hG4bK-c", 2),
        answered(2_000, status, method, "z9hG4bK-c", 2, extra),
    ]
}

fn verdicts(msgs: &[Msg]) -> Vec<Finding> {
    run(&ChallengeCarriesAuthenticate, msgs)
}

/// A 401 carrying `WWW-Authenticate` and a 407 carrying `Proxy-Authenticate`
/// meet the obligation, on an UPDATE and on a re-INVITE alike.
#[test]
fn a_challenge_carrying_its_header_is_compliant() {
    for msgs in [challenged("UPDATE", 401, WWW), challenged("INVITE", 407, PROXY)] {
        let all = verdicts(&msgs);
        assert_eq!(all.len(), 1, "one occasion: {all:?}");
        assert!(matches!(all[0].decision, Decision::Compliant), "{:?}", all[0].decision);
        assert_eq!((all[0].emitter.as_str(), all[0].taker.as_str()), (BOB, ALICE));
    }
}

/// A bare in-dialog 401 or 407 is the miss, charged on its sender and naming
/// the one header its status owes.
#[test]
fn a_bare_challenge_names_the_header_its_status_owes() {
    for (status, owed) in [(401, "WWW-Authenticate"), (407, "Proxy-Authenticate")] {
        let f = violations(&ChallengeCarriesAuthenticate, &challenged("INFO", status, ""));
        assert_eq!(f.len(), 1, "{status}: {f:?}");
        assert_eq!(f[0].emitter, BOB, "the sender of the {status} is charged");
        let Decision::Violated(Evidence::ResponseHeadersMissing { missing, status: got, .. }) =
            &f[0].decision
        else {
            panic!("{:?}", f[0].decision)
        };
        assert_eq!(missing.as_slice(), [owed]);
        assert_eq!(*got, status);
    }
}

/// Each status owes its own header: a 401 carrying only `Proxy-Authenticate`,
/// or a 407 carrying only `WWW-Authenticate`, is still the miss.
#[test]
fn the_other_challenge_does_not_meet_it() {
    assert_eq!(violations(&ChallengeCarriesAuthenticate, &challenged("BYE", 401, PROXY)).len(), 1);
    assert_eq!(violations(&ChallengeCarriesAuthenticate, &challenged("BYE", 407, WWW)).len(), 1);
}

/// A final to a request with no To tag (an initial INVITE, an out-of-dialog
/// OPTIONS) is no occasion, and neither is one whose request this vantage
/// never saw.
#[test]
fn a_final_outside_a_dialog_is_no_occasion() {
    for method in ["INVITE", "OPTIONS"] {
        let msgs = [
            taken(1_000, method, "z9hG4bK-o", 1, ""),
            answered(2_000, 401, method, "z9hG4bK-o", 1, ""),
        ];
        assert!(verdicts(&msgs).is_empty(), "{method}: {:?}", verdicts(&msgs));
    }
    let unseen = [answered(2_000, 407, "UPDATE", "z9hG4bK-u", 2, "")];
    assert!(verdicts(&unseen).is_empty(), "{:?}", verdicts(&unseen));
}

/// The occasion is the final's transaction: a CANCEL's 401 does not answer
/// the in-dialog INVITE whose branch it rides (RFC 3261 §9.2).
#[test]
fn a_cancel_s_final_does_not_answer_the_request_it_cancels() {
    let msgs = [
        in_dialog(1_000, "INVITE", "z9hG4bK-c", 2),
        answered(2_000, 401, "CANCEL", "z9hG4bK-c", 2, ""),
    ];
    assert!(verdicts(&msgs).is_empty(), "{:?}", verdicts(&msgs));
}

/// A §17.2.1 retransmission of the bare 401 is the same answer again.
#[test]
fn a_retransmitted_challenge_is_one_occasion() {
    let [request, final_] = challenged("UPDATE", 401, "");
    let again = Msg { at_us: 3_000, ..final_.clone() };
    assert_eq!(verdicts(&[request, final_, again]).len(), 1);
}

/// Any other status is no occasion, however bare.
#[test]
fn another_final_is_no_occasion() {
    for status in [403, 420, 422] {
        assert!(verdicts(&challenged("UPDATE", status, "")).is_empty(), "{status}");
    }
}
