use super::*;
use crate::sniff::identity;

const INVITE: &[u8] = b"INVITE sip:bob@192.0.2.2 SIP/2.0\r\n\
    Via: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bKinv\r\n\
    From: <sip:alice@192.0.2.1>;tag=a1\r\nTo: <sip:bob@192.0.2.2>\r\n\
    Call-ID: c1@192.0.2.1\r\nCSeq: 1 INVITE\r\n\r\n";

/// A response to the INVITE: `status` under the To tag `tag`, with `rows`.
fn response(status: &str, tag: &str, rows: &str) -> Vec<u8> {
    format!(
        "SIP/2.0 {status}\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bKinv\r\n\
         From: <sip:alice@192.0.2.1>;tag=a1\r\nTo: <sip:bob@192.0.2.2>;tag={tag}\r\n\
         Call-ID: c1@192.0.2.1\r\nCSeq: 1 INVITE\r\n{rows}\r\n"
    )
    .into_bytes()
}

/// A request alice sends on the dialog of To tag `tag`: `method` on branch
/// `branch`, CSeq `cseq`, with `rows`.
fn request(
    method: &str,
    (cseq, cseq_method): (u32, &str),
    tag: &str,
    branch: &str,
    rows: &str,
) -> Vec<u8> {
    format!(
        "{method} sip:bob@192.0.2.2 SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1;branch={branch}\r\n\
         From: <sip:alice@192.0.2.1>;tag=a1\r\nTo: <sip:bob@192.0.2.2>;tag={tag}\r\n\
         Call-ID: c1@192.0.2.1\r\nCSeq: {cseq} {cseq_method}\r\n{rows}\r\n"
    )
    .into_bytes()
}

fn exchange(raw: &[u8]) -> ExchangeId<'_> {
    ExchangeId::of(&identity(raw)).expect("a Call-ID and a CSeq")
}

#[test]
fn either_partys_request_names_one_dialog() {
    let alices = request("BYE", (2, "BYE"), "b1", "z9hG4bKa", "");
    let bobs = b"BYE sip:alice@192.0.2.1 SIP/2.0\r\nFrom: <sip:bob@192.0.2.2>;tag=b1\r\n\
        To: <sip:alice@192.0.2.1>;tag=a1\r\nCall-ID: c1@192.0.2.1\r\nCSeq: 7 BYE\r\n\r\n";
    assert_eq!(dialog(&alices), dialog(bobs));
    assert_ne!(DialogSide::of(&identity(&alices)), DialogSide::of(&identity(bobs)));
}

/// The dialog `raw` names.
fn dialog(raw: &[u8]) -> DialogId<'_> {
    let id = identity(raw);
    let (from, to) = (id.from_tag.unwrap_or_default(), id.to_tag.unwrap_or_default());
    DialogId::new(id.call_id.expect("a Call-ID"), from, to)
}

#[test]
fn two_forks_are_two_dialogs_and_two_handshakes() {
    let (one, two) = (response("200 OK", "b1", ""), response("200 OK", "b2", ""));
    assert_ne!(dialog(&one), dialog(&two));
    assert_ne!(exchange(&one), exchange(&two));
    let ack_one = request("ACK", (1, "ACK"), "b1", "z9hG4bKack1", "");
    assert_eq!(exchange(&ack_one), exchange(&one), "each fork's 2xx with its own ACK");
    assert_ne!(exchange(&ack_one), exchange(&two));
}

#[test]
fn a_refused_invites_final_and_its_hop_ack_are_one_handshake() {
    let refused = response("486 Busy Here", "b1", "");
    let ack = request("ACK", (1, "ACK"), "b1", "z9hG4bKinv", "");
    assert_eq!(exchange(&refused), exchange(&ack));
    assert_eq!(
        TxnId::of(&identity(&ack)),
        TxnId::of(&identity(INVITE)),
        "the ACK rides the INVITE's branch"
    );
    assert_ne!(exchange(&refused), exchange(INVITE), "the final leaves the request's exchange");
}

#[test]
fn an_invites_provisionals_ride_its_transaction() {
    let ringing = response("180 Ringing", "b1", "Require: 100rel\r\nRSeq: 1\r\n");
    assert_eq!(exchange(&ringing), exchange(INVITE));
    assert_eq!(exchange(&response("100 Trying", "", "")), exchange(INVITE));
}

#[test]
fn a_cancel_on_its_invites_branch_is_a_transaction_of_its_own() {
    let cancel =
        b"CANCEL sip:bob@192.0.2.2 SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bKinv\r\n\
        From: <sip:alice@192.0.2.1>;tag=a1\r\nTo: <sip:bob@192.0.2.2>\r\n\
        Call-ID: c1@192.0.2.1\r\nCSeq: 1 CANCEL\r\n\r\n";
    let ok = b"SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bKinv\r\n\
        From: <sip:alice@192.0.2.1>;tag=a1\r\nTo: <sip:bob@192.0.2.2>;tag=b1\r\n\
        Call-ID: c1@192.0.2.1\r\nCSeq: 1 CANCEL\r\n\r\n";
    assert_ne!(exchange(cancel), exchange(INVITE));
    assert_eq!(exchange(cancel), exchange(ok), "the CANCEL's 200 is its own transaction's");
}

#[test]
fn a_prack_names_the_reliable_provisional_of_its_rack() {
    let first = response("180 Ringing", "b1", "Require: 100rel\r\nRSeq: 1\r\n");
    let second = response("183 Session Progress", "b1", "Require: 100rel\r\nRSeq: 2\r\n");
    let prack = request("PRACK", (2, "PRACK"), "b1", "z9hG4bKp", "RAck: 1 1 INVITE\r\n");
    fn of(raw: &[u8]) -> Option<ProvisionalId<'_>> {
        ProvisionalId::of(&identity(raw))
    }
    assert_eq!(ProvisionalId::acked_by(&identity(&prack)), of(&first));
    assert_ne!(of(&first), of(&second), "each reliable provisional takes its own RSeq");
    let other_fork = response("180 Ringing", "b2", "Require: 100rel\r\nRSeq: 1\r\n");
    assert_ne!(of(&first), of(&other_fork), "each fork's dialog numbers its own");
    assert_eq!(
        of(&response("180 Ringing", "b1", "RSeq: 1\r\n")),
        None,
        "no 100rel, no reliable provisional"
    );
    assert_ne!(exchange(&prack), exchange(INVITE), "the PRACK is a transaction of its own");
}

/// Alice's INVITE CSeq 1 and bob's re-INVITE CSeq 1 on their one dialog:
/// each party numbers its own requests (RFC 3261 §12.2.1.1), so the two
/// INVITEs' 2xx handshakes, and their reliable provisionals, are apart.
#[test]
fn each_partys_invite_of_one_cseq_is_its_own_handshake() {
    let bobs_answer = response("200 OK", "b1", "");
    let alices_answer = b"SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 192.0.2.2;branch=z9hG4bKre\r\n\
        From: <sip:bob@192.0.2.2>;tag=b1\r\nTo: <sip:alice@192.0.2.1>;tag=a1\r\n\
        Call-ID: c1@192.0.2.1\r\nCSeq: 1 INVITE\r\n\r\n";
    assert_ne!(exchange(&bobs_answer), exchange(alices_answer));
    let bobs_1xx = response("183 Session Progress", "b1", "Require: 100rel\r\nRSeq: 1\r\n");
    let alices_1xx =
        b"SIP/2.0 183 Session Progress\r\nVia: SIP/2.0/UDP 192.0.2.2;branch=z9hG4bKre\r\n\
        From: <sip:bob@192.0.2.2>;tag=b1\r\nTo: <sip:alice@192.0.2.1>;tag=a1\r\n\
        Call-ID: c1@192.0.2.1\r\nCSeq: 1 INVITE\r\nRequire: 100rel\r\nRSeq: 1\r\n\r\n";
    assert_ne!(ProvisionalId::of(&identity(&bobs_1xx)), ProvisionalId::of(&identity(alices_1xx)));
}
