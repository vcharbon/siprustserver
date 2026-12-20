//! The live surfacing of the INFO family rules: an INFO or a 469 a B2BUA
//! passed from one leg to the other charges the party that wrote or accepted
//! it.

use super::subscription::{hop, leg};
use super::*;

/// Both legs answered, the callee stating `Recv-Info: foo` and the B2BUA
/// passing it back; then alice's INFO for the package `bar`, which the B2BUA
/// passed to bob, who answered `status` with `rows`, which the B2BUA passed
/// back to alice.
fn info_relayed(
    recorded: &[&str],
    status: &str,
    rows: &str,
) -> Vec<Stamped<SignalingNetworkEvent>> {
    let (a, b) = ("cid-a@127.0.0.1", "cid-b@127.0.0.1");
    let (offer, stated, info) =
        ("Recv-Info: foo\r\n", "Recv-Info: foo\r\n", "Info-Package: bar\r\n");
    let steps = [
        ((ALICE, SUT), leg(&format!("INVITE {B} SIP/2.0"), a, "1 INVITE", true, "ia", offer)),
        ((SUT, BOB), leg(&format!("INVITE {B} SIP/2.0"), b, "1 INVITE", true, "ib", offer)),
        ((BOB, SUT), leg("SIP/2.0 200 OK", b, "1 INVITE", true, "ib", stated)),
        ((SUT, ALICE), leg("SIP/2.0 200 OK", a, "1 INVITE", true, "ia", stated)),
        ((ALICE, SUT), leg(&format!("INFO {B} SIP/2.0"), a, "2 INFO", true, "na", info)),
        ((SUT, BOB), leg(&format!("INFO {B} SIP/2.0"), b, "2 INFO", true, "nb", info)),
        ((BOB, SUT), leg(&format!("SIP/2.0 {status}"), b, "2 INFO", true, "nb", rows)),
        ((SUT, ALICE), leg(&format!("SIP/2.0 {status}"), a, "2 INFO", true, "na", rows)),
    ];
    steps
        .into_iter()
        .enumerate()
        .flat_map(|(i, (ends, raw))| hop(ends, raw, recorded, 10 * i as u64))
        .collect()
}

/// Bob refused the INFO 469 with no Recv-Info and the B2BUA passed it back:
/// the missing Recv-Info is bob's, reported once, charged to him.
#[test]
fn a_469_relayed_across_legs_charges_its_writer_only() {
    let events = info_relayed(&[ALICE, SUT, BOB], "469 Bad Info Package", "");
    let out = live(RuleId::BadInfoPackageRecvInfo).check_positioned(&events);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].3, Some(BOB.to_string()), "charged to the writer: {out:?}");
    assert!(out[0].1.contains("Recv-Info"), "{}", out[0].1);
}

/// Bob accepted an INFO for a package his Recv-Info never listed, and the
/// B2BUA passed his 200 back: bob is charged, never the B2BUA, whether or not
/// its own lane is recorded.
#[test]
fn an_unlisted_package_accepted_across_legs_charges_the_far_party_only() {
    for recorded in [&[ALICE, SUT, BOB][..], &[ALICE, BOB][..]] {
        let events = info_relayed(recorded, "200 OK", "");
        let out = live(RuleId::UndeclaredInfoPackage469).check_positioned(&events);
        assert_eq!(out.len(), 1, "{recorded:?}: {out:?}");
        assert_eq!(out[0].3, Some(BOB.to_string()), "{recorded:?}: {out:?}");
        assert!(out[0].1.contains("\"bar\""), "{}", out[0].1);
    }
    let refused = info_relayed(&[ALICE, SUT, BOB], "469 Bad Info Package", "Recv-Info: foo\r\n");
    assert!(live(RuleId::UndeclaredInfoPackage469).check_positioned(&refused).is_empty());
}
