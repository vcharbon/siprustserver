//! What a party under SRTP took that it could not hear, and what one of RTP
//! did: one packet in clear is a leak, and any other refusal is a loss,
//! judged past what a listener may miss.

use pivot_interpreter::Dir;
use srtp::{Protector, Suite};

use super::end_tests::*;
use super::SrtpFigures;
use crate::media::director::LegRun;
use crate::media::fold::tests::{answer, invite, sdp};

const SUITE: Suite = Suite::AesCm128HmacSha1_80;
const NOT_SECURED: [&str; 1] = ["media-not-secured"];
/// A receiver report with no block (RFC 3550 §6.4.2).
const REPORT: [u8; 8] = [0x80, 201, 0, 1, 0, 0, 0, 0xB];

/// A call set up under the system's key all 7, and a context of that key.
async fn called() -> (End, Protector) {
    let end = End::under(&[SUITE]).await;
    end.offers();
    end.answered(1, &stated(&crypto("1", &key(SUITE, 7))));
    (end, Protector::new(key(SUITE, 7), places()))
}

async fn fails_as(end: End) -> Vec<String> {
    let (run, trace) = end.ended().await;
    named(&failures(&run, &trace))
}

#[tokio::test(start_paused = true)]
async fn one_packet_in_clear_fails_the_cell() {
    let (end, mut by) = called().await;
    let whole = (1..=20).map(|seq| protected(&mut by, &packet(0xB, seq))).collect::<Vec<_>>();
    end.sent(whole.into_iter().chain([packet(0xB, 21)])).await;
    assert_eq!(fails_as(end).await, NOT_SECURED);
}

#[tokio::test(start_paused = true)]
async fn one_report_in_clear_fails_the_cell() {
    let (end, _) = called().await;
    end.reports(&REPORT).await;
    assert_eq!(fails_as(end).await, NOT_SECURED);
}

/// A report whose own word says it is not encrypted is in clear (RFC 3711
/// §3.4), its trailer notwithstanding; one that is encrypted fails nothing.
#[tokio::test(start_paused = true)]
async fn a_report_sent_unencrypted_is_in_clear() {
    for encrypted in [true, false] {
        let (end, mut by) = called().await;
        let mut buffer = vec![0; REPORT.len() + by.rtcp_overhead()];
        buffer[..REPORT.len()].copy_from_slice(&REPORT);
        let mut wire = by.protect_rtcp(&mut buffer, REPORT.len()).unwrap().to_vec();
        if !encrypted {
            wire[REPORT.len()] &= 0x7f;
        }
        end.reports(&wire).await;
        let failed = fails_as(end).await;
        assert_eq!(failed.is_empty(), encrypted, "encrypted: {encrypted}, {failed:?}");
    }
}

/// The system starts its numbering again under one key: nothing of it is
/// heard, which a listener may miss for 500 ms.
#[tokio::test(start_paused = true)]
async fn packets_numbered_again_under_one_key_are_lost_ones() {
    for (again, failed) in [(20, false), (40, true)] {
        let (end, mut by) = called().await;
        end.sent((1..=60).map(|seq| protected(&mut by, &packet(0xB, seq)))).await;
        let mut by = Protector::new(key(SUITE, 7), places());
        end.sent((1..=again).map(|seq| protected(&mut by, &packet(0xB, seq)))).await;
        let expected = if failed { &NOT_SECURED[..] } else { &[] };
        assert_eq!(fails_as(end).await, expected, "{again} packets again");
    }
}

/// The far end's SRTP, passed on as it is to a party the system describes RTP
/// to: its numbering is in clear, and what it says is not.
#[tokio::test(start_paused = true)]
async fn srtp_that_reaches_a_party_of_rtp_is_named() {
    for suite in Suite::ALL {
        for (packets, failed) in [(20, false), (40, true)] {
            let end = End::of(None).await;
            end.crosses(Dir::In, &invite(1, false, &sdp(SYSTEM, "0", "")));
            end.crosses(Dir::Out, &answer(200, "1 INVITE", &sdp(PARTY, "0", "")));
            let mut by = Protector::new(key(suite, 7), places());
            end.sent((1..=packets).map(|seq| protected(&mut by, &packet(0xB, seq)))).await;
            let (run, trace) = end.ended().await;
            let mut other = LegRun { srtp: Some(SrtpFigures::default()), ..run.clone() };
            other.plan.leg = "B".into();
            let named = named(&failures_among(&[run.clone(), other], &trace));
            let said = named.iter().any(|name| name == "media-still-secured");
            assert_eq!(said, failed, "{packets} packets of {}: {named:?}", suite.name());
            let alone = failures(&run, &trace);
            assert!(alone.is_empty(), "no end of the lane is SRTP: {alone:?}");
        }
    }
}
