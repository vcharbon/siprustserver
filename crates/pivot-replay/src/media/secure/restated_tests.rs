//! The system's key stated again with another lifetime or MKI: the same key,
//! its counters with it, and its packets as the new description has them.

use pivot_interpreter::Dir;
use scenario_harness::Turn;
use srtp::{Protector, Suite};

use super::end_tests::*;
use crate::media::fold::tests::{answer, invite};

const SUITE: Suite = Suite::AeadAes128Gcm;

/// The system's key all 7 as key parameters, `around` after it.
fn params(around: &str) -> String {
    format!("{}{around}", srtp::sdes::write(&key(SUITE, 7)).as_str())
}

fn keyed(around: &str) -> String {
    stated(&format!("a=crypto:1 {} {}\r\n", SUITE.name(), params(around)))
}

fn protector(around: &str) -> Protector {
    Protector::new(srtp::sdes::read(SUITE, &params(around)).unwrap().key, places())
}

/// The system's re-INVITE stating its key with an MKI, answered `status`:
/// its packets carry the MKI from then on where it is accepted, and carry
/// none where it is refused, an early answer notwithstanding.
#[tokio::test(start_paused = true)]
async fn a_key_stated_again_with_an_mki_is_the_same_key() {
    for (status, around) in [(200, "|2^31|5:1"), (488, "")] {
        let end = End::under(&[SUITE]).await;
        end.offers();
        end.answered(1, &keyed(""));
        let mut by = protector("");
        end.sent((1..=10).map(|seq| protected(&mut by, &packet(0xB, seq)))).await;
        let offer = keyed("|2^31|5:1");
        end.crosses(Dir::In, &invite(2, true, &offer));
        let own = end.writes("", Turn::Answer(offer.as_bytes()));
        end.crosses(Dir::Out, &answer(183, "2 INVITE", &own));
        let own = if status == 200 { own.as_str() } else { "" };
        end.crosses(Dir::Out, &answer(status, "2 INVITE", own));
        let mut by = protector(around);
        end.sent((11..=50).map(|seq| protected(&mut by, &packet(0xB, seq)))).await;
        let (run, trace) = end.ended().await;
        let srtp = srtp_of(&run);
        assert_eq!(recorded_to(&trace, PARTY), 50, "{status}: {srtp:?}");
        assert_eq!(srtp.far_keys, 1, "{status}: one key");
        assert!(failures(&run, &trace).is_empty(), "{status}: {:?}", failures(&run, &trace));
    }
}

/// The system states another key and then its first again: that one knows the
/// packets it took, and one of them sent again is refused as such.
#[tokio::test(start_paused = true)]
async fn a_key_that_comes_back_knows_the_packets_it_took() {
    let end = End::under(&[SUITE]).await;
    end.offers();
    end.answered(1, &keyed(""));
    let mut by = protector("");
    let first: Vec<_> = (1..=10).map(|seq| protected(&mut by, &packet(0xB, seq))).collect();
    end.sent(first.clone()).await;
    for (cseq, offer) in [(2, stated(&crypto("1", &key(SUITE, 8)))), (3, keyed(""))] {
        end.crosses(Dir::In, &invite(cseq, true, &offer));
        let own = end.writes("", Turn::Answer(offer.as_bytes()));
        end.crosses(Dir::Out, &answer(200, &format!("{cseq} INVITE"), &own));
    }
    end.sent(first).await;
    end.sent((11..=40).map(|seq| protected(&mut by, &packet(0xB, seq)))).await;
    let (run, trace) = end.ended().await;
    assert_eq!(recorded_to(&trace, PARTY), 40);
    assert_eq!(srtp_of(&run).refused, [("repeated".to_string(), 10)].into());
}
