//! The lane of a WebRTC endpoint's description ([`sip_message::sdp_webrtc`]):
//! whatever it holds, each reader gives a stream or a refusal, and the answer
//! written to a stream taken reads back as the one written.

use sip_message::sdp_webrtc::{
    read_answer, read_offer, write_answer, write_offer, Described, Transport,
};

use super::*;

const OFFER: &str = include_str!("../../fixtures/sdp-webrtc-offer.sdp");

/// `sdp` through both readers and both writers.
fn case(sdp: &[u8]) {
    let Ok(offer) = read_offer(sdp) else { return };
    let transport = Transport {
        at: "192.0.2.7:30000".parse().unwrap(),
        ice: offer.ice.clone(),
        candidates: offer.candidates.clone(),
        fingerprint: offer.fingerprint.clone(),
        tls_id: offer.tls_id.clone().unwrap_or_else(|| "relay-association-01".to_owned()),
    };
    let described = Described {
        transport: &transport,
        formats: &offer.formats,
        direction: offer.direction,
        session: 1,
        version: 1,
    };
    let mid = offer.mid.as_deref().unwrap_or("0");
    let answer = write_answer(&described, &offer, offer.role().other());
    let answer = read_answer(&answer, &offer.formats, mid).expect("an answer");
    assert_eq!(answer.formats, offer.formats);
    assert_eq!((&answer.mid, answer.bundled), (&offer.mid, offer.bundled));
    assert_eq!(answer.role(), offer.role().other());
    let written = read_offer(&write_offer(&described, mid)).expect("an offer");
    assert_eq!((written.ice, written.candidates), (offer.ice, offer.candidates));
    assert_eq!((written.fingerprint, written.formats), (offer.fingerprint, offer.formats));
}

#[test]
#[ignore = "slow lane: no-panic property lane"]
fn webrtc_structured_corpus_never_panics() {
    on_lane_stack(|| {
        case(OFFER.as_bytes());
        let mut failed = String::new();
        for (family, mutations) in mutate::families(OFFER.as_bytes()) {
            for m in mutations {
                let input = mutate::apply(OFFER.as_bytes(), &m);
                if catch_unwind(AssertUnwindSafe(|| case(&input))).is_err() {
                    let _ = writeln!(failed, "{family} {m:?}");
                }
            }
        }
        assert!(failed.is_empty(), "a description panicked or misread:\n{failed}");
    });
}

#[test]
#[ignore = "slow lane: no-panic property lane"]
fn webrtc_random_mutations_never_panic() {
    on_lane_stack(|| {
        let mut runner = runner("tests/it/no_panic_lane/proptest-regressions/webrtc.txt");
        let result = runner.run(&vec(mutate::mutation(), 1..=4), |mutations| {
            case(&stack(OFFER.as_bytes(), &mutations));
            Ok(())
        });
        if let Err(e) = result {
            panic!("{e}");
        }
    });
}
