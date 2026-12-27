//! A call's audio on a harness's fabric, the system under test between its
//! parties stated by the messages each is delivered: it hands each party the
//! other's address, so what one says reaches the other unless a description
//! of the system's keeps it from being said, or sends it elsewhere.

use std::time::Duration;

use callfuzz::{dims, Dim, FuzzConfig};
use scenario_harness::Harness;

use super::steps::tests::{answer, bye, invite, sdp};
use super::*;

const SENDRECV: &str = "sendrecv";

/// A call of `seed` on which nothing is drawn but `rates`.
fn drawn(seed: u64, rates: &[(Dim, u64)]) -> Drawn {
    let none = dims::TABLE.iter().fold(FuzzConfig::default(), |c, row| c.with(row.dim, 0));
    let config = rates.iter().fold(none, |config, (dim, pct)| config.with(*dim, *pct));
    Drawn::of(seed, &config, true)
}

async fn bound(h: &Harness) -> Result<Audio, String> {
    let ips = ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
    let clock = h.recorder().clock().clone();
    Audio::bind(h, drawn(1, &[]), ips, 40_000, clock, JudgedBy::Packets).await
}

/// The call of two seconds in which the system answers the caller with a
/// description of `direction`, at `elsewhere` or at the callee's own
/// address.
async fn call(direction: &str, elsewhere: Option<&str>) -> Heard {
    let h = Harness::new("audio-of-a-call");
    let audio = bound(&h).await.unwrap();
    let [(_, caller), (_, callee)] = audio.addresses()[..] else { panic!("two parties") };
    let tap = audio.tap();
    let at_caller = elsewhere.map_or(callee, |at| at.parse().unwrap());
    tap.datagram(CALLER, true, &invite(Some(&sdp(caller, SENDRECV))));
    tap.datagram(CALLEE, false, &invite(Some(&sdp(caller, SENDRECV))));
    tap.datagram(CALLEE, true, &answer(200, "b1", Some(&sdp(callee, SENDRECV))));
    tap.datagram(CALLER, false, &answer(200, "b1", Some(&sdp(at_caller, direction))));
    h.advance(Duration::from_secs(1)).await;
    tap.datagram(CALLER, true, &bye("unknown"));
    h.advance(Duration::from_secs(1)).await;
    tap.datagram(CALLER, true, &bye("b1"));
    tap.datagram(CALLEE, false, &bye("b1"));
    h.advance(Duration::from_millis(100)).await;
    audio.finish(&h).await
}

#[tokio::test(start_paused = true)]
async fn the_parties_of_an_answered_call_hear_each_other() {
    let heard = call(SENDRECV, None).await;
    assert!(heard.talked && heard.findings.is_empty(), "{heard:?}");
}

/// The caller, told a direction in which the system takes nothing, says
/// nothing (RFC 3264 §8.4): its party misses it all, though no packet is
/// lost.
#[tokio::test(start_paused = true)]
async fn a_party_the_system_wrongly_silences_is_media_lost() {
    for direction in ["inactive", "sendonly"] {
        let heard = call(direction, None).await;
        let [lost] = &heard.findings[..] else { panic!("{direction}: {heard:?}") };
        assert_eq!((lost.check.as_str(), lost.clause.as_str()), ("media", "media-lost"));
        assert_eq!(lost.observed.as_ref().unwrap().split("; ").count(), 1, "{lost:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_party_the_system_sends_elsewhere_is_media_lost() {
    let heard = call(SENDRECV, Some("192.0.2.9:50000")).await;
    assert_eq!(heard.findings.len(), 1, "{heard:?}");
    assert_eq!(heard.findings[0].clause, "media-lost");
}

#[tokio::test(start_paused = true)]
async fn a_call_refused_owes_no_audio() {
    let h = Harness::new("audio-of-a-refused-call");
    let audio = bound(&h).await.unwrap();
    let tap = audio.tap();
    tap.datagram(CALLER, true, &invite(Some(&sdp(audio.addresses()[0].1, SENDRECV))));
    tap.datagram(CALLER, false, &answer(486, "b1", None));
    let heard = audio.finish(&h).await;
    assert!(!heard.talked && heard.findings.is_empty(), "{heard:?}");
}
