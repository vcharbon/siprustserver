//! A call's audio on a harness's fabric, the system under test between its
//! parties stated by the messages each is delivered: it hands each party the
//! other's address, so what one says reaches the other unless a description
//! of the system's keeps it from being said, or sends it elsewhere.

use std::time::Duration;

use callfuzz::{dims, Dim, FuzzConfig};
use scenario_harness::Harness;

use super::steps::tests::{answer, bye, drawing, invite, reinvite, sdp};
use super::*;

const SENDRECV: &str = "sendrecv";

/// A call of `seed` on which nothing is drawn but `rates`.
pub(super) fn drawn(seed: u64, rates: &[(Dim, u64)]) -> Drawn {
    let none = dims::TABLE.iter().fold(FuzzConfig::default(), |c, row| c.with(row.dim, 0));
    let config = rates.iter().fold(none, |config, (dim, pct)| config.with(*dim, *pct));
    Drawn::of(seed, &config, Admits { digits: true, acts: true })
}

async fn bound(h: &Harness) -> Result<Audio, String> {
    playing(h, drawn(1, &[])).await
}

pub(super) async fn playing(h: &Harness, drawn: Drawn) -> Result<Audio, String> {
    let ips = ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
    let clock = h.recorder().clock().clone();
    Audio::bind(h, drawn, ips, 40_000, clock, JudgedBy::Packets).await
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

/// The caller's re-INVITE to its new port, answered `status` where it is
/// answered, in a call that then goes on for 2 s, the system sending the
/// callee's audio where the last description accepted states it. The answer is
/// the callee's, or where it is never `asked` the system's own, of a move the
/// callee was drawn to refuse.
async fn moving(status: Option<u16>, asked: bool) -> Heard {
    let h = Harness::new("audio-of-a-moved-call");
    let refused = if asked { "" } else { "refused," };
    let text = format!("audio alice:move({refused}same source)");
    let moves = |drawn: &Drawn| drawn.to_string() == text;
    let seed = (0..).map(|seed| drawn(seed, &[(Dim::Move, 100)])).find(moves);
    let audio = playing(&h, seed.unwrap()).await.unwrap();
    let addresses = audio.addresses();
    let at = |role: &str| addresses.iter().find(|(named, _)| *named == role).unwrap().1;
    let (caller, callee, to) = (at(CALLER), at(CALLEE), at(MOVED_ROLES[0]));
    let tap = audio.tap();
    let (offer, answered) = (sdp(caller, SENDRECV), sdp(callee, SENDRECV));
    tap.datagram(CALLER, true, &invite(Some(&offer)));
    tap.datagram(CALLEE, false, &invite(Some(&offer)));
    tap.datagram(CALLEE, true, &answer(200, "b1", Some(&answered)));
    tap.datagram(CALLER, false, &answer(200, "b1", Some(&answered)));
    h.advance(Duration::from_secs(1)).await;
    let moved = sdp(to, SENDRECV);
    tap.datagram(CALLER, true, &reinvite(2, Some(&moved)));
    if asked {
        tap.datagram(CALLEE, false, &reinvite(2, Some(&moved)));
    }
    if let Some(status) = status {
        let answered = (status == 200).then_some(answered.as_str());
        if asked {
            tap.datagram(CALLEE, true, &drawing(status, 2, answered));
        }
        tap.datagram(CALLER, false, &drawing(status, 2, answered));
    }
    h.advance(Duration::from_secs(2)).await;
    tap.datagram(CALLER, true, &bye("b1"));
    tap.datagram(CALLEE, false, &bye("b1"));
    h.advance(Duration::from_millis(100)).await;
    audio.finish(&h).await
}

/// Only the outcome a move had is owed; one with neither is never taken for
/// good.
#[tokio::test(start_paused = true)]
async fn a_move_is_judged_by_how_it_came_out() {
    for status in [200, 488] {
        let heard = moving(Some(status), true).await;
        assert!(heard.findings.is_empty() && heard.held == ["move"], "{status}: {heard:?}");
    }
    let heard = moving(None, true).await;
    assert_eq!(heard.findings.len(), 1, "{heard:?}");
    assert_eq!(heard.findings[0].clause, "media-lost");
}

/// The callee, drawn to refuse the move, is never asked.
#[tokio::test(start_paused = true)]
async fn a_move_the_system_refuses_itself_fails_its_call() {
    let heard = moving(Some(488), false).await;
    let clauses: Vec<_> = heard.findings.iter().map(|finding| finding.clause.as_str()).collect();
    assert_eq!(clauses, ["refused-by-the-system"], "{heard:?}");
}

/// What its parties would have said after a move is owed no one in a call that
/// ends before it.
#[tokio::test(start_paused = true)]
async fn a_move_never_asked_for_owes_no_audio() {
    let h = Harness::new("audio-of-a-call-cut-short");
    let audio = playing(&h, drawn(1, &[(Dim::Move, 100)])).await.unwrap();
    let addresses = audio.addresses();
    let at = |role: &str| addresses.iter().find(|(named, _)| *named == role).unwrap().1;
    let (offer, answered) = (sdp(at(CALLER), SENDRECV), sdp(at(CALLEE), SENDRECV));
    let tap = audio.tap();
    tap.datagram(CALLER, true, &invite(Some(&offer)));
    tap.datagram(CALLEE, false, &invite(Some(&offer)));
    tap.datagram(CALLEE, true, &answer(200, "b1", Some(&answered)));
    tap.datagram(CALLER, false, &answer(200, "b1", Some(&answered)));
    h.advance(Duration::from_secs(1)).await;
    tap.datagram(CALLER, true, &bye("b1"));
    tap.datagram(CALLEE, false, &bye("b1"));
    h.advance(Duration::from_millis(100)).await;
    let heard = audio.finish(&h).await;
    assert!(heard.talked && heard.findings.is_empty(), "{heard:?}");
}
