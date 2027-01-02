//! The session's sequences, the WebRTC side in each place.

use rtpengine_control::{Ended, SessionError, Unserved};
use rtpengine_ng::{Direction, Learning, Side};
use sip_message::sdp_webrtc::{read_offer, read_stream, DtlsRole, Setup};
use sip_message::SdpDirection;

use crate::bench::{at, plain, state_plain, Bench, ORIGIN, PLACES, SESSION};
use crate::party::{formats, Endpoint, PARTY};

/// Both commands of an opening are offers, and no party is stated by either.
#[tokio::test(start_paused = true)]
async fn a_session_is_opened_by_two_offers_and_ended_by_its_release() {
    for place in PLACES {
        let (bench, mut session) = Bench::opened(place).await;
        assert_eq!(bench.applied(0), ["offer", "offer"], "{place:?}");
        assert!(bench.relay(|relay| relay.stated().is_empty()));
        assert_eq!(session.plain_at().ip(), at("198.51.100.8:0").ip());
        assert!(session.query().await.is_ok());
        assert!(matches!(session.release().await, Ok(Ended::Released(Some(_)))));
        assert!(bench.relay(|relay| relay.held().is_empty()));
        assert_eq!(session.release().await, Ok(Ended::NotHeld));
    }
}

/// The party that is answered may start DTLS at once: the relay knows its
/// certificate, the plain party being known or not.
#[tokio::test(start_paused = true)]
async fn a_party_that_offers_is_answered_once_the_relay_knows_its_certificate() {
    for place in PLACES {
        for is_plain_known in [false, true] {
            let (bench, mut session) = Bench::opened(place).await;
            if is_plain_known {
                state_plain(&mut session).await.expect("taken");
            }
            let answered = PARTY.offers(&mut session).await;
            let fingerprint = PARTY.fingerprint();
            assert!(bench.relay(|relay| relay.handshake(SESSION, place, &fingerprint)));
            assert_eq!(answered.stream.role(), DtlsRole::Server);
            assert_eq!(answered.stream.formats, formats());
            assert_eq!(
                (answered.stream.mid.as_deref(), answered.stream.bundled),
                (Some("0"), true)
            );
            assert_eq!(answered.stream.tls_id, None, "the offer states none");
            assert_eq!(state_plain(&mut session).await, Ok(()), "{place:?}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_party_that_answers_takes_either_role() {
    for place in PLACES {
        for (setup, kept) in [("active", "a=setup:active"), ("passive", "a=setup:passive")] {
            let (bench, mut session) = Bench::opened(place).await;
            let offering = session.offering().expect("an offer");
            let offer = offering.write(&formats(), SdpDirection::SendRecv);
            let offer = read_offer(&offer).expect("an offer that reads");
            assert_eq!(offer.setup, Setup::ActPass);
            assert!(offer.tls_id.is_some() && offer.bundled);
            assert_eq!(offer.mid.as_deref(), Some(offering.mid()));
            assert_eq!(offer.candidates, [], "the relay knows no certificate yet");
            assert_eq!(offer.options, ["trickle"]);
            let party = Endpoint { setup, ..PARTY };
            let candidates = session.party_answered(&party.answer()).await.expect("taken");
            assert_eq!(candidates.len(), 1);
            let again = session.offering().expect("an offer");
            let again = again.write(&formats(), SdpDirection::SendRecv);
            assert_eq!(read_offer(&again).expect("an offer that reads").candidates, candidates);
            state_plain(&mut session).await.expect("taken");
            let fingerprint = party.fingerprint();
            assert!(bench.relay(|relay| relay.handshake(SESSION, place, &fingerprint)));
            let told = bench.relay(|relay| relay.told(SESSION, place).unwrap().to_owned());
            assert!(told.contains(kept), "{told}");
        }
    }
}

/// A later description of the credentials the party had is no restart.
#[tokio::test(start_paused = true)]
async fn a_hold_and_a_resume_change_the_direction_alone() {
    for place in PLACES {
        let (bench, mut session) = Bench::opened(place).await;
        let first = PARTY.offers(&mut session).await;
        state_plain(&mut session).await.expect("taken");
        bench.relay(|relay| relay.handshake(SESSION, place, &PARTY.fingerprint()));
        let before = bench.count();
        for (direction, version) in [("sendonly", 2), ("sendrecv", 3)] {
            let answered = Endpoint { direction, ..PARTY }.offers(&mut session).await;
            assert_eq!(answered.stream.ice, first.stream.ice);
            assert_eq!(answered.origin(), format!("o=- {ORIGIN} {version} IN IP4 192.0.2.7"));
            let told = bench.relay(|relay| relay.told(SESSION, place).unwrap().to_owned());
            assert!(told.contains(&format!("a={direction}\r\n")), "{told}");
        }
        let held = plain(Direction::SendOnly);
        assert_eq!(session.state_plain(held, Learning::Off).await, Ok(()));
        assert_eq!(bench.applied(before), ["answer", "answer", "answer"]);
        assert!(bench.relay(|relay| relay.is_secured(SESSION, place)));
    }
}

/// What the relay is told of the party's `tls-id` at `place`.
fn tls_id(bench: &Bench, place: Side) -> String {
    let told = bench.relay(|relay| relay.told(SESSION, place).unwrap().to_owned());
    read_stream(told.as_bytes()).expect("a WebRTC stream").tls_id.expect("a tls-id")
}

/// The DTLS association goes on through an ICE restart, whether the party
/// states a `tls-id` or none, the plain party known or not, in either role.
#[tokio::test(start_paused = true)]
async fn an_ice_restart_gives_new_credentials_and_keeps_the_association_and_the_ports() {
    let cases = [("actpass", "", true), ("actpass", "", false), ("passive", "", true)];
    let stated = ("actpass", "a=tls-id:association-of-the-party\r\n", true);
    for place in PLACES {
        for (setup, media, is_plain_known) in cases.into_iter().chain([stated]) {
            let (bench, mut session) = Bench::opened(place).await;
            let party = Endpoint { setup, media, ..PARTY };
            let first = party.offers(&mut session).await;
            if is_plain_known {
                state_plain(&mut session).await.expect("taken");
            }
            bench.relay(|relay| relay.handshake(SESSION, place, &party.fingerprint()));
            let (before, plain_at, told) =
                (bench.count(), session.plain_at(), tls_id(&bench, place));
            let next = Endpoint { ufrag: "nExT", setup: "actpass", ..party };
            let answered = next.offers(&mut session).await;
            assert_eq!(bench.applied(before), ["query", "offer", "answer"]);
            assert_ne!(answered.stream.ice, first.stream.ice);
            assert_eq!(answered.stream.candidates, first.stream.candidates);
            assert_eq!(answered.stream.role(), first.stream.role(), "{setup}");
            assert_eq!(answered.stream.tls_id, first.stream.tls_id);
            assert_eq!(answered.stream.tls_id.is_some(), !media.is_empty());
            assert!(bench.relay(|relay| relay.is_secured(SESSION, place)));
            assert_eq!((tls_id(&bench, place), session.plain_at()), (told, plain_at));
            assert_eq!(state_plain(&mut session).await, Ok(()));
        }
    }
}

/// Another party in the place of the first, as after the reload of its
/// application: another certificate and other credentials on one session.
#[tokio::test(start_paused = true)]
async fn another_party_takes_the_side_on_a_new_association_and_the_plain_port_stays() {
    for place in PLACES {
        let (bench, mut session) = Bench::opened(place).await;
        let party = Endpoint { media: "a=tls-id:association-of-the-party\r\n", ..PARTY };
        let first = party.offers(&mut session).await;
        state_plain(&mut session).await.expect("taken");
        bench.relay(|relay| relay.handshake(SESSION, place, &party.fingerprint()));
        let plain_at = session.plain_at();
        let media = "a=tls-id:association-of-another\r\n";
        let another = Endpoint { ufrag: "oThEr", octet: "3D", media, ..PARTY };
        let answered = another.offers(&mut session).await;
        assert_ne!(answered.stream.ice, first.stream.ice);
        assert_ne!(answered.stream.tls_id, first.stream.tls_id);
        assert_eq!(session.plain_at(), plain_at);
        assert!(!bench.relay(|relay| relay.is_secured(SESSION, place)), "the first's is over");
        assert!(bench.relay(|relay| relay.handshake(SESSION, place, &another.fingerprint())));
    }
}

/// An offer after the first party is for that party: another one answers it in
/// vain, its handshake refused, and takes the side by an offer of its own.
#[tokio::test(start_paused = true)]
async fn another_party_offered_the_session_in_vain_takes_the_side_by_its_own_offer() {
    for place in PLACES {
        let (bench, mut session) = Bench::opened(place).await;
        session.offering().expect("an offer");
        let party = Endpoint { setup: "active", ..PARTY };
        session.party_answered(&party.answer()).await.expect("taken");
        session.offering().expect("an offer");
        let another = Endpoint { ufrag: "oThEr", octet: "3D", ..PARTY };
        let handshake = |party: &Endpoint| {
            bench.relay(|relay| relay.handshake(SESSION, place, &party.fingerprint()))
        };
        assert!(!handshake(&another), "{place:?}: the relay knows the first's certificate");
        let answer = Endpoint { setup: "active", ..another.clone() }.answer();
        let refused = Err(SessionError::Unserved(Unserved::RestartInAnswer));
        assert_eq!(session.party_answered(&answer).await, refused);
        another.offers(&mut session).await;
        assert!(handshake(&another), "{place:?}: its own offer stated its certificate");
    }
}

/// What is not served is refused before the relay hears of it, and the session
/// goes on.
#[tokio::test(start_paused = true)]
async fn a_description_not_served_is_refused_with_nothing_sent() {
    let refused = |why| Err::<(), _>(SessionError::Unserved(why));
    for place in PLACES {
        let (bench, mut session) = Bench::opened(place).await;
        PARTY.offers(&mut session).await;
        let sent = bench.received();
        let lite = Endpoint { session: "a=ice-lite\r\n", ..PARTY };
        let recertified = Endpoint { octet: "3D", ..PARTY };
        let turned = Endpoint { setup: "passive", ..PARTY };
        for (offer, why) in [
            (lite, Unserved::Lite),
            (recertified, Unserved::AssociationWithoutRestart),
            (turned, Unserved::AssociationWithoutRestart),
        ] {
            let answer = session.party_offered(&offer.offer()).await.map(|_| ());
            assert_eq!(answer, refused(why));
        }
        let restarted = Endpoint { ufrag: "nExT", setup: "active", ..PARTY };
        let answer = session.party_answered(&restarted.answer()).await.map(|_| ());
        assert_eq!(answer, refused(Unserved::RestartInAnswer));
        assert_eq!(bench.received(), sent);
        PARTY.offers(&mut session).await;
    }
}
