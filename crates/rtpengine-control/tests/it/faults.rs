//! The session where the network or the relay fails it: replies lost, a relay
//! that is silent, a session it lost, a grant it changed.

use std::time::Duration;

use rtpengine_control::{Ended, NoReply, SessionError};
use rtpengine_ng::{Direction, Learning};
use sip_message::sdp_webrtc::read_offer;
use sip_message::SdpDirection;

use crate::bench::{plain, state_plain, Bench, PLACES, SESSION};
use crate::party::{formats, Endpoint, PARTY, PWD};

const SILENT: SessionError = SessionError::Unanswered(NoReply::Silent);

/// The party of an ICE restart.
const NEXT: Endpoint = Endpoint { ufrag: "nExT", ..PARTY };

/// A request whose reply is lost is sent again under its cookie, and applied
/// once.
#[tokio::test(start_paused = true)]
async fn a_lost_reply_is_answered_again_and_its_request_applied_once() {
    for place in PLACES {
        let bench = Bench::new().await;
        bench.lose_replies(1);
        let mut session = bench.open(place).await.expect("a session");
        bench.lose_replies(2);
        PARTY.offers(&mut session).await;
        bench.lose_replies(1);
        state_plain(&mut session).await.expect("taken");
        bench.lose_replies(1);
        NEXT.offers(&mut session).await;
        bench.lose_replies(1);
        assert!(matches!(session.release().await, Ok(Ended::Released(_))));
        let applied =
            ["offer", "offer", "answer", "answer", "answer", "query", "offer", "answer", "delete"];
        assert_eq!(bench.applied(0), applied, "{place:?}");
        assert_eq!(bench.received(), applied.len() + 6);
        assert_eq!(bench.control.pending(), 0);
    }
}

/// A command unanswered is given again as it was: the relay answers it from its
/// cache, and the party is not told twice.
#[tokio::test(start_paused = true)]
async fn a_silent_relay_ends_a_command_at_its_bound_and_its_retry_is_not_applied_again() {
    for place in PLACES {
        let (bench, mut session) = Bench::opened(place).await;
        let (before, started) = (bench.count(), bench.elapsed());
        bench.mute(&["answer"]);
        assert_eq!(session.party_offered(&PARTY.offer()).await.map(|_| ()), Err(SILENT));
        let waited = bench.elapsed() - started;
        assert!(waited <= Duration::from_millis(900), "{waited:?}");
        bench.mute(&[]);
        PARTY.offers(&mut session).await;
        bench.mute(&["answer"]);
        assert_eq!(state_plain(&mut session).await, Err(SILENT));
        bench.mute(&[]);
        assert_eq!(state_plain(&mut session).await, Ok(()));
        assert_eq!(bench.applied(before), ["answer", "answer", "answer"]);
    }
}

/// A party whose answer the relay did not acknowledge is offered no candidate
/// still, and gets them by its answer given again.
#[tokio::test(start_paused = true)]
async fn an_answer_unacknowledged_gives_its_party_no_candidate() {
    for place in PLACES {
        let (bench, mut session) = Bench::opened(place).await;
        let answer = Endpoint { setup: "active", ..PARTY }.answer();
        bench.mute(&["answer"]);
        assert_eq!(session.party_answered(&answer).await, Err(SILENT));
        let offer = session.offering().expect("an offer");
        let offer = offer.write(&formats(), SdpDirection::SendRecv);
        assert_eq!(read_offer(&offer).expect("an offer that reads").candidates, []);
        bench.mute(&[]);
        assert_eq!(session.party_answered(&answer).await.expect("taken").len(), 1);
    }
}

/// An opening that fails leaves no session on the relay, whichever command
/// fails it.
#[tokio::test(start_paused = true)]
async fn an_opening_unanswered_is_let_go() {
    for place in PLACES {
        let bench = Bench::new().await;
        bench.mute(&["offer"]);
        assert_eq!(bench.open(place).await.map(|_| ()).err(), Some(SILENT));
        assert_eq!(bench.applied(0), ["offer", "delete"]);
        assert!(bench.relay(|relay| relay.held().is_empty()));
    }
}

/// An ICE restart cut between its offer and its answer is gone through again
/// by the same offer, every other command refused until then.
#[tokio::test(start_paused = true)]
async fn a_restart_cut_short_is_finished_by_its_offer_given_again() {
    for place in PLACES {
        for cut in ["offer", "answer"] {
            let (bench, mut session) = Bench::opened(place).await;
            let first = PARTY.offers(&mut session).await;
            state_plain(&mut session).await.expect("taken");
            bench.relay(|relay| relay.handshake(SESSION, place, &PARTY.fingerprint()));
            bench.mute(&[cut]);
            assert_eq!(session.party_offered(&NEXT.offer()).await.map(|_| ()), Err(SILENT));
            bench.mute(&[]);
            assert_eq!(state_plain(&mut session).await, Err(SessionError::Restarting));
            assert_eq!(session.offering().map(|_| ()), Err(SessionError::Restarting));
            let answer = Endpoint { setup: "active", ..NEXT }.answer();
            assert_eq!(session.party_answered(&answer).await, Err(SessionError::Restarting));
            let answered = NEXT.offers(&mut session).await;
            assert_ne!(answered.stream.ice, first.stream.ice, "{cut}");
            assert!(bench.relay(|relay| relay.is_secured(SESSION, place)));
            assert_eq!(state_plain(&mut session).await, Ok(()), "the credentials answered are its");
        }
    }
}

/// The plain party stated before a restart and never answered is stated by
/// the restart, not answered from the relay's cache.
#[tokio::test(start_paused = true)]
async fn a_restart_reads_the_credentials_after_a_statement_left_unanswered() {
    for place in PLACES {
        let (bench, mut session) = Bench::opened(place).await;
        let first = PARTY.offers(&mut session).await;
        bench.mute(&["answer"]);
        assert_eq!(state_plain(&mut session).await, Err(SILENT));
        bench.mute(&[]);
        let answered = NEXT.offers(&mut session).await;
        assert_ne!(answered.stream.ice, first.stream.ice);
        assert_eq!(state_plain(&mut session).await, Ok(()));
    }
}

/// An offer of a session the relay does not hold would make one.
#[tokio::test(start_paused = true)]
async fn a_session_the_relay_lost_is_gone_to_every_command_and_made_again_by_none() {
    for place in PLACES {
        let (bench, mut session) = Bench::opened(place).await;
        PARTY.offers(&mut session).await;
        bench.relay(|relay| relay.lose(SESSION));
        assert_eq!(session.query().await, Err(SessionError::Gone));
        for party in [NEXT, Endpoint { ufrag: "oThEr", octet: "3D", ..PARTY }, PARTY] {
            let answer = session.party_offered(&party.offer()).await;
            assert_eq!(answer.map(|_| ()), Err(SessionError::Gone), "{party:?}");
        }
        assert_eq!(state_plain(&mut session).await, Err(SessionError::Gone));
        assert!(bench.relay(|relay| relay.held().is_empty()));
        assert_eq!(session.release().await, Ok(Ended::NotHeld));
    }
}

#[tokio::test(start_paused = true)]
async fn a_grant_the_relay_changes_leaves_the_session_its_release_alone() {
    for place in PLACES {
        for changed in [place, place.other()] {
            let (bench, mut session) = Bench::opened(place).await;
            PARTY.offers(&mut session).await;
            state_plain(&mut session).await.expect("taken");
            bench.relay(|relay| relay.renumber(SESSION, changed));
            let found = if changed == place {
                state_plain(&mut session).await
            } else {
                session.party_offered(&PARTY.offer()).await.map(|_| ())
            };
            let why = found.expect_err("a change");
            assert!(matches!(why, SessionError::Changed(_)), "{why:?}");
            let sent = bench.received();
            assert_eq!(state_plain(&mut session).await, Err(why.clone()));
            assert_eq!(session.party_offered(&NEXT.offer()).await.map(|_| ()), Err(why.clone()));
            assert_eq!(session.offering().map(|_| ()), Err(why));
            assert_eq!(bench.received(), sent);
            assert!(matches!(session.release().await, Ok(Ended::Released(_))));
        }
    }
}

/// The party is given no answer of a side the relay changed as the party was
/// stated.
#[tokio::test(start_paused = true)]
async fn a_grant_changed_as_the_first_party_is_stated_gives_it_no_answer() {
    for place in PLACES {
        for is_plain_known in [false, true] {
            let (bench, mut session) = Bench::opened(place).await;
            if is_plain_known {
                state_plain(&mut session).await.expect("taken");
            }
            bench.relay(|relay| relay.renumber(SESSION, place));
            let found = session.party_offered(&PARTY.offer()).await.map(|_| ());
            assert!(matches!(found, Err(SessionError::Changed(_))), "{found:?}");
        }
    }
}

/// So it is where the plain party's statement before it was never answered: the
/// relay is asked again, not its cache.
#[tokio::test(start_paused = true)]
async fn a_grant_changed_after_a_plain_statement_left_unanswered_gives_no_answer() {
    for place in PLACES {
        let (bench, mut session) = Bench::opened(place).await;
        bench.mute(&["answer"]);
        assert_eq!(state_plain(&mut session).await, Err(SILENT));
        bench.mute(&[]);
        bench.relay(|relay| relay.renumber(SESSION, place));
        let found = session.party_offered(&PARTY.offer()).await.map(|_| ());
        assert!(matches!(found, Err(SessionError::Changed(_))), "{place:?}: {found:?}");
    }
}

/// An equal statement after another is applied, not answered from the cache.
#[tokio::test(start_paused = true)]
async fn a_statement_equal_to_one_before_the_last_is_applied() {
    for place in PLACES {
        let (bench, mut session) = Bench::opened(place).await;
        let before = bench.count();
        for direction in [Direction::SendRecv, Direction::SendOnly, Direction::SendRecv] {
            session.state_plain(plain(direction), Learning::Off).await.expect("taken");
        }
        assert_eq!(bench.count() - before, 3);
    }
}

#[tokio::test(start_paused = true)]
async fn no_debug_and_no_error_prints_a_password() {
    for place in PLACES {
        let (bench, mut session) = Bench::opened(place).await;
        let offering = session.offering().expect("an offer");
        let offer = offering.write(&formats(), SdpDirection::SendRecv);
        let answering = session.party_offered(&PARTY.offer()).await.expect("an answer");
        bench.relay(|relay| relay.renumber(SESSION, place));
        let changed = state_plain(&mut session).await.expect_err("a change");
        let printed = format!("{offering:?} {answering:?} {changed:?} {changed}");
        assert!(String::from_utf8(offer).unwrap().contains("relayPasswordOfTests"));
        assert!(!printed.contains("relayPasswordOfTests") && !printed.contains(PWD), "{printed}");
    }
}
