//! A notice is taken only signed under the cluster key, each verdict once,
//! ordered by its number within the proxy incarnation and worker it names.

use sip_message::dead_notice::DeadNotice;

use super::*;

/// The default hold.
const HELD: Duration = Duration::from_millis(crate::repl::DEFAULT_VERDICT_HOLD_MS as u64);

fn key(byte: u8) -> SigningKey {
    SigningKey::new(&[byte; 32]).expect("a 32-byte key")
}

fn notice(ordinal: &str, proxy: u64, seq: u64) -> DeadNotice {
    DeadNotice { ordinal: ordinal.into(), proxy, seq }
}

fn signed(by: &SigningKey, notice: DeadNotice) -> ReceivedNotice {
    let fields = notice.signed_fields();
    let signature = by.sign(&fields.each_ref().map(Vec::as_slice)).to_vec();
    ReceivedNotice { notice, signature: Some(signature) }
}

#[test]
fn a_notice_signed_under_the_cluster_key_verifies_whatever_its_number() {
    for seq in [1, 7, u64::MAX] {
        assert_eq!(verify(Some(&key(1)), &signed(&key(1), notice("w0", 9, seq))), Ok(()));
    }
}

#[test]
fn an_unsigned_or_badly_signed_notice_is_refused() {
    let mut unsigned = signed(&key(1), notice("w0", 9, 1));
    unsigned.signature = None;
    assert_eq!(verify(Some(&key(1)), &unsigned), Err(Refusal::Unsigned));
    let other_key = signed(&key(2), notice("w0", 9, 1));
    assert_eq!(verify(Some(&key(1)), &other_key), Err(Refusal::BadSignature));
    for forge in [notice("w1", 9, 1), notice("w0", 8, 1), notice("w0", 9, 2)] {
        let mut forged = signed(&key(1), notice("w0", 9, 1));
        forged.notice = forge;
        assert_eq!(verify(Some(&key(1)), &forged), Err(Refusal::BadSignature));
    }
}

#[test]
fn a_node_with_no_cluster_key_trusts_no_notice() {
    assert_eq!(verify(None, &signed(&key(1), notice("w0", 9, 1))), Err(Refusal::NoKey));
}

#[tokio::test(start_paused = true)]
async fn each_verdict_is_taken_once_a_later_one_again_and_an_older_one_never() {
    let book = VerdictBook::default();
    let now = Instant::now();
    assert_eq!(book.standing(&notice("w0", 9, 3), now, HELD), Standing::New);
    assert!(book.take(&notice("w0", 9, 3), now), "the first copy");
    assert_eq!(book.standing(&notice("w0", 9, 3), now, HELD), Standing::Repeat);
    assert!(!book.take(&notice("w0", 9, 3), now), "and is no new verdict");
    assert_eq!(book.standing(&notice("w0", 9, 2), now, HELD), Standing::Older);
    assert_eq!(book.standing(&notice("w0", 9, 4), now, HELD), Standing::New, "a later one");
    assert_eq!(
        book.standing(&notice("w0", 8, 1), now, HELD),
        Standing::New,
        "another proxy incarnation's numbers are its own"
    );
}

/// A notice on one worker lost and a later one on another taken first: the
/// repeat of the lost one is still a new verdict on its worker.
#[tokio::test(start_paused = true)]
async fn a_lower_number_on_another_worker_is_a_new_verdict() {
    let book = VerdictBook::default();
    let now = Instant::now();
    assert!(book.take(&notice("w1", 9, 6), now));
    assert_eq!(book.standing(&notice("w0", 9, 5), now, HELD), Standing::New);
    assert!(book.take(&notice("w0", 9, 5), now));
}

/// What an incarnation told is kept while heard within the hold, its repeats
/// keeping it, and forgotten past it.
#[tokio::test(start_paused = true)]
async fn a_verdict_is_kept_while_its_notices_repeat_and_forgotten_past_the_hold() {
    let book = VerdictBook::default();
    assert!(book.take(&notice("w0", 9, 3), Instant::now()));
    tokio::time::advance(HELD).await;
    assert_eq!(book.standing(&notice("w0", 9, 3), Instant::now(), HELD), Standing::Repeat);
    tokio::time::advance(HELD).await;
    assert_eq!(book.standing(&notice("w0", 9, 2), Instant::now(), HELD), Standing::Older);
    tokio::time::advance(HELD + Duration::from_millis(1)).await;
    assert_eq!(book.standing(&notice("w0", 9, 2), Instant::now(), HELD), Standing::New);
    assert!(locked(&book.taken, DEAD_VERDICTS).is_empty(), "forgotten");
}

/// Up to `held_max` routed messages wait on one worker's confirmation; one
/// past it is not held, and the router leaves it to the worker or drops it
/// as a foreign copy at once.
#[test]
fn a_confirmation_holds_at_most_held_max_routed_messages() {
    const HELD_MAX: usize = 3;
    let book = VerdictBook::default();
    let routed = |refuted| Routed {
        event: CallEvent::Cancelled {
            call_id: "c".into(),
            from_tag: "f".into(),
            invite_cseq: None,
            in_dialog: false,
            headers: Vec::new(),
            to_tag: None,
            at_ms: 0,
            home: 0,
            peer: None,
            zone: None,
        },
        refuted,
    };
    assert_eq!(
        book.start_pending(
            "w0",
            Told::Routed { heard: false },
            Some((routed(Refuted::Left), HELD_MAX))
        ),
        (true, true)
    );
    for _ in 1..HELD_MAX {
        let (started, held) = book.start_pending(
            "w0",
            Told::Routed { heard: false },
            Some((routed(Refuted::Left), HELD_MAX)),
        );
        assert!(!started && held, "one wait, the message held");
    }
    let foreign = Refuted::DroppedAsForeign { received: Instant::now() };
    let past =
        book.start_pending("w0", Told::Routed { heard: false }, Some((routed(foreign), HELD_MAX)));
    assert_eq!(past, (false, false), "one past the cap is not held");
    assert_eq!(book.end_pending("w0").held.len(), HELD_MAX);
}

/// A confirmation asked for a message that came on a connection, its worker
/// heard, holds no datagram for that worker until something else doubts it.
#[test]
fn a_question_about_a_heard_worker_doubts_it_only_with_another_verdict() {
    let book = VerdictBook::default();
    for (told, doubted) in [
        (Told::Routed { heard: true }, false),
        (Told::Routed { heard: false }, true),
        (Told::Routed { heard: true }, true),
    ] {
        book.start_pending("w0", told, None);
        assert_eq!(book.is_doubted("w0"), doubted);
    }
    book.end_pending("w0");
    assert!(!book.is_doubted("w0"));
    book.start_pending("w0", Told::Notice { seq: 1 }, None);
    assert!(book.is_doubted("w0"));
}
