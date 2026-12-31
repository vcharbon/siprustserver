// Own binary (ADR-0030 X2): installs the global allocation counter.
//! What the early dialogs of one leg allocate for the session its opening
//! INVITE stated: the dialogs read one copy of it, whatever their number,
//! and what one of them states next is its own.

use alloc_counter::{measure, CountingAlloc};
use b2bua_core::config::B2buaConfig;
use b2bua_core::initial_invite::build_initial_call;
use b2bua_core::rules::relay::{adopt_confirmed_dialog, composed_on_dialog};
use b2bua_core::test_call::{invite, src};
use b2bua_sdk::sdp_form::AsWritten;
use call::{Call, Dialog, DialogId, DialogSdpSession, DialogState, LegState};
use sip_message::Method;

/// Counts every allocation of the process. nextest runs each test in a
/// process of its own, and each measures one region at a time.
#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

/// The early dialogs of the leg beside `f0`.
const FORKS: usize = 200;

/// The bytes of each text the opening description states.
const LONG: usize = 4000;

fn tag(k: usize) -> String {
    format!("f{k}")
}

/// The state of a session opened by a long offer that displaced a stream.
fn opening_state() -> DialogSdpSession {
    let long = "x".repeat(LONG);
    let origin = format!("{long} 7 1 IN IP4 192.0.2.1");
    let media: Vec<String> = (0..LONG / 20).map(|k| format!("audio {k} RTP/AVP 0")).collect();
    let bytes = format!("v=0\r\no={origin}\r\n{}", "a=x\r\n".repeat(LONG)).into_bytes();
    let sent = serde_json::json!({
        "bytes": bytes,
        "author": "a",
        "displaced": { "media": ["video 9 RTP/AVP 96"], "slots": [0], "slots_author": "b" }
    });
    let state = serde_json::json!({
        "sent_origin": origin,
        "sent_media": media,
        "sent_description": sent,
        "held_description": sent,
        "sent_slots": vec![Some(0u32); LONG],
        "sent_slots_author": "a",
        "restated_from": long,
        "session_author": "a",
        "session_id": long,
        "restated": false,
        "author_origin": origin
    });
    serde_json::from_value(state).expect("a session state")
}

/// A call whose one dialled leg holds `f0` and [`FORKS`] more early dialogs,
/// its session `state`.
fn forked(state: DialogSdpSession) -> Call {
    let turn = &mut sip_ids::TurnIds::fixed(1);
    let mut call = build_initial_call(&invite("forks"), src(), &B2buaConfig::default(), turn, 0);
    let mut leg = call::testkit::dialled_leg("b-1", "as");
    call::testkit::stage_leg(&mut leg, LegState::Early);
    leg.dialogs =
        (0..=FORKS).map(|k| Dialog::new("as", tag(k).as_str(), DialogState::Early, 1)).collect();
    leg.sdp_session = state;
    call.b_legs = vec![leg];
    call
}

fn held(call: &Call, k: usize) -> &DialogSdpSession {
    let dialog = call.b_legs[0].dialogs.by_tags("as", &tag(k)).expect("the dialog");
    dialog.sdp_session.as_ref().expect("a session state of its own")
}

/// The dialogs a confirmation leaves beside the confirmed one each keep the
/// opening session, held once.
#[test]
fn the_other_dialogs_of_a_confirmed_leg_share_the_opening_session() {
    let opening = opening_state();
    let mut call = forked(opening.clone());
    let ((), cost) = measure(|| adopt_confirmed_dialog(&mut call.b_legs[0], "f0"));
    for k in 1..=FORKS {
        assert_eq!(*held(&call, k), opening);
    }
    assert!(cost.bytes < FORKS * LONG, "{} bytes for {FORKS} dialogs", cost.bytes);
}

/// The first description the stack states in each early dialog leaves what
/// the opening one stated in place, held once.
#[test]
fn an_early_dialog_stating_its_own_description_copies_no_opening_text() {
    let sent = |origin: &str| {
        format!(
            "v=0\r\no={origin}\r\ns=-\r\nc=IN IP4 192.0.2.9\r\nt=0 0\r\nm=audio 9 RTP/AVP 0\r\n"
        )
    };
    let opening = DialogSdpSession {
        sent_origin: Some("alice 7 1 IN IP4 192.0.2.1".into()),
        sent_media: Default::default(),
        ..opening_state()
    };
    let mut call = forked(opening.clone());
    let ((), cost) = measure(|| {
        for k in 1..=FORKS {
            let id = DialogId { our_tag: "as".into(), peer_tag: tag(k) };
            let body = sent("as 9 9 IN IP4 192.0.2.9").into_bytes();
            let method = &Method::Update;
            composed_on_dialog(&mut call, "b-1", &id, body, method, None, &AsWritten);
        }
    });
    let own = sent("alice 7 2 IN IP4 192.0.2.1");
    for k in 1..=FORKS {
        let state = held(&call, k);
        assert_eq!(
            state.sent_description.as_deref().map(|d| d.bytes.as_slice()),
            Some(own.as_bytes())
        );
        assert_eq!(state.held_description, opening.held_description, "the exchange is open");
    }
    assert_eq!(call.b_legs[0].sdp_session, opening, "the leg keeps the opening state");
    assert!(cost.bytes < 2 * FORKS * LONG, "{} bytes for {FORKS} dialogs", cost.bytes);
}

/// A dialog changing the state it shares changes no other's, nor the leg's.
#[test]
fn a_dialog_changes_the_opening_session_for_itself_alone() {
    let opening = opening_state();
    let mut call = forked(opening.clone());
    adopt_confirmed_dialog(&mut call.b_legs[0], "f0");
    let id = DialogId { our_tag: "as".into(), peer_tag: tag(1) };
    let changed = call.b_legs[0].dialogs.by_tags_mut(&id.our_tag, &id.peer_tag);
    changed.and_then(|d| d.sdp_session.as_mut()).expect("a state").offer_refused();
    let refused = held(&call, 1);
    assert_eq!(refused.layout().media.to_vec(), ["video 9 RTP/AVP 96"]);
    assert!(refused.sent_description.as_deref().is_some_and(|d| d.displaced.is_none()));
    assert_eq!(*held(&call, 2), opening);
    assert_eq!(call.b_legs[0].sdp_session, opening);
}
