use std::net::SocketAddr;

use super::*;
use crate::anchor::PartyAddress;

fn anchor() -> CallAnchor {
    let at: SocketAddr = "203.0.113.1:30000".parse().unwrap();
    CallAnchor::granted(at, SocketAddr::new(at.ip(), 30002))
}

fn key(tag: &str) -> EarlyKey {
    EarlyKey::new("b-1", tag)
}

/// A description at RFC 5737 address `host`, port 5004, `sendrecv`.
fn at(host: &str) -> Statement {
    let rtp = SocketAddr::new(host.parse().unwrap(), 5004);
    let far = PartyAddress::At { rtp, rtcp: Some(SocketAddr::new(rtp.ip(), 5005)) };
    Statement { far: Some(far), direction: Direction::SendRecv, rtcp_mux: false, key: None }
}

fn said(anchor: &mut CallAnchor, tag: &str, stated: Option<Statement>, em: Option<Direction>) {
    provisional(anchor, &key(tag), Provisional { stated, early_media: em });
}

fn attached_tag(anchor: &CallAnchor) -> Option<String> {
    attached(anchor).map(|d| d.dialog.tag.clone())
}

#[test]
fn the_dialog_stated_last_is_attached() {
    let mut anchor = anchor();
    said(&mut anchor, "a", Some(at("198.51.100.20")), None);
    said(&mut anchor, "b", Some(at("198.51.100.21")), None);
    assert_eq!(attached_tag(&anchor).as_deref(), Some("b"));
    said(&mut anchor, "a", None, None);
    assert_eq!(attached_tag(&anchor).as_deref(), Some("b"), "a provisional with nothing new");
    said(&mut anchor, "a", Some(at("198.51.100.20")), None);
    assert_eq!(attached_tag(&anchor).as_deref(), Some("b"), "the same description again");
}

#[test]
fn a_dialog_with_no_description_is_never_attached() {
    let mut anchor = anchor();
    said(&mut anchor, "a", Some(at("198.51.100.20")), None);
    said(&mut anchor, "b", None, Some(Direction::SendOnly));
    assert_eq!(attached_tag(&anchor).as_deref(), Some("a"));
}

/// A claim (RFC 5009 `sendrecv` or `sendonly`) is displaced only by a later
/// claim; a withdrawal (`inactive`) lets a claim stand; the attached
/// dialog's end falls back to the claiming one, else the latest.
#[test]
fn a_claim_is_displaced_only_by_a_later_claim() {
    let mut anchor = anchor();
    said(&mut anchor, "a", Some(at("198.51.100.20")), Some(Direction::SendOnly));
    said(&mut anchor, "b", Some(at("198.51.100.21")), None);
    assert_eq!(attached_tag(&anchor).as_deref(), Some("a"), "b claims nothing");
    said(&mut anchor, "b", None, Some(Direction::SendRecv));
    assert_eq!(attached_tag(&anchor).as_deref(), Some("b"), "b claims later");
    said(&mut anchor, "a", None, Some(Direction::Inactive));
    assert_eq!(attached_tag(&anchor).as_deref(), Some("b"), "a withdraws");
    said(&mut anchor, "a", None, Some(Direction::SendOnly));
    assert_eq!(attached_tag(&anchor).as_deref(), Some("a"), "a claims again, later");
    ended(&mut anchor, &key("a"));
    assert_eq!(attached_tag(&anchor).as_deref(), Some("b"));
}

#[test]
fn a_later_provisional_with_no_header_keeps_the_claim() {
    let mut anchor = anchor();
    said(&mut anchor, "a", Some(at("198.51.100.20")), Some(Direction::SendRecv));
    said(&mut anchor, "b", Some(at("198.51.100.21")), None);
    said(&mut anchor, "a", None, None);
    assert_eq!(attached_tag(&anchor).as_deref(), Some("a"));
    let claim = anchor.early.iter().find(|d| d.dialog == key("a")).and_then(|d| d.early_media);
    assert_eq!(claim, Some(Direction::SendRecv));
}

#[test]
fn recvonly_and_inactive_claim_nothing() {
    for direction in [Direction::RecvOnly, Direction::Inactive] {
        let mut anchor = anchor();
        said(&mut anchor, "a", Some(at("198.51.100.20")), Some(direction));
        said(&mut anchor, "b", Some(at("198.51.100.21")), None);
        assert_eq!(attached_tag(&anchor).as_deref(), Some("b"), "{direction:?}");
    }
}

#[test]
fn the_end_of_the_attached_dialog_falls_back_to_the_claiming_one_else_the_latest() {
    let mut anchor = anchor();
    said(&mut anchor, "a", Some(at("198.51.100.20")), Some(Direction::SendRecv));
    said(&mut anchor, "b", Some(at("198.51.100.21")), None);
    said(&mut anchor, "c", Some(at("198.51.100.22")), Some(Direction::SendOnly));
    ended(&mut anchor, &key("c"));
    assert_eq!(attached_tag(&anchor).as_deref(), Some("a"), "the claiming one");
    ended(&mut anchor, &key("a"));
    assert_eq!(attached_tag(&anchor).as_deref(), Some("b"), "else the latest");
    leg_failed(&mut anchor, "b-1");
    assert_eq!(attached(&anchor), None);
}

#[test]
fn a_hold_keeps_the_address_the_dialog_held() {
    let mut anchor = anchor();
    said(&mut anchor, "a", Some(at("198.51.100.20")), None);
    let held = Statement { far: None, direction: Direction::SendOnly, rtcp_mux: false, key: None };
    said(&mut anchor, "a", Some(held), None);
    let entry = attached(&anchor).unwrap().stated.unwrap();
    assert_eq!((entry.far, entry.direction), (at("198.51.100.20").far, Direction::SendOnly));
}

#[test]
fn the_answer_takes_its_own_description_else_the_winners_else_the_attached() {
    let mut anchor = super::tests::anchor();
    said(&mut anchor, "a", Some(at("198.51.100.20")), None);
    said(&mut anchor, "b", Some(at("198.51.100.21")), None);
    let mut no_description = anchor.clone();
    answered(&mut no_description, &key("a"), None);
    assert_eq!(no_description.callee.far, at("198.51.100.20").far, "the winner's");
    assert!(no_description.answered && no_description.early.is_empty());
    let mut own = anchor.clone();
    answered(&mut own, &key("a"), Some(at("198.51.100.30")));
    assert_eq!(own.callee.far, at("198.51.100.30").far, "its own");
    let mut closed = no_description.clone();
    said(&mut closed, "b", Some(at("198.51.100.21")), Some(Direction::SendRecv));
    answered(&mut closed, &key("b"), None);
    assert_eq!(closed, no_description, "a closed table takes nothing");
}

/// The callee side closed: an address no party holds, nothing flowing.
fn is_closed(anchor: &CallAnchor) -> bool {
    let nowhere = SocketAddr::new("0.0.0.0".parse().unwrap(), 9);
    anchor.callee.far == Some(PartyAddress::At { rtp: nowhere, rtcp: None })
        && anchor.callee.direction == Direction::Inactive
}

/// A 2xx of a dialog whose description the table does not hold (never seen,
/// or dropped past the cap) closes the callee side, never leaving it on an
/// earlier fork's address.
#[test]
fn an_answer_whose_description_is_not_held_closes_the_callee_side() {
    let mut anchor = anchor();
    said(&mut anchor, "a", Some(at("198.51.100.20")), None);
    said(&mut anchor, "b", Some(at("198.51.100.21")), Some(Direction::SendRecv));
    answered(&mut anchor, &key("z"), None);
    assert!(is_closed(&anchor), "{:?}", anchor.callee);
    let mut stated = super::tests::anchor();
    said(&mut stated, "a", Some(at("198.51.100.20")), None);
    answered(&mut stated, &key("a"), None);
    assert!(!is_closed(&stated), "its own description is held");
}

/// A 2xx from a dialog whose address the table does not hold, repeating no
/// description or stating a hold at the unspecified address, closes the
/// callee side and says so, whatever address the side held before: never
/// another fork's.
#[test]
fn an_answer_with_no_address_of_its_own_closes_the_side_whatever_it_held() {
    let hold = Statement { far: None, direction: Direction::SendOnly, rtcp_mux: false, key: None };
    for stated in [None, Some(hold)] {
        for before in [None, at("198.51.100.30").far] {
            let mut anchor = anchor();
            anchor.callee.far = before;
            said(&mut anchor, "a", Some(at("198.51.100.20")), None);
            said(&mut anchor, "z", None, Some(Direction::SendRecv));
            assert!(answered(&mut anchor, &key("z"), stated), "counted: {stated:?} {before:?}");
            assert!(is_closed(&anchor), "{stated:?} {before:?}: {:?}", anchor.callee);
        }
    }
}

/// A 2xx stating a hold (RFC 3264 §8.4) keeps the address its dialog last
/// stated, the direction the 2xx's.
#[test]
fn an_answer_stating_a_hold_keeps_the_dialogs_address() {
    let mut anchor = anchor();
    said(&mut anchor, "a", Some(at("198.51.100.20")), None);
    let held = Statement { far: None, direction: Direction::Inactive, rtcp_mux: false, key: None };
    answered(&mut anchor, &key("a"), Some(held));
    assert_eq!(anchor.callee.far, at("198.51.100.20").far);
    assert_eq!(anchor.callee.direction, Direction::Inactive);
}

/// A provisional repeating a dialog's description is not a new statement,
/// and an early media that claims nothing is no claim: the dialog keeps its
/// rank. A changed description and a new claim raise it.
#[test]
fn only_a_changed_description_or_a_new_claim_raises_the_rank() {
    let mut anchor = anchor();
    said(&mut anchor, "a", Some(at("198.51.100.20")), None);
    said(&mut anchor, "b", Some(at("198.51.100.21")), None);
    said(&mut anchor, "a", Some(at("198.51.100.20")), None);
    assert_eq!(attached_tag(&anchor).as_deref(), Some("b"), "a repeated itself");
    said(&mut anchor, "a", Some(at("198.51.100.22")), None);
    assert_eq!(attached_tag(&anchor).as_deref(), Some("a"), "a changed its description");
    for direction in [Direction::RecvOnly, Direction::Inactive] {
        said(&mut anchor, "b", None, Some(direction));
        assert_eq!(attached_tag(&anchor).as_deref(), Some("a"), "b claims nothing: {direction:?}");
    }
    said(&mut anchor, "b", None, Some(Direction::SendOnly));
    assert_eq!(attached_tag(&anchor).as_deref(), Some("b"), "b claims");
    said(&mut anchor, "b", None, Some(Direction::SendRecv));
    said(&mut anchor, "a", None, Some(Direction::SendOnly));
    assert_eq!(attached_tag(&anchor).as_deref(), Some("a"), "a claims later");
    said(&mut anchor, "b", None, Some(Direction::SendRecv));
    assert_eq!(attached_tag(&anchor).as_deref(), Some("a"), "b still claims: nothing new");
}

/// A withdrawal of the attached dialog's claim leaves it attached among
/// dialogs that claim nothing: a withdrawal raises no other dialog.
#[test]
fn a_withdrawal_raises_no_other_dialog() {
    let mut anchor = anchor();
    said(&mut anchor, "a", Some(at("198.51.100.20")), None);
    said(&mut anchor, "b", Some(at("198.51.100.21")), Some(Direction::SendOnly));
    said(&mut anchor, "a", None, Some(Direction::Inactive));
    said(&mut anchor, "b", None, Some(Direction::Inactive));
    assert_eq!(attached_tag(&anchor).as_deref(), Some("b"));
}

/// Past the cap, a dialog that stated no description goes before the
/// oldest that did.
#[test]
fn the_cap_drops_a_dialog_with_no_description_first() {
    let mut anchor = anchor();
    said(&mut anchor, "t0", Some(at("198.51.100.20")), None);
    said(&mut anchor, "t1", None, Some(Direction::SendRecv));
    for n in 2..EARLY_DIALOGS_TRACKED {
        said(&mut anchor, &format!("t{n}"), Some(at("198.51.100.21")), None);
    }
    let heard = provisional(&mut anchor, &key("past"), Provisional::default());
    assert!(heard.dropped);
    let tags: Vec<&str> = anchor.early.iter().map(|d| d.dialog.tag.as_str()).collect();
    assert!(tags.contains(&"t0") && !tags.contains(&"t1"), "{tags:?}");
}

/// One described early dialog past the cap drops the leg's oldest that is
/// not attached, and says so.
#[test]
fn one_dialog_past_the_cap_drops_the_oldest_not_attached() {
    let mut anchor = full();
    let heard = provisional(
        &mut anchor,
        &key("past"),
        Provisional { stated: Some(at("198.51.100.22")), early_media: None },
    );
    assert!(heard.dropped);
    let tags: Vec<&str> = anchor.early.iter().map(|d| d.dialog.tag.as_str()).collect();
    assert_eq!(tags.len(), EARLY_DIALOGS_TRACKED);
    assert!(tags.contains(&"t0") && tags.contains(&"past"), "the attached one stays: {tags:?}");
    assert!(!tags.contains(&"t1"), "the oldest not attached goes: {tags:?}");
    let other_leg = provisional(&mut anchor, &EarlyKey::new("b-2", "x"), Provisional::default());
    assert!(!other_leg.dropped, "the cap is a leg's");
}

/// A dialog that states no description, new to a leg whose tracked dialogs
/// all stated one, is the one not tracked, and says so.
#[test]
fn an_undescribed_dialog_past_the_cap_is_not_tracked() {
    let mut anchor = full();
    let before = anchor.early.clone();
    let heard = provisional(
        &mut anchor,
        &key("past"),
        Provisional { stated: None, early_media: Some(Direction::SendRecv) },
    );
    assert!(heard.dropped);
    assert_eq!(anchor.early, before);
}

/// A leg holding [`EARLY_DIALOGS_TRACKED`] described dialogs, `t0` claiming.
fn full() -> CallAnchor {
    let mut anchor = anchor();
    said(&mut anchor, "t0", Some(at("198.51.100.20")), Some(Direction::SendRecv));
    for n in 1..EARLY_DIALOGS_TRACKED {
        said(&mut anchor, &format!("t{n}"), Some(at("198.51.100.21")), None);
    }
    assert_eq!(anchor.early.len(), EARLY_DIALOGS_TRACKED);
    anchor
}
